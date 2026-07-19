//! Integration test: the **Linux process model** (P3). Runs an unmodified static-musl Linux binary
//! (`tests/fixtures/linux_proc`) that `fork`s, has the child `execve` `/bin/proc` again with a new
//! argv, and `wait4`s the child — exercising BlOS's Linux `fork`/`clone`, `execve` (image
//! replacement in place, keeping the pid + fd table) and `wait4` (reap + status). The binary is
//! staged into the ramfs at `/bin/proc` so the child's `execve` can resolve it. It prints
//! `P3-OK …` only if the whole fork → exec → wait cycle returned the child's exit status (42).
#![no_std]
#![no_main]

extern crate alloc;

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, fs, interrupts, memory, percpu, sched, smp};
use blos::{serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

static LINUX_PROC: &[u8] = include_bytes!("fixtures/linux_proc");

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("linux_proc::fork_execve_wait4...\t");

    blos::init();
    let boot_info: &'static BootInfo = boot_info;
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);

    let num_cpus = acpi.cpu_apic_ids.len();
    let workers = sched::runtime::init(&acpi.cpu_apic_ids, &acpi.numa_affinities);
    for ((index, &apic_id), worker) in acpi.cpu_apic_ids.iter().enumerate().zip(workers) {
        percpu::allocate(index, apic_id as u32, worker, num_cpus);
    }
    let bsp = apic::local::id() as u8;
    let bsp_index = acpi
        .cpu_apic_ids
        .iter()
        .position(|&a| a == bsp)
        .unwrap_or(0);
    percpu::install(bsp_index);
    smp::boot_aps(&acpi, &mut mapper, &mut fa, phys_offset);
    sched::thread::init_current();
    sched::thread::enable_preemption();
    memory::install_global(mapper, fa, phys_offset);

    // Stage the program into the ramfs so the forked child's `execve("/bin/proc", …)` resolves.
    fs::mkdir_all("/bin").expect("mkdir /bin");
    fs::write("/bin/proc", LINUX_PROC).expect("stage /bin/proc");

    blos::linux::enable_tap();
    let prog = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            LINUX_PROC,
            &["/bin/proc"],
            &["PATH=/bin"],
            "/bin/proc",
            fa,
            phys,
        )
    })
    .expect("global mem")
    .expect("load the static-musl Linux binary");
    let _pid = prog.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        let out = blos::linux::tap();
        if find(&out, b"P3-OK") {
            let text = core::str::from_utf8(&out).unwrap_or("<binary>");
            for line in text.lines().filter(|l| !l.is_empty()) {
                serial_println!("  {}", line);
            }
            serial_println!("linux_proc::fork_execve_wait4...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            !find(&out, b"P3-FAIL"),
            "the Linux process test reported failure: {:?}",
            core::str::from_utf8(&out).unwrap_or("<binary>")
        );
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 60_000,
            "the Linux process program did not finish (out: {:?})",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        user::reap_dead();
        sched::thread::yield_now();
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
