//! Integration test: the **Linux TTY + interactive shell** (P4). Boots an unmodified static-musl
//! shell (`tests/fixtures/linux_sh`) that probes `isatty(0)`, reads a command line from the console
//! (canonical line discipline serviced by the kernel keyboard), and on `run` forks + `execve`s
//! `/bin/proc child` and waits. We queue the keystrokes `run\n` up front, then spawn the shell and
//! wait for `P4-OK isatty=1 …`, proving the terminal path (`ioctl(TCGETS)` → isatty, blocking
//! console `read`, echo) drives a real fork/exec/wait pipeline.
#![no_std]
#![no_main]

extern crate alloc;

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, fs, interrupts, memory, percpu, sched, smp, task};
use blos::{serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

static LINUX_SH: &[u8] = include_bytes!("fixtures/linux_sh");
static LINUX_PROC: &[u8] = include_bytes!("fixtures/linux_proc");

fn scancode_for(c: u8) -> u8 {
    match c {
        b'n' => 0x31,
        b'r' => 0x13,
        b'u' => 0x16,
        b'\n' => 0x1C,
        _ => 0,
    }
}

fn type_str(s: &str) {
    for &b in s.as_bytes() {
        let sc = scancode_for(b);
        assert!(sc != 0, "no scancode for {:?}", b as char);
        task::keyboard::inject_scancode(sc);
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("linux_tty::isatty_read_fork_exec...\t");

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

    fs::mkdir_all("/bin").expect("mkdir /bin");
    fs::write("/bin/proc", LINUX_PROC).expect("stage /bin/proc");

    // Queue the interactive session up front (well within the scancode-queue capacity).
    type_str("run\n");

    blos::linux::enable_tap();
    let prog = memory::with_global(|_m, fa, phys| {
        Process::load_linux(LINUX_SH, &["blsh"], &["PATH=/bin"], "/bin/blsh", fa, phys)
    })
    .expect("global mem")
    .expect("load the static-musl shell");
    let _pid = prog.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        let out = blos::linux::tap();
        if find(&out, b"P4-OK") {
            let text = core::str::from_utf8(&out).unwrap_or("<binary>");
            for line in text.lines().filter(|l| !l.is_empty()) {
                serial_println!("  {}", line);
            }
            serial_println!("linux_tty::isatty_read_fork_exec...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            !find(&out, b"P4-FAIL"),
            "the Linux TTY test reported failure: {:?}",
            core::str::from_utf8(&out).unwrap_or("<binary>")
        );
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 60_000,
            "the Linux TTY shell did not finish (out: {:?})",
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
