//! Integration test: the **Linux VFS** (P2). Runs an unmodified static-musl Linux binary
//! (`tests/fixtures/linux_vfs`) that writes/reads/appends a file, creates and lists a directory
//! (`getdents64`), stats a file, and reads `/dev/urandom` — all through BlOS's Linux file syscalls
//! (`openat`/`read`/`write`/`lseek`/`fstat`/`newfstatat`/`getdents64`/`mkdirat`/…) over the ramfs.
//! It prints `P2-OK …` only if every operation returned the right result.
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

static LINUX_VFS: &[u8] = include_bytes!("fixtures/linux_vfs");

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("linux_vfs::file_syscalls...\t");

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
    fs::mkdir_all("/tmp").expect("mkdir /tmp");

    blos::linux::enable_tap();
    let prog = memory::with_global(|_m, fa, phys| {
        Process::load_linux(LINUX_VFS, &["vfs"], &["PATH=/bin"], "/bin/vfs", fa, phys)
    })
    .expect("global mem")
    .expect("load the static-musl Linux binary");
    let _pid = prog.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        let out = blos::linux::tap();
        if find(&out, b"P2-OK") {
            let text = core::str::from_utf8(&out).unwrap_or("<binary>");
            serial_println!("  {}", text.trim_end());
            serial_println!("linux_vfs::file_syscalls...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 60_000,
            "the Linux VFS program did not finish (out: {:?})",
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
