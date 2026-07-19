//! Integration test: **syscall filtering (seccomp)**. We spawn `/bin/sectest`, which:
//!
//!   1. forks a child that restricts itself to `{exit, write}` and then calls a *forbidden* syscall
//!      (`getpid`) — the kernel must kill it, so the parent's `wait` sees `SECCOMP_EXIT_CODE`; and
//!   2. restricts *itself* to a mask that still allows `writefile`/`getpid`/`seccomp`, confirms a
//!      second `seccomp` is refused (filters are immutable), and that permitted syscalls still work.
//!
//! It writes its outcome to `/tmp/sec_result` — `0` iff every check held. A working filter is the
//! only way to get `0`: it requires the kernel to have *killed* the child for a forbidden call
//! while still *serving* the permitted ones. This proves a process can drop privileges it can never
//! regain, and can't escape the sandbox by forking.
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

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("seccomp::syscall_filter...\t");

    blos::init();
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
    blos::userland::install();
    fs::mkdir_all("/tmp").expect("mkdir tmp");

    let sectest =
        memory::with_global(|_m, fa, phys| Process::load(blos::userland::SECTEST, fa, phys))
            .expect("global mem")
            .expect("load /bin/sectest");
    let _pid = sectest.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        if let Ok(result) = fs::read("/tmp/sec_result") {
            assert_eq!(
                result, b"0",
                "sectest reported a failing check (nonzero result code)"
            );
            serial_println!(
                "  forbidden syscall killed the child; permitted syscalls served; filter immutable"
            );
            serial_println!("seccomp::syscall_filter...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 40_000,
            "sectest never produced /tmp/sec_result"
        );
        user::reap_dead();
        sched::thread::yield_now();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
