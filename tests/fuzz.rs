//! Integration test: **syscall robustness / hardening**. We spawn `/bin/fuzz`, which hammers the
//! kernel's syscall interface with malformed inputs — pointers into unmapped user memory, pointers
//! outside the user window, absurd lengths, garbage fd/handle values, and unimplemented syscall
//! numbers — thousands of times.
//!
//! The proof is survival. A syscall executes in the kernel (CPL 0); before this hardening, a
//! syscall that dereferenced an unmapped-but-in-range user pointer would page-fault with the
//! `USER_MODE` bit clear and *panic the kernel*. Now [`user_bytes`](blos::user) walks the process's
//! page tables and rejects such a pointer up front, so every bad call returns an error. The fuzzer
//! runs to completion and writes `ok:<pid>` to `/tmp/fuzz_ok` — which can only happen if the kernel
//! stayed up through the whole assault *and* still services a real syscall (`getpid`) correctly.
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
    serial_print!("fuzz::syscall_robustness...\t");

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

    let fuzz = memory::with_global(|_m, fa, phys| Process::load(blos::userland::FUZZ, fa, phys))
        .expect("global mem")
        .expect("load /bin/fuzz");
    let _pid = fuzz.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        if let Ok(marker) = fs::read("/tmp/fuzz_ok") {
            assert!(
                marker.starts_with(b"ok:"),
                "fuzzer wrote an unexpected marker: {:?}",
                marker
            );
            serial_println!(
                "  survived the syscall fuzzer intact — bad pointers rejected, no kernel fault"
            );
            serial_println!("fuzz::syscall_robustness...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 60_000,
            "fuzzer never completed (a bad input may have wedged or panicked the kernel)"
        );
        user::reap_dead();
        sched::thread::yield_now();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
