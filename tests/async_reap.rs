//! Integration test: the reaper reclaims **orphan** (fire-and-forget) processes' address spaces.
//! [`user::spawn_orphan`] launches a program with no launcher waiting to free it; when it exits
//! the scheduler queues its address space and [`user::reap_dead`] returns the frames to the
//! allocator. We spawn, run, and reap the same tiny program many times and confirm the bump region
//! barely grows — proof that orphan-process churn no longer leaks memory.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, memory, sched, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

const CYCLES: usize = 40;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("async_reap::orphan_frames_are_reclaimed...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);

    memory::install_global(mapper, fa, phys_offset);
    blos::userland::install();

    // Become a scheduler thread so `spawn_orphan`'s children (queued on this core) get CPU when we
    // yield, and enable preemption to mirror the real runtime.
    sched::thread::init_current();
    sched::thread::enable_preemption();

    // One orphan first: it draws frames from the bump region (the free list is cold) and seeds the
    // free list when reaped, establishing the per-process frame cost.
    let base = bump_frames();
    run_one_orphan();
    let per_process = bump_frames() - base;
    assert!(per_process > 0, "an orphan process should consume frames");

    // Many more spawn/exit/reap cycles. With reclamation, each reuses the freed frames, so the
    // bump pointer should barely move.
    for _ in 0..CYCLES {
        run_one_orphan();
    }
    let growth = bump_frames() - (base + per_process);

    serial_println!();
    serial_println!(
        "  one orphan = {per_process} frames; {CYCLES} more spawn/exit/reap cycles grew the bump region by {growth} frames"
    );
    assert!(
        growth < per_process,
        "orphan address spaces not reclaimed (leaking): {CYCLES} cycles grew the bump region by {growth} (>= one process's {per_process})"
    );

    serial_println!("async_reap::orphan_frames_are_reclaimed...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

/// Frames drawn from the bump region so far (via the installed global allocator).
fn bump_frames() -> u64 {
    memory::with_global(|_m, fa, _| fa.bump_frames_used()).expect("global allocator installed")
}

/// Launch `/bin/hello` as an orphan (no waiter frees it), run it to exit, and reap its address
/// space — the fire-and-forget lifecycle the reaper exists to reclaim.
fn run_one_orphan() {
    let pid = user::spawn_orphan("/bin/hello", "hello").expect("spawn orphan");
    // Yield until it exits...
    while user::process_exit_code(pid).is_none() {
        sched::thread::yield_now();
    }
    // ...then drive the scheduler a few more times so it reclaims the finished thread (queuing the
    // orphan's CR3) and reap it before the next spawn, so each cycle reuses the same frames.
    for _ in 0..6 {
        sched::thread::yield_now();
        user::reap_dead();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
