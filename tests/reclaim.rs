//! Integration test: the **freeing frame allocator** reclaims an exited process's memory. Loading
//! a process allocates a private address space (page tables + pages); freeing it returns those
//! frames to the allocator's free list, so the next load reuses them instead of advancing the bump
//! pointer. We load and free the same program many times and confirm the total frames drawn from
//! the bump region barely grows — proof that process churn no longer leaks.
#![no_std]
#![no_main]

use blos::process::Process;
use blos::{allocator, exit_qemu, memory, serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("reclaim::freed_process_frames_are_reused...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");

    let elf = user::demo_program(user::DEMO_LOAD_ADDR, 0, b"reclaim\n");

    // One load+free establishes how many frames a process draws and seeds the free list.
    let before = fa.bump_frames_used();
    {
        let proc = Process::load(&elf, &mut fa, phys_offset).expect("load");
        // SAFETY: the process was never run, so its address space is inactive.
        unsafe { proc.free(&mut fa) };
    }
    let per_process = fa.bump_frames_used() - before;
    assert!(per_process > 0, "a process should consume frames");

    // Many more load+free cycles. With reuse, the bump pointer should barely move.
    const CYCLES: u64 = 50;
    for _ in 0..CYCLES {
        let proc = Process::load(&elf, &mut fa, phys_offset).expect("load");
        unsafe { proc.free(&mut fa) };
    }
    let growth = fa.bump_frames_used() - (before + per_process);

    serial_println!();
    serial_println!(
        "  one process = {per_process} frames; {CYCLES} more load/free cycles grew the bump region by {growth} frames"
    );
    assert!(
        growth < per_process,
        "frames not reused (leaking): {CYCLES} cycles grew the bump region by {growth} (>= one process's {per_process})"
    );

    serial_println!("reclaim::freed_process_frames_are_reused...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
