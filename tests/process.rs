//! Integration test: two processes are truly isolated.
//!
//! Both programs are loaded at the *same* user virtual address (`DEMO_LOAD_ADDR`) but into
//! separate address spaces. Each prints its own message and exits with its own code. The proof
//! of isolation is the re-run: after running B (loaded at the identical address as A), running
//! A *again* still yields A's output and exit code — B's load could not have clobbered A's
//! memory, because they live in different page tables.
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
    serial_print!("process::two_isolated_address_spaces...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");

    // Two programs at the SAME virtual load address, different message + exit code.
    let base = user::DEMO_LOAD_ADDR;
    let elf_a = user::demo_program(base, 11, b"[A] process A speaking\n");
    let elf_b = user::demo_program(base, 22, b"[B] process B speaking\n");

    let proc_a = Process::load(&elf_a, &mut fa, phys_offset).expect("load A");
    let proc_b = Process::load(&elf_b, &mut fa, phys_offset).expect("load B");
    assert_ne!(proc_a.pid, proc_b.pid, "distinct pids");
    assert_eq!(proc_a.entry, base, "A entry at load base");
    assert_eq!(proc_b.entry, base, "B entry at load base (same vaddr as A)");

    serial_println!();
    serial_print!("  run A: ");
    let a1 = proc_a.run();
    assert_eq!(a1, 11, "A exit code");

    serial_print!("  run B: ");
    let b1 = proc_b.run();
    assert_eq!(b1, 22, "B exit code");

    // The clincher: A still runs as A even though B was loaded at the identical address.
    serial_print!("  re-run A: ");
    let a2 = proc_a.run();
    assert_eq!(
        a2, 11,
        "A still exits 11 after B loaded at the same vaddr (isolation)"
    );

    serial_println!(
        "  pids {}/{}; both ran at {:#x}; A survived B: isolated",
        proc_a.pid,
        proc_b.pid,
        base
    );
    serial_println!("process::two_isolated_address_spaces...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
