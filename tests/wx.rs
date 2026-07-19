//! Integration test: **W^X (write-xor-execute)** is enforced, and a userspace fault kills only
//! the process. One program tries to write to its own read-only code; the write must page-fault
//! and the kernel must terminate it with FAULT_EXIT_CODE — not panic, and not let the write
//! through. A second, well-behaved program then runs to prove W^X didn't break legitimate code
//! (its code is R+X, its stack is W+NX).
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
    serial_print!("wx::write_to_code_faults_and_kills_process...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");

    let base = user::DEMO_LOAD_ADDR;

    // A W^X violation: the program writes to its own code page. It must fault and be killed.
    let bad = Process::load(&user::demo_wx_write(base), &mut fa, phys_offset).expect("load bad");
    let code = bad.run();
    assert_eq!(
        code,
        user::FAULT_EXIT_CODE,
        "W^X not enforced: the write to code did not fault (got exit {code})"
    );

    // A legitimate program (R+X code, W+NX stack) still runs correctly under W^X.
    let good = Process::load(
        &user::demo_program(base, 42, b"W^X clean\n"),
        &mut fa,
        phys_offset,
    )
    .unwrap();
    assert_eq!(good.run(), 42, "a normal program should run under W^X");

    serial_println!();
    serial_println!("  write to code faulted (killed, exit {code}); a normal program still ran");
    serial_println!("wx::write_to_code_faults_and_kills_process...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
