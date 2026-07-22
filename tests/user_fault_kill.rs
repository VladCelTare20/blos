//! Integration test: a **ring-3 CPU exception kills only the faulting process, not the kernel**
//! (FINAL review FIX 2/3). Before the fix the IDT had no entry for `#DE`/`#UD`/`#NM`/`#XM`, and the
//! `#GP` handler panicked unconditionally — so a userspace program that hit any of them took the
//! whole kernel down. Now each of those exceptions, when raised from ring 3, is recognized as a
//! userspace fault (the saved code segment's RPL is 3) and routed to the same fatal-fault path as a
//! ring-3 page fault: the process is terminated with `FAULT_EXIT_CODE` and the kernel keeps running.
//!
//! The fixture executes `ud2` (an always-invalid opcode → `#UD`, one of the newly-handled vectors)
//! from ring 3. Two properties:
//!   1. **The process is killed, not the kernel.** `run()` returns `FAULT_EXIT_CODE` — the exception
//!      was caught, the ring-3 fault recognized, and the offending program terminated. A pre-fix
//!      kernel would instead panic (test binary aborts) or, with no IDT entry, triple-fault.
//!   2. **The kernel survived and keeps running.** A second, well-behaved program then runs to
//!      completion and returns its own exit code — proving the exception handler tore down only the
//!      faulting process and left the system fully functional.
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
    serial_print!("user_fault_kill::ring3_cpu_exception_kills_process_not_kernel...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");

    let base = user::DEMO_LOAD_ADDR;

    // A ring-3 `ud2`: an invalid opcode (#UD). It must be caught and kill the process, not the kernel.
    let bad = Process::load(&user::demo_fault_ud(base), &mut fa, phys_offset).expect("load ud2");
    let code = bad.run();
    assert_eq!(
        code,
        user::FAULT_EXIT_CODE,
        "a ring-3 #UD did not kill the process with FAULT_EXIT_CODE (got exit {code})"
    );

    // The kernel survived the userspace fault: a normal program still runs and returns its own code.
    let good = Process::load(
        &user::demo_program(base, 42, b"kernel survived\n"),
        &mut fa,
        phys_offset,
    )
    .unwrap();
    assert_eq!(
        good.run(),
        42,
        "the kernel did not keep running after a userspace CPU exception"
    );

    serial_println!();
    serial_println!(
        "  ring-3 #UD killed the process (exit {code}); the kernel survived and ran another program"
    );
    serial_println!("user_fault_kill::ring3_cpu_exception_kills_process_not_kernel...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
