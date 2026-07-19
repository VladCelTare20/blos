//! Integration test: a kernel stack overflow must escalate to a *double fault*
//! (caught on the IST stack) rather than a triple-fault reboot. This test installs
//! its own IDT whose double-fault handler reports success, then deliberately
//! overflows the stack via unbounded recursion.
#![no_std]
#![no_main]
#![feature(abi_x86_interrupt)]

use blos::{exit_qemu, serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use lazy_static::lazy_static;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame};

entry_point!(kmain, config = &blos::BOOT_CONFIG);

fn kmain(_boot_info: &'static mut BootInfo) -> ! {
    serial_print!("stack_overflow::stack_overflow...\t");

    blos::gdt::init();
    init_test_idt();

    // Trigger the overflow; the double-fault handler should fire and exit success.
    stack_overflow();

    panic!("execution continued after stack overflow");
}

#[allow(unconditional_recursion)]
fn stack_overflow() {
    stack_overflow();
    // A volatile read after the call prevents the compiler from turning the
    // recursion into a tail call (which would loop forever without growing the stack).
    volatile::Volatile::new(0).read();
}

lazy_static! {
    static ref TEST_IDT: InterruptDescriptorTable = {
        let mut idt = InterruptDescriptorTable::new();
        // SAFETY: DOUBLE_FAULT_IST_INDEX is the valid IST slot set up by gdt::init().
        unsafe {
            idt.double_fault
                .set_handler_fn(test_double_fault_handler)
                .set_stack_index(blos::gdt::DOUBLE_FAULT_IST_INDEX);
        }
        idt
    };
}

fn init_test_idt() {
    TEST_IDT.load();
}

extern "x86-interrupt" fn test_double_fault_handler(
    _stack_frame: InterruptStackFrame,
    _error_code: u64,
) -> ! {
    serial_println!("[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
