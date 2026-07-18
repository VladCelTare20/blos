//! BlOS kernel binary entry point.
#![no_std]
#![no_main]
#![feature(custom_test_frameworks)]
#![test_runner(blos::test_runner)]
#![reexport_test_harness_main = "test_main"]

use blos::{hlt_loop, println, serial_println};
use core::panic::PanicInfo;

/// Freestanding entry point. The bootloader jumps here with interrupts disabled.
#[no_mangle]
pub extern "C" fn _start() -> ! {
    serial_println!("BlOS v{} — booting", env!("CARGO_PKG_VERSION"));
    println!("BlOS v{}", env!("CARGO_PKG_VERSION"));
    println!("a lightweight, secure, fast x86_64 kernel");

    blos::init();
    serial_println!("BlOS: kernel initialized");

    #[cfg(test)]
    test_main();

    hlt_loop();
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    serial_println!("KERNEL PANIC: {}", info);
    hlt_loop();
}

#[cfg(test)]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
