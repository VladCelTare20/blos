//! Integration test: boot the kernel from scratch and confirm `println!` works
//! before any subsystem initialization has run.
#![no_std]
#![no_main]
#![feature(custom_test_frameworks)]
#![test_runner(blos::test_runner)]
#![reexport_test_harness_main = "test_main"]

use blos::println;
use core::panic::PanicInfo;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    test_main();
    blos::hlt_loop();
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}

#[test_case]
fn test_println() {
    println!("test_println output");
}
