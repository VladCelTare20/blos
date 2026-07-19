//! Integration test: boot the kernel from scratch and confirm `println!` works
//! before any subsystem initialization has run.
#![no_std]
#![no_main]
#![feature(custom_test_frameworks)]
#![test_runner(blos::test_runner)]
#![reexport_test_harness_main = "test_main"]

use blos::println;
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;

entry_point!(kmain, config = &blos::BOOT_CONFIG);

fn kmain(_boot_info: &'static mut BootInfo) -> ! {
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
