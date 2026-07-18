//! BlOS kernel entry point.
#![no_std]
#![no_main]

use core::panic::PanicInfo;

/// Freestanding entry point. The bootloader jumps here with interrupts
/// disabled and no runtime set up yet.
#[no_mangle]
pub extern "C" fn _start() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
