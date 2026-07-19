//! Integration test: the **xHCI USB HID keyboard** driver. Boots with a QEMU `qemu-xhci`
//! controller and a `usb-kbd`, brings the controller up, and enumerates the keyboard end to end:
//! reset the controller, program the command + event rings, run it, reset the device's root-hub
//! port, enable a slot, address the device, read its descriptors over EP0, confirm it is a HID boot
//! keyboard, set the configuration + boot protocol, and configure its interrupt endpoint.
//!
//! `keyboard_present()` becoming true is the proof — it is set only after every one of those steps
//! (each a real DMA command/transfer acknowledged by the controller) succeeds.
#![no_std]
#![no_main]

extern crate alloc;

use blos::{allocator, exit_qemu, memory, serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("xhci::enumerate_keyboard...\t");

    blos::init();
    let boot_info: &'static BootInfo = boot_info;
    let phys_off = boot_info.physical_memory_offset.into_option().unwrap();
    let mapper = unsafe { memory::init(VirtAddr::new(phys_off)) };
    let frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    memory::install_global(mapper, frame_allocator, phys_off);
    memory::with_global(|m, fa, _| allocator::init_heap(m, fa).expect("heap init failed"));

    assert!(
        blos::xhci::init(),
        "xHCI controller bring-up / keyboard enumeration failed"
    );
    assert!(blos::xhci::keyboard_present());

    serial_println!();
    serial_println!("  reset, rings, port reset, slot, address, descriptors, config, endpoint — USB keyboard live");
    serial_println!("xhci::enumerate_keyboard...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
