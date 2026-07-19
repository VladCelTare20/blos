//! Integration test: PCI enumeration finds QEMU's real devices. The default i440fx machine
//! always presents at least a host bridge (class 0x06) plus other functions; enumeration must
//! read their identities out of configuration space.
#![no_std]
#![no_main]

use blos::{allocator, exit_qemu, memory, pci, serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("pci::enumerates_qemu_devices...\t");

    blos::init();
    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset.into_option().unwrap());
    let mut mapper = unsafe { memory::init(phys_mem_offset) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap init failed");

    let devices = pci::enumerate();
    assert!(!devices.is_empty(), "no PCI devices found");
    // The host/PCI bridge is always present.
    assert!(
        devices.iter().any(|d| d.is_bridge()),
        "no PCI bridge found among {} devices",
        devices.len()
    );
    // Function 0 of device 0 on bus 0 is the host bridge with a real vendor id.
    let host = devices
        .iter()
        .find(|d| d.bus == 0 && d.device == 0 && d.function == 0)
        .expect("no host bridge at 00:00.0");
    assert_ne!(host.vendor_id, 0xFFFF, "host bridge vendor id invalid");

    serial_println!();
    serial_println!("  {} PCI function(s):", devices.len());
    for d in &devices {
        serial_println!(
            "    {:02x}:{:02x}.{}  {:04x}:{:04x}  {} (class {:02x})",
            d.bus,
            d.device,
            d.function,
            d.vendor_id,
            d.device_id,
            pci::class_name(d.class),
            d.class
        );
    }

    serial_println!("pci::enumerates_qemu_devices...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
