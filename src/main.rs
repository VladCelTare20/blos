//! BlOS kernel binary entry point.
#![no_std]
#![no_main]

extern crate alloc;

use blos::task::{executor::Executor, Task};
use blos::{acpi, allocator, hlt_loop, memory, println, serial_println};
use bootloader::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

/// Boot diagnostic over serial, compiled out unless the `serial-log` feature is on.
macro_rules! boot_log {
    ($($arg:tt)*) => {{
        #[cfg(feature = "serial-log")]
        serial_println!($($arg)*);
    }};
}

entry_point!(kernel_main);

/// Typed kernel entry: the bootloader hands us a `BootInfo` with the physical-memory
/// offset and memory map. We bring up interrupts, paging, and the heap, then hand the
/// CPU to the async executor.
fn kernel_main(boot_info: &'static BootInfo) -> ! {
    boot_log!("BlOS v{} — booting", env!("CARGO_PKG_VERSION"));
    println!("BlOS v{}", env!("CARGO_PKG_VERSION"));
    println!("a lightweight, secure, fast x86_64 kernel");

    blos::init();

    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset);
    let mut mapper = unsafe { memory::init(phys_mem_offset) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_map) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap initialization failed");

    match acpi::discover(boot_info.physical_memory_offset) {
        Some(info) => boot_log!(
            "ACPI: {} CPU(s), LAPIC {:#x}, IOAPIC {:#x} (gsi base {})",
            info.cpu_apic_ids.len(),
            info.local_apic_addr,
            info.io_apic_addr,
            info.io_apic_gsi_base
        ),
        None => boot_log!("ACPI: discovery FAILED"),
    }

    boot_log!("BlOS: kernel initialized");
    println!("ready.");

    let mut executor = Executor::new();
    #[cfg(feature = "shell")]
    executor.spawn(Task::new(blos::shell::run()));
    #[cfg(not(feature = "shell"))]
    executor.spawn(Task::new(blos::task::keyboard::print_keypresses()));
    executor.run();
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Panics are always reported over serial, regardless of the `serial-log` feature.
    serial_println!("KERNEL PANIC: {}", info);
    println!("KERNEL PANIC: {}", info);
    hlt_loop();
}
