//! BlOS kernel binary entry point.
#![no_std]
#![no_main]

extern crate alloc;

use blos::task::{executor::Executor, keyboard, Task};
use blos::{allocator, hlt_loop, memory, println, serial_println};
use bootloader::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(kernel_main);

/// Typed kernel entry: the bootloader hands us a `BootInfo` with the physical-memory
/// offset and memory map. We bring up interrupts, paging, and the heap, then idle.
fn kernel_main(boot_info: &'static BootInfo) -> ! {
    serial_println!("BlOS v{} — booting", env!("CARGO_PKG_VERSION"));
    println!("BlOS v{}", env!("CARGO_PKG_VERSION"));
    println!("a lightweight, secure, fast x86_64 kernel");

    blos::init();

    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset);
    let mut mapper = unsafe { memory::init(phys_mem_offset) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_map) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap initialization failed");

    serial_println!("BlOS: kernel initialized");
    println!("ready.");

    let mut executor = Executor::new();
    executor.spawn(Task::new(keyboard::print_keypresses()));
    executor.run();
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    serial_println!("KERNEL PANIC: {}", info);
    println!("KERNEL PANIC: {}", info);
    hlt_loop();
}
