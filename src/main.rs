//! BlOS kernel binary entry point.
#![no_std]
#![no_main]

extern crate alloc;

use blos::task::{executor::Executor, Task};
use blos::{acpi, allocator, apic, hlt_loop, memory, println, serial_println};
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

    let acpi = acpi::discover(boot_info.physical_memory_offset).expect("ACPI discovery failed");
    boot_log!(
        "ACPI: {} CPU(s), LAPIC {:#x}, IOAPIC {:#x}",
        acpi.cpu_apic_ids.len(),
        acpi.local_apic_addr,
        acpi.io_apic_addr
    );
    apic::init(&acpi, &mut mapper, &mut frame_allocator);
    x86_64::instructions::interrupts::enable();

    // Per-CPU blocks for every core, then boot the Application Processors.
    let bsp_apic = apic::local::id();
    for (i, &apic_id) in acpi.cpu_apic_ids.iter().enumerate() {
        blos::percpu::allocate(i, apic_id as u32);
    }
    let bsp_index = acpi
        .cpu_apic_ids
        .iter()
        .position(|&a| a as u32 == bsp_apic)
        .unwrap_or(0);
    blos::percpu::install(bsp_index);
    blos::smp::boot_aps(
        &acpi,
        &mut mapper,
        &mut frame_allocator,
        boot_info.physical_memory_offset,
    );
    boot_log!(
        "SMP: {} / {} cores online",
        blos::smp::CPUS_ONLINE.load(core::sync::atomic::Ordering::SeqCst),
        acpi.cpu_apic_ids.len()
    );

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
