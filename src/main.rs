//! BlOS kernel binary entry point.
#![no_std]
#![no_main]

extern crate alloc;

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

    // Build the multi-core runtime: one work-stealing deque per core, placed into each
    // core's per-CPU block. Then boot the Application Processors — they join the runtime.
    let bsp_apic = apic::local::id();
    let num_cpus = acpi.cpu_apic_ids.len();
    let workers = blos::sched::runtime::init(&acpi.cpu_apic_ids, &acpi.numa_affinities);
    for ((i, &apic_id), worker) in acpi.cpu_apic_ids.iter().enumerate().zip(workers) {
        blos::percpu::allocate(i, apic_id as u32, worker, num_cpus);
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
    let cores = blos::smp::CPUS_ONLINE.load(core::sync::atomic::Ordering::SeqCst);
    boot_log!("SMP: {} / {} cores online", cores, acpi.cpu_apic_ids.len());

    // Bring up the network card, if present.
    if blos::net::init(
        &mut mapper,
        &mut frame_allocator,
        boot_info.physical_memory_offset,
    ) {
        if let Some(m) = blos::net::mac() {
            println!(
                "eth0: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            );
        }
    }

    // Publish the mapper + frame allocator globally so the shell (and boot filesystem restore) can
    // load programs and reclaim frames.
    blos::memory::install_global(mapper, frame_allocator, boot_info.physical_memory_offset);

    // Bring up the AHCI (SATA) controller, if the machine has one. DMA-based modern storage
    // alongside the legacy ATA PIO driver; needs the global memory manager (above) for DMA frames.
    if blos::ahci::init() {
        boot_log!("ahci: SATA disk online (DMA)");
    }

    // Bring the filesystem up: restore anything the user installed in a previous boot from the
    // disk, (re)install the kernel's own baked-in programs into /bin, and ensure the standard
    // directories exist. Persisted installs survive reboot; system binaries stay current.
    match blos::boot_filesystem() {
        Some(n) => boot_log!("blockfs: restored {n} bytes of persisted files from disk"),
        None => boot_log!("blockfs: no persisted image (fresh filesystem)"),
    }

    boot_log!("BlOS: kernel initialized");
    println!("ready — {cores} cores.");

    // Spawn the foreground task, then join this core to the work-stealing runtime.
    #[cfg(feature = "shell")]
    blos::sched::runtime::spawn(blos::shell::run());
    #[cfg(not(feature = "shell"))]
    blos::sched::runtime::spawn(blos::task::keyboard::print_keypresses());
    blos::sched::runtime::run(bsp_index);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Panics are always reported over serial, regardless of the `serial-log` feature.
    serial_println!("KERNEL PANIC: {}", info);
    println!("KERNEL PANIC: {}", info);
    hlt_loop();
}
