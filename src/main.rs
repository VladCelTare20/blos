//! BlOS kernel binary entry point.
#![no_std]
#![no_main]

extern crate alloc;

use blos::{acpi, allocator, apic, hlt_loop, memory, println, serial_println};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

/// Boot diagnostic over serial, compiled out unless the `serial-log` feature is on.
macro_rules! boot_log {
    ($($arg:tt)*) => {{
        #[cfg(feature = "serial-log")]
        serial_println!($($arg)*);
    }};
}

entry_point!(kernel_main, config = &blos::BOOT_CONFIG);

/// Typed kernel entry: the bootloader (UEFI, via bootloader 0.11) hands us a `BootInfo` with the
/// physical-memory offset, memory regions, a linear framebuffer, and the ACPI RSDP address. We
/// bring up interrupts, paging, and the heap, then hand the CPU to the async executor.
fn kernel_main(boot_info: &'static mut BootInfo) -> ! {
    // Install the framebuffer console first, so the boot banner and everything after render on
    // screen. Take the framebuffer out of the boot info before downgrading to a shared reference.
    if let Some(fb) = boot_info.framebuffer.take() {
        blos::vga_buffer::init(fb);
    }
    // Downgrade the exclusive handoff to a shared 'static reference: the frame allocator and ACPI
    // both borrow fields for the whole kernel lifetime, and nothing mutates the boot info.
    let boot_info: &'static BootInfo = boot_info;

    boot_log!("BlOS v{} — booting", env!("CARGO_PKG_VERSION"));
    println!("BlOS v{}", env!("CARGO_PKG_VERSION"));
    println!("a lightweight, secure, fast x86_64 kernel");

    blos::init();

    let phys_off = boot_info
        .physical_memory_offset
        .into_option()
        .expect("bootloader did not map physical memory");
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_off)) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap initialization failed");

    let acpi = acpi::discover_at(phys_off, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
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
    blos::smp::boot_aps(&acpi, &mut mapper, &mut frame_allocator, phys_off);
    let cores = blos::smp::CPUS_ONLINE.load(core::sync::atomic::Ordering::SeqCst);
    boot_log!("SMP: {} / {} cores online", cores, acpi.cpu_apic_ids.len());

    // Bring up the network card, if present.
    if blos::net::init(&mut mapper, &mut frame_allocator, phys_off) {
        if let Some(m) = blos::net::mac() {
            println!(
                "eth0: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            );
        }
    }

    // Publish the mapper + frame allocator globally so the shell (and boot filesystem restore) can
    // load programs and reclaim frames.
    blos::memory::install_global(mapper, frame_allocator, phys_off);

    // Bring up the AHCI (SATA) controller, if the machine has one. DMA-based modern storage
    // alongside the legacy ATA PIO driver; needs the global memory manager (above) for DMA frames.
    if blos::ahci::init() {
        boot_log!("ahci: SATA disk online (DMA)");
    }

    // Bring up the USB (xHCI) controller and its HID keyboard, if present. On real hardware and
    // modern QEMU there is no PS/2 keyboard; USB is the input path.
    if blos::xhci::init() {
        boot_log!("xhci: USB HID keyboard online");
        println!("usb: keyboard ready");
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

    // If a USB keyboard was enumerated, poll it so its reports reach the keyboard queue.
    if blos::xhci::keyboard_present() {
        blos::sched::runtime::spawn(blos::xhci::poll_task());
    }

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
