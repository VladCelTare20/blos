//! BlOS — a lightweight, secure, fast, customizable `#![no_std]` x86_64 kernel.
//!
//! This crate is compiled both as the kernel binary (via `src/main.rs`) and as a
//! test harness: `cargo test` builds each test as its own bootable image and runs
//! it under QEMU, reporting results over the serial port and exiting via the
//! `isa-debug-exit` device. See [`test_runner`].
#![no_std]
#![cfg_attr(test, no_main)]
#![feature(custom_test_frameworks)]
#![feature(abi_x86_interrupt)]
#![test_runner(crate::test_runner)]
#![reexport_test_harness_main = "test_main"]

extern crate alloc;

use core::panic::PanicInfo;

pub mod acpi;
pub mod allocator;
pub mod apic;
pub mod ata;
pub mod blockfs;
pub mod config;
pub mod fd;
pub mod fs;
pub mod gdt;
pub mod interrupts;
pub mod memory;
pub mod net;
pub mod pci;
pub mod percpu;
pub mod power;
pub mod process;
pub mod rcu;
pub mod sched;
pub mod serial;
pub mod shell;
pub mod smp;
pub mod task;
pub mod time;
pub mod topology;
pub mod user;
pub mod userland;
pub mod vga_buffer;
pub mod watchdog;

/// Exit codes handed to QEMU's `isa-debug-exit` device. QEMU reports the process
/// exit status as `(code << 1) | 1`, so `Success` surfaces as host exit code 33.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum QemuExitCode {
    Success = 0x10,
    Failed = 0x11,
}

/// Write `exit_code` to the `isa-debug-exit` port (0xf4), shutting QEMU down.
pub fn exit_qemu(exit_code: QemuExitCode) -> ! {
    use x86_64::instructions::port::Port;
    // SAFETY: 0xf4 is the iobase configured for QEMU's isa-debug-exit device; the
    // only effect of this write is to terminate the emulator with the given code.
    unsafe {
        let mut port = Port::new(0xf4);
        port.write(exit_code as u32);
    }
    // Unreachable once the device is present; hlt-loop as a defensive fallback.
    hlt_loop()
}

/// Load the CPU tables (GDT/TSS + IDT). Interrupts are enabled later, after the APIC is
/// brought up (see [`apic::init`]).
pub fn init() {
    enable_no_execute();
    enable_write_protect();
    gdt::init();
    interrupts::init_idt();
    user::syscall_init();
}

/// Enable EFER.NXE on this core so the page tables' no-execute (NX) bit is honoured — the basis
/// for W^X (writable user pages are mapped non-executable). Application processors enable it in
/// their trampoline; this covers the bootstrap processor.
fn enable_no_execute() {
    use x86_64::registers::model_specific::{Efer, EferFlags};
    // SAFETY: only sets NXE; existing entries have bit 63 clear, so nothing becomes non-executable
    // unexpectedly. Idempotent.
    unsafe {
        Efer::update(|f| f.insert(EferFlags::NO_EXECUTE_ENABLE));
    }
}

/// Enable CR0.WP on this core so **supervisor** (ring-0) writes honour page read-only bits. This
/// is the basis for copy-on-write `fork`: a forked page is shared read-only, and a kernel write to
/// it (e.g. a syscall filling the process's buffer) must trap into the COW handler rather than
/// silently scribbling the frame the parent still shares. The bootloader sets WP on the BSP only,
/// so every AP must set it too ([`crate::smp`]). Idempotent, and only ever strengthens protection.
pub fn enable_write_protect() {
    use x86_64::registers::control::{Cr0, Cr0Flags};
    // SAFETY: sets WP; read-only pages become read-only for ring 0 as well, never the reverse.
    unsafe {
        Cr0::update(|f| f.insert(Cr0Flags::WRITE_PROTECT));
    }
}

/// Park the CPU efficiently, waking only for interrupts. Never returns.
pub fn hlt_loop() -> ! {
    loop {
        x86_64::instructions::hlt();
    }
}

/// A test that reports its own name and `[ok]` status over serial before/after running.
pub trait Testable {
    fn run(&self);
}

impl<T: Fn()> Testable for T {
    fn run(&self) {
        serial_print!("{}...\t", core::any::type_name::<T>());
        self();
        serial_println!("[ok]");
    }
}

/// Custom test runner: run every collected `#[test_case]`, then signal success to QEMU.
pub fn test_runner(tests: &[&dyn Testable]) {
    serial_println!("Running {} tests", tests.len());
    for test in tests {
        test.run();
    }
    exit_qemu(QemuExitCode::Success);
}

/// Shared panic handler for test binaries: report the failure and exit non-zero.
pub fn test_panic_handler(info: &PanicInfo) -> ! {
    serial_println!("[failed]\n");
    serial_println!("Error: {}\n", info);
    exit_qemu(QemuExitCode::Failed);
}

/// Entry point used when the crate itself is built as a test binary (`cargo test`).
/// Brings up interrupts, paging, and the heap so unit tests can allocate.
#[cfg(test)]
use bootloader::{entry_point, BootInfo};

#[cfg(test)]
entry_point!(test_kernel_main);

#[cfg(test)]
fn test_kernel_main(boot_info: &'static BootInfo) -> ! {
    use x86_64::VirtAddr;
    init();
    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset);
    let mut mapper = unsafe { memory::init(phys_mem_offset) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_map) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap init failed");
    let acpi = acpi::discover(boot_info.physical_memory_offset).expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut frame_allocator);
    x86_64::instructions::interrupts::enable();
    test_main();
    hlt_loop();
}

#[cfg(test)]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    test_panic_handler(info)
}
