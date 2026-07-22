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
pub mod ahci;
pub mod allocator;
pub mod apic;
pub mod ata;
pub mod blockfs;
pub mod config;
pub mod crypto;
pub mod diskfs;
pub mod env;
pub mod fd;
pub mod fs;
pub mod gdt;
pub mod interrupts;
pub mod linux;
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
pub mod tls;
pub mod topology;
pub mod user;
pub mod userland;
pub mod vga_buffer;
pub mod watchdog;
pub mod xhci;

pub use bootloader_api::{entry_point, BootInfo};

/// The compile-time bootloader configuration baked into every kernel/test binary (via
/// [`entry_point!`]). Two things matter:
///
/// * **`physical_memory = Dynamic`** — map all physical RAM at a bootloader-chosen offset, exactly
///   as the old `map_physical_memory` feature did, so the kernel can reach any frame.
/// * **`dynamic_range_start = 0xFFFF_8000_0000_0000`, `dynamic_range_end = 0xFFFF_C000_0000_0000`**
///   — confine *all* of the bootloader's own dynamic mappings (physical-memory window, kernel
///   stack, boot info, framebuffer) to a fixed high-half band, `[0xFFFF_8000_0000_0000,
///   0xFFFF_C000_0000_0000)`. The kernel image itself is higher-half (linked at
///   `0xFFFF_FFFF_8000_0000`), and the kernel-managed heap/MMIO band sits directly above the
///   bootloader's ceiling (kernel heap at `0xFFFF_C000_0000_0000`, device MMIO at
///   `0xFFFF_D000_0000_0000`). Userspace owns the entire low half — every process's address space
///   claims low canonical addresses (see [`process`]).
pub const BOOT_CONFIG: bootloader_api::BootloaderConfig = {
    let mut c = bootloader_api::BootloaderConfig::new_default();
    c.mappings.physical_memory = Some(bootloader_api::config::Mapping::Dynamic);
    c.mappings.dynamic_range_start = Some(0xFFFF_8000_0000_0000);
    c.mappings.dynamic_range_end = Some(0xFFFF_C000_0000_0000);
    c.kernel_stack_size = 512 * 1024;
    c
};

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
    enable_sse();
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

/// Enable SSE on this core (`CR0.MP=1`, `CR0.EM=0`, `CR0.TS=0`, `CR4.OSFXSR=1`, `CR4.OSXMMEXCPT=1`)
/// so **userspace** SSE instructions execute instead of faulting. The kernel itself is built
/// `+soft-float` (no XMM — see `x86_64-blos.json`), but the Linux-personality binaries we run are
/// ordinary SSE-using code (any x86_64 libc/`std` uses `movaps`/`pxor`/… pervasively). Firmware left
/// SSE enabled on the BSP, which is why single-threaded Linux programs ran there; but the AP
/// trampoline ([`crate::smp`]) only turns on CR4.PAE, so a userspace thread scheduled onto an AP
/// (Cornerstone 3 places clone-threads cross-core) hit its first XMM instruction with SSE disabled
/// and #UD/#NM'd into a double fault. Enabling it uniformly on every core — BSP and AP — fixes that
/// and makes the invariant explicit rather than firmware-dependent. Idempotent.
pub fn enable_sse() {
    use x86_64::registers::control::{Cr0, Cr0Flags, Cr4, Cr4Flags};
    // SAFETY: clears CR0.EM (SSE would otherwise #UD) and CR0.TS (would #NM), sets CR0.MP, and sets
    // CR4.OSFXSR (OS uses FXSAVE/FXRSTOR) + CR4.OSXMMEXCPT (unmasked SIMD FP exceptions). The kernel
    // uses no XMM state itself, so this only affects whether ring-3 SSE runs; it never weakens any
    // protection. Idempotent — firmware already set this on the BSP.
    unsafe {
        Cr0::update(|f| {
            f.remove(Cr0Flags::EMULATE_COPROCESSOR | Cr0Flags::TASK_SWITCHED);
            f.insert(Cr0Flags::MONITOR_COPROCESSOR);
        });
        Cr4::update(|f| f.insert(Cr4Flags::OSFXSR | Cr4Flags::OSXMMEXCPT_ENABLE));
    }
}

/// Bring the filesystem up for a boot: restore the persisted overlay from disk (a no-op on a
/// fresh or diskless boot), then (re)install the kernel's own baked-in programs so system
/// binaries are always the current version, and finally ensure the standard directories and a
/// default `/etc/motd` exist (only creating the motd if the overlay didn't already carry one, so
/// a user's edit survives). Returns the number of overlay bytes restored, if any.
///
/// Requires the heap, the block device, and the global mapper/allocator to be up. Shared by the
/// kernel entry point and `tests/persist.rs`, so "what a boot does to the filesystem" lives in
/// exactly one place.
pub fn boot_filesystem() -> Option<usize> {
    // A blank/foreign disk (NoImage) simply has nothing to restore; a real disk fault is swallowed
    // too — the base install below still yields a working system, and callers that need to
    // distinguish can probe `blockfs::available()` / `blockfs::load()` directly.
    let restored = blockfs::available().then(|| blockfs::load().ok()).flatten();
    userland::install();
    let _ = fs::mkdir_all("/etc");
    let _ = fs::mkdir_all("/tmp");
    if !fs::exists("/etc/motd") {
        let _ = fs::write("/etc/motd", b"Welcome to BlOS - a from-scratch Rust OS.\n");
    }
    restored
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

// Entry point used when the crate itself is built as a test binary (`cargo test`):
// `test_kernel_main` brings up interrupts, paging, and the heap so unit tests can allocate.
#[cfg(test)]
entry_point!(test_kernel_main, config = &BOOT_CONFIG);

#[cfg(test)]
fn test_kernel_main(boot_info: &'static mut BootInfo) -> ! {
    use x86_64::VirtAddr;
    let boot_info: &'static BootInfo = boot_info;
    init();
    let phys_off = boot_info
        .physical_memory_offset
        .into_option()
        .expect("no physical-memory mapping");
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_off)) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap init failed");
    let acpi = acpi::discover_at(phys_off, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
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
