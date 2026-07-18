//! APIC subsystem: replaces the legacy 8259 PIC with the Local APIC (per-core timer +
//! EOI + IPIs) and the IO-APIC (device IRQ routing). This is the interrupt substrate SMP
//! is built on.

pub mod io_apic;
pub mod local;

use crate::acpi::AcpiInfo;
use crate::interrupts::{KEYBOARD_VECTOR, SPURIOUS_VECTOR, TIMER_VECTOR};
use crate::memory;
use x86_64::structures::paging::{FrameAllocator, OffsetPageTable, Size4KiB};

/// Virtual addresses the LAPIC / IO-APIC MMIO pages are mapped to (device MMIO window).
const LAPIC_VIRT: u64 = 0x0000_6000_0000_0000;
const IOAPIC_VIRT: u64 = 0x0000_6000_0000_1000;

/// LAPIC-timer initial count (divide-by-16). Uncalibrated but gives a steady tick.
const TIMER_INITIAL_COUNT: u32 = 1_000_000;

pub use local::eoi;

/// Bring up the APIC on the bootstrap processor: map the MMIO pages, retire the 8259 PIC,
/// enable the LAPIC, route the keyboard through the IO-APIC, and start the LAPIC timer.
/// The caller enables interrupts afterwards.
pub fn init(
    acpi: &AcpiInfo,
    mapper: &mut OffsetPageTable,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
) {
    memory::map_mmio(mapper, frame_allocator, acpi.local_apic_addr, LAPIC_VIRT);
    memory::map_mmio(mapper, frame_allocator, acpi.io_apic_addr, IOAPIC_VIRT);
    local::set_base(LAPIC_VIRT);
    io_apic::set_base(IOAPIC_VIRT);

    // Remap the legacy PIC clear of the exception vectors, then fully mask it so only the
    // APIC delivers interrupts from here on.
    let mut pics = unsafe { pic8259::ChainedPics::new(32, 40) };
    // SAFETY: standard PIC init sequence followed immediately by masking every line.
    unsafe {
        pics.initialize();
        pics.disable();
    }

    local::enable(SPURIOUS_VECTOR);
    io_apic::set_irq(1, KEYBOARD_VECTOR, local::id() as u8);
    local::start_timer(TIMER_VECTOR, TIMER_INITIAL_COUNT);
}

/// Enable the LAPIC on an Application Processor and start its timer (Stage 1+).
pub fn init_ap() {
    local::enable(SPURIOUS_VECTOR);
    local::start_timer(TIMER_VECTOR, TIMER_INITIAL_COUNT);
}
