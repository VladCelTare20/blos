//! IO-APIC: routes external device IRQs (GSIs) to Local-APIC interrupt vectors.

use core::sync::atomic::{AtomicU64, Ordering};

/// Virtual base of the mapped IO-APIC MMIO page.
static IOAPIC_BASE: AtomicU64 = AtomicU64::new(0);

/// Record the virtual address the IO-APIC MMIO page was mapped to.
pub fn set_base(virt: u64) {
    IOAPIC_BASE.store(virt, Ordering::Relaxed);
}

/// Write an IO-APIC register through the index (IOREGSEL, +0x00) / data (IOWIN, +0x10) pair.
///
/// # Safety
/// The base must be set/mapped; `index` must be a valid IO-APIC register index.
unsafe fn write_reg(index: u32, value: u32) {
    let base = IOAPIC_BASE.load(Ordering::Relaxed);
    (base as *mut u32).write_volatile(index);
    ((base + 0x10) as *mut u32).write_volatile(value);
}

/// Route interrupt input `gsi` to `vector` on `dest_apic_id` (fixed delivery, physical
/// destination, active-high, edge-triggered, unmasked).
pub fn set_irq(gsi: u8, vector: u8, dest_apic_id: u8) {
    // Redirection entry `gsi` occupies register index (0x10 + 2*gsi) [low] and +1 [high].
    let index = 0x10 + 2 * gsi as u32;
    let low = vector as u32;
    let high = (dest_apic_id as u32) << 24;
    // SAFETY: writes one redirection-table entry; the high (destination) half is written
    // before the low half so the entry is coherent when it becomes unmasked.
    unsafe {
        write_reg(index + 1, high);
        write_reg(index, low);
    }
}
