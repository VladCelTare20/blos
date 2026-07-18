//! Local APIC (xAPIC MMIO mode): per-core interrupt controller. All cores share the
//! same MMIO virtual base; each access is routed by the CPU to the executing core's own
//! APIC, so a single mapping serves every core.

use core::sync::atomic::{AtomicU64, Ordering};

/// Virtual base of the mapped LAPIC MMIO page (set once by `apic::init`).
static LAPIC_BASE: AtomicU64 = AtomicU64::new(0);

const REG_ID: u64 = 0x20;
const REG_EOI: u64 = 0xB0;
const REG_SVR: u64 = 0xF0;
const REG_TPR: u64 = 0x80;
const REG_ICR_LOW: u64 = 0x300;
const REG_ICR_HIGH: u64 = 0x310;
const REG_LVT_TIMER: u64 = 0x320;
const REG_TIMER_INIT: u64 = 0x380;
const REG_TIMER_DIV: u64 = 0x3E0;

#[inline]
fn base() -> u64 {
    LAPIC_BASE.load(Ordering::Relaxed)
}

/// # Safety
/// The LAPIC base must have been set and mapped; `off` must be a valid register offset.
#[inline]
unsafe fn read(off: u64) -> u32 {
    ((base() + off) as *const u32).read_volatile()
}

/// # Safety
/// The LAPIC base must have been set and mapped; `off` must be a valid register offset.
#[inline]
unsafe fn write(off: u64, val: u32) {
    ((base() + off) as *mut u32).write_volatile(val);
}

/// Record the virtual address the LAPIC MMIO page was mapped to.
pub fn set_base(virt: u64) {
    LAPIC_BASE.store(virt, Ordering::Relaxed);
}

/// Enable this core's local APIC and accept all interrupt priorities.
pub fn enable(spurious_vector: u8) {
    // SAFETY: called after `set_base`; TPR=0 accepts all priorities and the SVR's bit 8
    // software-enables the APIC with the given spurious vector.
    unsafe {
        write(REG_TPR, 0);
        write(REG_SVR, 0x100 | spurious_vector as u32);
    }
}

/// Signal end-of-interrupt to the local APIC. Safe to call from an interrupt handler.
pub fn eoi() {
    // SAFETY: writing 0 to the EOI register is the defined end-of-interrupt signal.
    unsafe { write(REG_EOI, 0) }
}

/// This core's APIC ID.
pub fn id() -> u32 {
    // SAFETY: reads the read-only local APIC ID register.
    unsafe { read(REG_ID) >> 24 }
}

/// Start the LAPIC timer in periodic mode on `vector` with the given initial count
/// (divide-by-16). The exact frequency is uncalibrated but stable — fine for a tick.
pub fn start_timer(vector: u8, initial_count: u32) {
    const PERIODIC: u32 = 1 << 17;
    const DIVIDE_BY_16: u32 = 0x3;
    // SAFETY: programs this core's LVT timer, divide config, and initial count.
    unsafe {
        write(REG_TIMER_DIV, DIVIDE_BY_16);
        write(REG_LVT_TIMER, PERIODIC | vector as u32);
        write(REG_TIMER_INIT, initial_count);
    }
}

/// Delivery modes for the low half of the Interrupt Command Register.
const ICR_INIT: u32 = 0x500;
const ICR_STARTUP: u32 = 0x600;
const ICR_ASSERT: u32 = 0x4000;
const ICR_LEVEL: u32 = 0x8000;

/// Send an IPI to `dest_apic_id` with the given ICR-low flags (used for AP startup).
fn send_ipi(dest_apic_id: u8, icr_low: u32) {
    // SAFETY: writing ICR_HIGH (destination) then ICR_LOW issues the IPI atomically;
    // the low write triggers delivery.
    unsafe {
        write(REG_ICR_HIGH, (dest_apic_id as u32) << 24);
        write(REG_ICR_LOW, icr_low);
    }
}

/// Whether the last IPI is still being delivered (ICR-low bit 12 = send pending).
fn ipi_pending() -> bool {
    // SAFETY: reads the ICR-low delivery-status bit.
    unsafe { read(REG_ICR_LOW) & (1 << 12) != 0 }
}

/// Send the INIT IPI (assert) to an AP.
pub fn send_init(dest_apic_id: u8) {
    send_ipi(dest_apic_id, ICR_INIT | ICR_ASSERT | ICR_LEVEL);
    while ipi_pending() {
        core::hint::spin_loop();
    }
}

/// Send a STARTUP IPI (SIPI) pointing the AP at the trampoline page `vector` (phys >> 12).
pub fn send_sipi(dest_apic_id: u8, vector: u8) {
    send_ipi(dest_apic_id, ICR_STARTUP | ICR_ASSERT | vector as u32);
    while ipi_pending() {
        core::hint::spin_loop();
    }
}

/// Send a fixed-delivery inter-processor interrupt (used to wake a parked core).
pub fn send_fixed_ipi(dest_apic_id: u8, vector: u8) {
    send_ipi(dest_apic_id, ICR_ASSERT | vector as u32);
    while ipi_pending() {
        core::hint::spin_loop();
    }
}
