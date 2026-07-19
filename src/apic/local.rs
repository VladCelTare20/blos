//! Local APIC: per-core interrupt controller, in either **xAPIC** (MMIO) or **x2APIC**
//! (MSR) access mode.
//!
//! The mode is chosen once per core at init: x2APIC is preferred when the CPU supports it
//! (CPUID.01H:ECX[21]) because MSR access is faster than MMIO, needs no page mapping, and
//! scales past 255 cores; otherwise we fall back to xAPIC through a shared MMIO page. Every
//! register access routes through [`read`]/[`write`], which pick the mechanism from the
//! global [`X2APIC`] flag, so the rest of the kernel is mode-agnostic.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use x86_64::registers::model_specific::Msr;

/// Virtual base of the mapped LAPIC MMIO page (xAPIC mode only; set by `apic::init`).
static LAPIC_BASE: AtomicU64 = AtomicU64::new(0);
/// True once this machine is running in x2APIC (MSR) mode; false = xAPIC (MMIO).
static X2APIC: AtomicBool = AtomicBool::new(false);

// Canonical xAPIC MMIO register offsets. In x2APIC mode each maps to MSR `0x800 + off/0x10`.
const REG_ID: u64 = 0x20;
const REG_EOI: u64 = 0xB0;
const REG_SVR: u64 = 0xF0;
const REG_TPR: u64 = 0x80;
const REG_ICR_LOW: u64 = 0x300;
const REG_ICR_HIGH: u64 = 0x310;
const REG_LVT_TIMER: u64 = 0x320;
const REG_TIMER_INIT: u64 = 0x380;
const REG_TIMER_CUR: u64 = 0x390;
const REG_TIMER_DIV: u64 = 0x3E0;

/// LVT timer mode/mask bits.
const TIMER_TSC_DEADLINE: u32 = 0b10 << 17; // LVT timer mode field = TSC-deadline
const TIMER_MASKED: u32 = 1 << 16;
const DIVIDE_BY_16: u32 = 0x3;
/// IA32_TSC_DEADLINE: write an absolute TSC value; the timer fires once when TSC reaches it.
const MSR_TSC_DEADLINE: u32 = 0x6E0;

/// IA32_APIC_BASE and its mode bits.
const IA32_APIC_BASE: u32 = 0x1B;
const APIC_BASE_GLOBAL_ENABLE: u64 = 1 << 11; // xAPIC global enable
const APIC_BASE_X2APIC_ENABLE: u64 = 1 << 10; // x2APIC (extended) enable
/// The x2APIC ICR is a single 64-bit MSR (no separate high/low, no delivery-status poll).
const MSR_X2APIC_ICR: u32 = 0x830;

#[inline]
fn is_x2apic() -> bool {
    X2APIC.load(Ordering::Relaxed)
}

/// Whether the local APIC is running in x2APIC (MSR) mode.
pub fn in_x2apic_mode() -> bool {
    is_x2apic()
}

#[inline]
fn base() -> u64 {
    LAPIC_BASE.load(Ordering::Relaxed)
}

/// Map a canonical xAPIC MMIO offset to its x2APIC MSR index.
#[inline]
fn msr_for(off: u64) -> u32 {
    0x800 + (off >> 4) as u32
}

/// # Safety
/// The APIC must be initialized; `off` must be a valid register offset for the active mode.
#[inline]
unsafe fn read(off: u64) -> u32 {
    if is_x2apic() {
        Msr::new(msr_for(off)).read() as u32
    } else {
        ((base() + off) as *const u32).read_volatile()
    }
}

/// # Safety
/// The APIC must be initialized; `off` must be a valid register offset for the active mode.
#[inline]
unsafe fn write(off: u64, val: u32) {
    if is_x2apic() {
        // x2APIC registers are 32-bit; the MSR's upper half must be written as zero.
        Msr::new(msr_for(off)).write(val as u64);
    } else {
        ((base() + off) as *mut u32).write_volatile(val);
    }
}

/// Whether this CPU supports x2APIC (CPUID.01H:ECX[21]).
pub fn cpu_supports_x2apic() -> bool {
    // CPUID leaf 1 is always available on x86_64 and only reads feature bits.
    let info = core::arch::x86_64::__cpuid(1);
    info.ecx & (1 << 21) != 0
}

/// Select this core's APIC access mode: switch into x2APIC if the CPU supports it, else
/// stay in xAPIC. Call once per core (BSP and each AP) **before** [`enable`]; the mode is
/// per-core hardware state (IA32_APIC_BASE), so every core must run this itself. In xAPIC
/// mode the caller must have set the MMIO base first.
pub fn init_mode() {
    if cpu_supports_x2apic() {
        // SAFETY: setting the global-enable + x2APIC-extended bits of IA32_APIC_BASE is the
        // architected transition into x2APIC mode; it is one-way until reset, which is fine.
        unsafe {
            let mut msr = Msr::new(IA32_APIC_BASE);
            msr.write(msr.read() | APIC_BASE_GLOBAL_ENABLE | APIC_BASE_X2APIC_ENABLE);
        }
        X2APIC.store(true, Ordering::SeqCst);
    }
}

/// Record the virtual address the LAPIC MMIO page was mapped to (xAPIC fallback only).
pub fn set_base(virt: u64) {
    LAPIC_BASE.store(virt, Ordering::Relaxed);
}

/// Enable this core's local APIC and accept all interrupt priorities.
pub fn enable(spurious_vector: u8) {
    // SAFETY: called after `init_mode` (and `set_base` in xAPIC mode); TPR=0 accepts all
    // priorities and the SVR's bit 8 software-enables the APIC with the given vector.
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
    let x2 = is_x2apic();
    // If the local APIC hasn't been brought up yet — no MMIO base mapped and not in x2APIC mode —
    // we're a single core running before `apic::init` (e.g. a minimal test that exercises userspace
    // without the full boot). Report the bootstrap id 0 rather than faulting on an unmapped MMIO
    // read of the ID register (offset 0x20).
    if base() == 0 && !x2 {
        return 0;
    }
    // SAFETY: reads the read-only local APIC ID register. In x2APIC the MSR holds the full
    // 32-bit ID; in xAPIC the MMIO register keeps it in the top 8 bits.
    unsafe {
        if x2 {
            read(REG_ID)
        } else {
            read(REG_ID) >> 24
        }
    }
}

/// Read the timer's current-count register (counts down from the initial count).
pub fn timer_current() -> u32 {
    // SAFETY: reads the read-only current-count register.
    unsafe { read(REG_TIMER_CUR) }
}

/// Start the LAPIC timer in **one-shot** mode on `vector` with `count` (divide-by-16): it
/// counts down once, fires, and stops. The handler re-arms it with [`rearm_oneshot`] — or
/// leaves it stopped to go tickless. Unlike TSC-deadline this needs no CPU feature, so it is
/// the portable tickless backend (and the only one under a pure-emulation TCG guest).
pub fn start_timer_oneshot(vector: u8, count: u32) {
    // SAFETY: one-shot mode is LVT timer-mode field 00; program divide, LVT, then the count.
    unsafe {
        write(REG_TIMER_DIV, DIVIDE_BY_16);
        write(REG_LVT_TIMER, vector as u32); // mode 00 = one-shot, unmasked
        write(REG_TIMER_INIT, count);
    }
}

/// Re-arm the one-shot timer for another `count` (writing the initial-count register restarts
/// the countdown). Not calling this after a fire leaves the timer stopped — tickless idle.
pub fn rearm_oneshot(count: u32) {
    // SAFETY: writing the initial-count register restarts this core's one-shot countdown.
    unsafe { write(REG_TIMER_INIT, count) };
}

/// Whether this CPU supports the LAPIC TSC-deadline timer (CPUID.01H:ECX[24]).
pub fn cpu_supports_tsc_deadline() -> bool {
    core::arch::x86_64::__cpuid(1).ecx & (1 << 24) != 0
}

/// Put the LVT timer in TSC-deadline mode on `vector` and arm the first `deadline`. The timer
/// then fires once when the TSC reaches the value in IA32_TSC_DEADLINE; the handler re-arms it
/// ([`arm_tsc_deadline`]) — or leaves it disarmed to stop ticking, the basis for tickless idle.
pub fn start_timer_tsc_deadline(vector: u8, deadline: u64) {
    // SAFETY: selects TSC-deadline mode in this core's LVT timer register.
    unsafe { write(REG_LVT_TIMER, TIMER_TSC_DEADLINE | vector as u32) };
    // The SDM requires an MFENCE between the LVT-mode write and the first arming WRMSR.
    // SAFETY: MFENCE has no operands and only orders memory.
    unsafe { core::arch::asm!("mfence", options(nostack, preserves_flags, nomem)) };
    arm_tsc_deadline(deadline);
}

/// Arm (or re-arm) the TSC-deadline timer to fire when the TSC reaches `deadline`. Writing 0
/// disarms it — no further interrupt until re-armed — which is how an idle core goes tickless.
pub fn arm_tsc_deadline(deadline: u64) {
    // SAFETY: IA32_TSC_DEADLINE is the architected deadline register once the LVT is in
    // TSC-deadline mode (guarded by `cpu_supports_tsc_deadline`).
    unsafe { Msr::new(MSR_TSC_DEADLINE).write(deadline) };
}

/// Arm the timer masked (no interrupt) in one-shot mode at the maximum count, for
/// calibration: `initial - timer_current()` after a known interval gives the tick rate.
pub fn start_calibration_countdown() {
    // SAFETY: masked one-shot at max count; produces no interrupt.
    unsafe {
        write(REG_TIMER_DIV, DIVIDE_BY_16);
        write(REG_LVT_TIMER, TIMER_MASKED); // one-shot (bits 17..18 = 0), masked
        write(REG_TIMER_INIT, u32::MAX);
    }
}

/// Delivery modes for the low half of the Interrupt Command Register.
const ICR_INIT: u32 = 0x500;
const ICR_STARTUP: u32 = 0x600;
const ICR_NMI: u32 = 0x400; // delivery mode 100 = NMI
const ICR_ASSERT: u32 = 0x4000;
const ICR_LEVEL: u32 = 0x8000;

/// Whether the last xAPIC IPI is still being delivered (ICR-low bit 12 = send pending).
fn ipi_pending() -> bool {
    // SAFETY: reads the ICR-low delivery-status bit (xAPIC only).
    unsafe { read(REG_ICR_LOW) & (1 << 12) != 0 }
}

/// Send an IPI to `dest_apic_id` with the given ICR-low flags, waiting for delivery.
fn send_ipi(dest_apic_id: u8, icr_low: u32) {
    if is_x2apic() {
        // One atomic 64-bit ICR write: full 32-bit destination in the high dword. WRMSR is
        // synchronous, so there is no send-pending bit to poll.
        // SAFETY: MSR_X2APIC_ICR is the architected x2APIC ICR in x2APIC mode.
        unsafe { Msr::new(MSR_X2APIC_ICR).write(((dest_apic_id as u64) << 32) | icr_low as u64) };
    } else {
        // SAFETY: writing ICR_HIGH (destination) then ICR_LOW issues the IPI; the low write
        // triggers delivery. Spin until the pending bit clears before the next IPI.
        unsafe {
            write(REG_ICR_HIGH, (dest_apic_id as u32) << 24);
            write(REG_ICR_LOW, icr_low);
        }
        while ipi_pending() {
            core::hint::spin_loop();
        }
    }
}

/// Send the INIT IPI (assert) to an AP.
pub fn send_init(dest_apic_id: u8) {
    send_ipi(dest_apic_id, ICR_INIT | ICR_ASSERT | ICR_LEVEL);
}

/// Send a STARTUP IPI (SIPI) pointing the AP at the trampoline page `vector` (phys >> 12).
pub fn send_sipi(dest_apic_id: u8, vector: u8) {
    send_ipi(dest_apic_id, ICR_STARTUP | ICR_ASSERT | vector as u32);
}

/// Send a fixed-delivery inter-processor interrupt (used to wake a parked core).
pub fn send_fixed_ipi(dest_apic_id: u8, vector: u8) {
    send_ipi(dest_apic_id, ICR_ASSERT | vector as u32);
}

/// Send a non-maskable inter-processor interrupt — reaches a core even when it is running
/// with interrupts masked, so the watchdog can break into a wedged one.
pub fn send_nmi(dest_apic_id: u8) {
    send_ipi(dest_apic_id, ICR_NMI | ICR_ASSERT);
}
