//! CPU power management: MWAIT-based idle and HWP frequency control.
//!
//! * **MWAIT idle** — park in a hardware C-state instead of a bare `hlt`. MONITOR arms a
//!   watch on the core's parked flag, so a writer wakes it directly, and MWAIT's
//!   break-on-masked-interrupt bit lets the core sleep with interrupts *disabled* yet still
//!   wake on a wake IPI — closing the lost-wakeup race without needing the atomic sti;hlt.
//! * **HWP** — hand frequency selection to the hardware's autonomous P-state controller with
//!   a balanced energy/performance hint, instead of running pinned at one frequency.
//!
//! Both are CPU features guarded by CPUID; when absent (e.g. a pure-TCG guest exposes
//! neither the HWP MSRs nor, by default, MONITOR) the code degrades to `hlt` idle and leaves
//! frequency alone. `hlt` is always the correctness floor: idle never depends on MWAIT.

use core::sync::atomic::{AtomicBool, Ordering};
use x86_64::registers::model_specific::Msr;

static MWAIT_OK: AtomicBool = AtomicBool::new(false);
static HWP_OK: AtomicBool = AtomicBool::new(false);

/// MWAIT hint (EAX): target C-state 0 = C1. Deeper states are platform-specific (ACPI _CST).
const MWAIT_C1: u32 = 0;
/// MWAIT extension (ECX) bit 0: treat interrupts as break events even while masked (IF=0),
/// so a core parked with interrupts disabled still wakes on a wake IPI.
const MWAIT_BREAK_ON_MASKED_IRQ: u32 = 1;

// HWP MSRs.
const IA32_PM_ENABLE: u32 = 0x770;
const IA32_HWP_CAPABILITIES: u32 = 0x771;
const IA32_HWP_REQUEST: u32 = 0x774;

#[inline]
fn cpuid(leaf: u32) -> core::arch::x86_64::CpuidResult {
    core::arch::x86_64::__cpuid(leaf)
}

/// Whether the CPU supports MONITOR/MWAIT (CPUID.01H:ECX[3]).
pub fn mwait_supported() -> bool {
    cpuid(1).ecx & (1 << 3) != 0
}

/// Whether the CPU supports Hardware-P-states (CPUID.06H:EAX[7]).
pub fn hwp_supported() -> bool {
    cpuid(0).eax >= 6 && cpuid(6).eax & (1 << 7) != 0
}

/// Whether MWAIT idle is active on this machine.
pub fn mwait_idle_enabled() -> bool {
    MWAIT_OK.load(Ordering::Relaxed)
}

/// Whether HWP was enabled on this machine.
pub fn hwp_enabled() -> bool {
    HWP_OK.load(Ordering::Relaxed)
}

/// Detect power features and, per core, enable HWP. Call once on every core after the LAPIC
/// is up. Detection is uniform across a homogeneous machine; the HWP enable is per-core.
pub fn init() {
    MWAIT_OK.store(mwait_supported(), Ordering::SeqCst);
    if hwp_supported() {
        HWP_OK.store(true, Ordering::SeqCst);
        enable_hwp();
    }
}

/// Hand this core's frequency to the hardware P-state controller, autonomous between the
/// CPU's lowest and highest performance levels with a balanced energy/performance preference.
fn enable_hwp() {
    // SAFETY: gated by `hwp_supported`; these are the architected HWP MSRs. PM_ENABLE bit 0
    // turns HWP on (write-once per reset); HWP_REQUEST sets the operating window.
    unsafe {
        Msr::new(IA32_PM_ENABLE).write(1);
        let caps = Msr::new(IA32_HWP_CAPABILITIES).read();
        let highest = caps & 0xFF; // bits 7:0 = highest performance
        let lowest = (caps >> 24) & 0xFF; // bits 31:24 = lowest performance
                                          // HWP_REQUEST: [7:0]=min, [15:8]=max, [23:16]=desired (0 ⇒ autonomous), [31:24]=EPP.
        const EPP_BALANCED: u64 = 0x80;
        let request = lowest | (highest << 8) | (EPP_BALANCED << 24);
        Msr::new(IA32_HWP_REQUEST).write(request);
    }
}

/// Arm MONITOR on `addr` (no-op without MWAIT). Call with interrupts disabled, *before* the
/// final work re-check, so a write to `addr` between here and [`enter_idle`] cancels the idle.
#[inline]
pub fn arm_idle_monitor(addr: *const u8) {
    if MWAIT_OK.load(Ordering::Relaxed) {
        // SAFETY: MONITOR arms address monitoring on this core; ECX (extensions) / EDX
        // (hints) = 0 selects the only defined behavior.
        unsafe {
            core::arch::asm!(
                "monitor",
                in("rax") addr, in("rcx") 0, in("rdx") 0,
                options(nostack, preserves_flags),
            );
        }
    }
}

/// Idle this core until a wake. With MWAIT the core enters C1 with interrupts still masked
/// (break-on-masked-interrupt ends the wait on a wake IPI); interrupts are *left disabled* on
/// return, so the caller must enable them to service the wake. Without MWAIT this is the
/// atomic enable-and-halt, which returns with interrupts enabled. Either way the caller
/// should `enable()` afterward to normalize the interrupt flag.
#[inline]
pub fn enter_idle() {
    if MWAIT_OK.load(Ordering::Relaxed) {
        // SAFETY: MWAIT enters the C1 idle state; the break-on-masked-interrupt bit guarantees
        // a wake IPI delivered with IF=0 still ends the wait, so no wake is ever lost.
        unsafe {
            core::arch::asm!(
                "mwait",
                in("eax") MWAIT_C1, in("ecx") MWAIT_BREAK_ON_MASKED_IRQ,
                options(nostack, preserves_flags),
            );
        }
    } else {
        x86_64::instructions::interrupts::enable_and_hlt();
    }
}
