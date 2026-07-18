//! Hardlockup watchdog: detect a core wedged with interrupts masked — which the LAPIC timer
//! cannot preempt — and break into it with a non-maskable interrupt.
//!
//! A healthy core keeps advancing its scheduler-loop liveness heartbeat, even while running a
//! CPU-bound thread (the executor is time-sliced back in). A core stuck in a loop with
//! interrupts disabled stops advancing it and is not parked. [`scan`] watches for that across
//! passes and, after a few consecutive stalls, NMIs the culprit — reaching it even with
//! interrupts masked and recording where it was stuck in [`crate::interrupts::NMI_LAST_RIP`].
//!
//! `scan` is a reusable pass; a driver calls it periodically (spacing passes out in wall-clock
//! so a healthy core has time to advance). It skips the calling core, which is alive by virtue
//! of running the scan.

use crate::apic;
use crate::percpu::MAX_CPUS;
use crate::sched::runtime;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

static LAST_BEAT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static STRIKES: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// Consecutive stalled passes before a core is declared hung.
pub const HUNG_STRIKES: u32 = 3;

/// One watchdog pass over the cores with APIC ids `apic_ids` (indexed by cpu_index). A
/// non-parked core (other than the caller) whose heartbeat has not advanced since the previous
/// pass earns a strike; on reaching [`HUNG_STRIKES`] it is declared hung, NMI'd, and returned
/// as `Some(cpu_index)`.
pub fn scan(apic_ids: &[u8]) -> Option<usize> {
    let me = apic::local::id() as u8;
    let mut hung = None;
    for (cpu, &apic) in apic_ids.iter().enumerate() {
        if apic == me {
            continue; // the core running the scan is alive by definition
        }
        let beat = runtime::heartbeat(cpu);
        let last = LAST_BEAT[cpu].swap(beat, Ordering::Relaxed);
        // A moved heartbeat, a parked core, or the very first pass (last == 0) all clear.
        if beat != last || last == 0 || runtime::is_parked(cpu) {
            STRIKES[cpu].store(0, Ordering::Relaxed);
            continue;
        }
        let strikes = STRIKES[cpu].fetch_add(1, Ordering::Relaxed) + 1;
        if strikes >= HUNG_STRIKES {
            STRIKES[cpu].store(0, Ordering::Relaxed);
            apic::local::send_nmi(apic);
            hung = Some(cpu);
        }
    }
    hung
}
