//! Read-Copy-Update (QSBR flavour) — scalable synchronisation for read-mostly data.
//!
//! Readers take **no locks**: [`read_lock`] just disables preemption so the reader runs to
//! completion on one core, then loads the protected pointer. A writer publishes a new version
//! and calls [`synchronize`], which blocks until a *grace period* elapses — a span after which
//! every core has passed through a quiescent state — and only then frees the old version, so
//! no reader can still hold it.
//!
//! Grace periods are detected with a per-core **dynticks** counter (à la Linux `rcu_dynticks`),
//! which is odd when the core is active (may hold RCU references) and even when it is idle (an
//! extended quiescent state, holding nothing). A core advances the counter by 2 at each
//! quiescent point ([`quiescent_state`], called from the scheduler loop outside any read
//! section) and by 1 on each idle transition. A reader, being non-preemptible, cannot advance
//! the counter mid-section — so if the counter has moved (or was even) since a snapshot, that
//! core holds no reference taken before the snapshot.
//!
//! Correctness rests on read sections being non-preemptible (so the counter is frozen while a
//! reference is held) — see [`crate::sched::thread::preempt_disable`].

use crate::percpu::MAX_CPUS;
use crate::sched::thread::{preempt_disable, preempt_enable};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Per-core dynticks counter. Starts odd (active). Indexed by `cpu_index`.
static DYNTICKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(1) }; MAX_CPUS];
/// Number of online cores participating in grace periods (0 ⇒ RCU not started; synchronize is
/// then a no-op, correct for the single-threaded boot phase).
static NUM_CPUS: AtomicUsize = AtomicUsize::new(0);

/// Start RCU for `num_cpus` cores. Call once, before the scheduler runs.
pub fn init(num_cpus: usize) {
    NUM_CPUS.store(num_cpus, Ordering::SeqCst);
}

/// Enter an RCU read-side critical section: preemption off, so this core can't report a
/// quiescent state (advance its dynticks) while a reference is held. Returns a guard.
#[must_use = "the read section ends when the guard is dropped"]
pub fn read_lock() -> ReadGuard {
    preempt_disable();
    ReadGuard(())
}

/// Guard for an RCU read-side critical section; ends the section on drop.
pub struct ReadGuard(());

impl Drop for ReadGuard {
    fn drop(&mut self) {
        preempt_enable();
    }
}

/// Report a quiescent state for `cpu_index`: the core holds no RCU references right now.
/// Advance the counter by 2 (parity preserved: an active core stays active but visibly moves).
/// Call from the scheduler loop, outside any read section.
pub fn quiescent_state(cpu_index: usize) {
    if cpu_index < MAX_CPUS {
        DYNTICKS[cpu_index].fetch_add(2, Ordering::Release);
    }
}

/// Mark `cpu_index` as entering an extended quiescent state (idle): odd → even.
pub fn enter_idle(cpu_index: usize) {
    if cpu_index < MAX_CPUS {
        DYNTICKS[cpu_index].fetch_add(1, Ordering::Release);
    }
}

/// Mark `cpu_index` as leaving idle (even → odd). Must complete before the core touches any
/// RCU-protected data, so the Acquire pairs with a writer's Release.
pub fn exit_idle(cpu_index: usize) {
    if cpu_index < MAX_CPUS {
        DYNTICKS[cpu_index].fetch_add(1, Ordering::Acquire);
    }
}

/// Whether a core that showed `snapshot` at the grace period's start has since passed through
/// a quiescent state: it was already idle (even), or its counter has moved (advanced past a
/// read section, or transitioned idle). Pure — the heart of grace-period detection.
fn passed_quiescent(snapshot: u64, current: u64) -> bool {
    snapshot.is_multiple_of(2) || current != snapshot
}

/// Grace-period wait, with the calling core given explicitly. `self_cpu` is treated as already
/// quiescent — the caller must not be in a read section (a documented precondition of
/// [`synchronize`]) — and is not waited on, which matters because the caller is blocked here
/// and so cannot itself report a quiescent state.
fn synchronize_inner(self_cpu: Option<usize>, mut spin: impl FnMut()) {
    let n = NUM_CPUS.load(Ordering::Acquire);
    // Snapshot every core's dynticks (Acquire: order our later frees after readers' loads).
    let mut snapshots = [0u64; MAX_CPUS];
    for (cpu, snap) in snapshots.iter_mut().enumerate().take(n) {
        if Some(cpu) != self_cpu {
            *snap = DYNTICKS[cpu].load(Ordering::Acquire);
        }
    }
    // Wait for each still-active core (except ourselves) to move on.
    for (cpu, &snap) in snapshots.iter().enumerate().take(n) {
        if Some(cpu) == self_cpu {
            continue;
        }
        while !passed_quiescent(snap, DYNTICKS[cpu].load(Ordering::Acquire)) {
            spin();
        }
    }
}

/// Block until a grace period elapses: every online core has passed through a quiescent state
/// since the call. After this returns, no reader still holds a reference published before it,
/// so a writer may reclaim the old version. `spin` runs while waiting (e.g. to yield). Must
/// not be called from inside a read section.
pub fn synchronize_with(spin: impl FnMut()) {
    let self_cpu = crate::percpu::current().map(|c| c.cpu_index);
    synchronize_inner(self_cpu, spin);
}

/// [`synchronize_with`] using a plain spin loop as the wait.
pub fn synchronize() {
    synchronize_with(core::hint::spin_loop);
}

#[cfg(test)]
mod tests {
    use super::{passed_quiescent, synchronize_inner, DYNTICKS, NUM_CPUS};
    use core::sync::atomic::Ordering;

    #[test_case]
    fn passed_quiescent_rules() {
        // Idle at snapshot (even) → immediately quiescent.
        assert!(passed_quiescent(4, 4));
        // Active, unchanged → not yet.
        assert!(!passed_quiescent(3, 3));
        // Active, advanced by a quiescent report (+2) → quiescent.
        assert!(passed_quiescent(3, 5));
        // Active, went idle (+1) → quiescent.
        assert!(passed_quiescent(3, 4));
        // Active, went idle then active (+2, back to odd but moved) → quiescent.
        assert!(passed_quiescent(3, 5));
    }

    #[test_case]
    fn synchronize_completes_instantly_when_all_cores_idle() {
        // Every core even (idle) at snapshot ⇒ already quiescent ⇒ no waiting.
        NUM_CPUS.store(3, Ordering::SeqCst);
        DYNTICKS[0].store(6, Ordering::SeqCst);
        DYNTICKS[1].store(8, Ordering::SeqCst);
        DYNTICKS[2].store(2, Ordering::SeqCst);
        synchronize_inner(None, || panic!("all cores idle ⇒ instant grace period"));
    }

    #[test_case]
    fn synchronize_waits_for_an_active_core_to_advance() {
        // Active core (odd, unchanged) forces the wait loop; the spin closure stands in for
        // that core reporting a quiescent state, after which synchronize must return.
        NUM_CPUS.store(1, Ordering::SeqCst);
        DYNTICKS[0].store(3, Ordering::SeqCst);
        let mut spins = 0u32;
        synchronize_inner(None, || {
            spins += 1;
            DYNTICKS[0].fetch_add(2, Ordering::SeqCst); // the core passes a quiescent state
        });
        assert!(spins >= 1, "should have waited for the active core to move");
    }

    #[test_case]
    fn zero_cpus_is_a_noop() {
        NUM_CPUS.store(0, Ordering::SeqCst);
        synchronize_inner(None, || panic!("no cores ⇒ instant grace period"));
    }
}
