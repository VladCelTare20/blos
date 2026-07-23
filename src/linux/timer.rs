//! **The kernel timer wheel — deadline-driven wakeups at scheduler-quantum (1 ms) granularity.**
//!
//! BlOS's scheduler tick is *tickless*: [`on_timer_tick`](crate::sched::thread::on_timer_tick) only
//! re-arms the one-shot LAPIC timer while a core has a compute thread to preempt, so an idle core
//! stops ticking entirely. That is great for power, but it means a thread that parks waiting for a
//! *deadline* (rather than for another runnable thread) would never be woken — nothing re-arms the
//! timer on its behalf. The timer wheel closes that gap: it is a global, deadline-ordered queue of
//! actions, serviced from `on_timer_tick`, and it forces a core with a pending timer to keep ticking
//! at 1 kHz so every deadline fires within one quantum. This backs a real [`sleep_ns`] (hence
//! `nanosleep`), and in later tasks the futex timed-wait, `timerfd`, and all I/O timeouts.
//!
//! ## Park + wheel-wake discipline (mirrors [`crate::linux::futex`])
//! [`sleep_ns`] parks the caller exactly like an untimed `futex_wait`, with the wheel as the *sole*
//! waker. The lost-wakeup fence is the same compare-and-enqueue-under-one-lock trick: the caller
//! re-checks its deadline and calls [`block_current`](crate::sched::thread::block_current) **while
//! holding [`TIMERS`]**, then pushes its wake entry — so [`service_expired`] (which needs [`TIMERS`]
//! to pop the entry) cannot fire and unblock the caller before it is parked. On resume the caller
//! re-checks *under [`TIMERS`]* whether its entry is still queued: gone ⇒ the wheel fired it ⇒ woken;
//! still there ⇒ a spurious wake ⇒ re-park under the lock and loop. "Still queued?" is the wake
//! condition, exactly as futex uses queue membership.
//!
//! ## Lock ordering (acquire downward only)
//! ```text
//!   TIMERS  >  SCHED   (service_expired collects under TIMERS, DROPS it, then unblock)
//! ```
//! [`TIMERS`] is a **leaf** IF=0 spinlock: every critical section runs under
//! [`without_interrupts`], and the lock is **never** held across
//! [`yield_now`](crate::sched::thread::yield_now) / `block_current` beyond the single atomic
//! park-and-enqueue (which is allowed to hold it, just as `futex::arm` holds `QUEUES` across
//! `block_current`). Waking always collects handles under the lock, drops it, then `unblock`s — never
//! `unblock` with `TIMERS` held. `TIMERS` is never nested under `mm`/`QUEUES`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts::without_interrupts;

/// What to do when a wheel entry's deadline expires. Extended in later tasks (`TimerfdFire`).
pub(crate) enum TimerAction {
    /// Wake a thread parked via [`block_current`](crate::sched::thread::block_current), by the
    /// `(apic_id, slot)` handle it returned.
    Wake { handle: (u8, usize) },
}

/// The wheel: absolute-TSC deadline → the `(id, action)` entries due at (or before) it. A `BTreeMap`
/// keeps deadlines ordered so [`service_expired`] drains the due prefix in one ascending sweep;
/// duplicate deadlines share a `Vec`. An IF=0 leaf spinlock — see the module-level lock note.
static TIMERS: Mutex<BTreeMap<u64, Vec<(u64, TimerAction)>>> = Mutex::new(BTreeMap::new());

/// Monotonically increasing id for registered timers (never reused, so a stale id matches nothing).
static NEXT_TIMER_ID: AtomicU64 = AtomicU64::new(1);

/// The current cycle counter — the wheel's monotonic clock (the same source futex uses for deadlines).
pub(crate) fn now_tsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Convert nanoseconds to TSC cycles via the calibrated TSC frequency. If the TSC is not yet
/// calibrated (`tsc_hz() == 0` — only possible before `apic::init`, never once userspace runs), fall
/// back to treating 1 ns ≈ 1 cycle so a deadline is still non-trivial rather than zero-length.
pub(crate) fn ns_to_tsc(ns: u64) -> u64 {
    let hz = crate::apic::tsc_hz();
    if hz == 0 {
        return ns; // uncalibrated clamp: ~1 GHz assumption keeps the delay non-zero
    }
    ((ns as u128 * hz as u128) / 1_000_000_000u128) as u64
}

/// Register `action` to fire once the TSC reaches `deadline_tsc`; returns its `TimerId` (for
/// [`cancel`]). Duplicate deadlines share a bucket. Used by the futex timed-wait and `timerfd`.
#[allow(dead_code)] // consumed by Task 2 (futex) / Task 6 (timerfd); sleep_ns arms inline for the park fence
pub(crate) fn register(deadline_tsc: u64, action: TimerAction) -> u64 {
    let id = NEXT_TIMER_ID.fetch_add(1, Ordering::Relaxed);
    without_interrupts(|| {
        TIMERS
            .lock()
            .entry(deadline_tsc)
            .or_default()
            .push((id, action));
    });
    id
}

/// Remove the still-pending timer `id` (no-op if it has already fired or never existed). O(n) over the
/// wheel — fine for the low cardinality expected. Used to drop a stale futex/timerfd deadline.
#[allow(dead_code)] // consumed by Task 2 (futex) / Task 6 (timerfd)
pub(crate) fn cancel(id: u64) {
    without_interrupts(|| {
        let mut t = TIMERS.lock();
        let mut empty_key = None;
        for (&k, v) in t.iter_mut() {
            if v.iter().any(|(i, _)| *i == id) {
                v.retain(|(i, _)| *i != id);
                if v.is_empty() {
                    empty_key = Some(k);
                }
                break; // ids are unique to one bucket
            }
        }
        if let Some(k) = empty_key {
            t.remove(&k);
        }
    });
}

/// Park the current thread for approximately `ns` (at least one scheduler quantum), woken by the
/// wheel from [`on_timer_tick`](crate::sched::thread::on_timer_tick). Mirrors an untimed
/// `futex_wait`; see the module-level discipline. Must run from a thread context (the scheduler must
/// be up) — the only caller is `SYS_NANOSLEEP` from userspace.
pub(crate) fn sleep_ns(ns: u64) {
    // At least one quantum, so a sub-millisecond request still yields the core for a full tick.
    let delta = ns_to_tsc(ns).max(ns_to_tsc(1_000_000));
    let deadline = now_tsc().wrapping_add(delta);

    // Arm: atomically (under TIMERS) re-check the deadline, park, and enqueue our wake entry. Parking
    // BEFORE releasing TIMERS is the lost-wakeup fence — service_expired needs TIMERS to fire us, so
    // it cannot slip a wake in between our block_current and our enqueue.
    let id = without_interrupts(|| {
        let mut t = TIMERS.lock();
        if now_tsc() >= deadline {
            return None; // already elapsed (e.g. we were preempted past the deadline while arming)
        }
        let id = NEXT_TIMER_ID.fetch_add(1, Ordering::Relaxed);
        let handle = crate::sched::thread::block_current();
        t.entry(deadline)
            .or_default()
            .push((id, TimerAction::Wake { handle }));
        Some(id)
    });
    let Some(id) = id else { return };

    // Guarantee this core ticks at least once more, so the wheel is actually serviced.
    crate::apic::timer_rearm();

    loop {
        crate::sched::thread::yield_now();
        let woken = without_interrupts(|| {
            let t = TIMERS.lock();
            if is_queued(&t, deadline, id) {
                // Still queued ⇒ a spurious wake. Re-park under the lock (a fire cannot slip in) and
                // loop — mirrors futex_wait's `None => block_current()` arm.
                crate::sched::thread::block_current();
                false
            } else {
                // service_expired removed our entry and unblocked us ⇒ the deadline fired. Done.
                true
            }
        });
        if woken {
            return;
        }
        // Keep this core ticking so the next service happens within a quantum.
        crate::apic::timer_rearm();
    }
}

/// Run every action whose deadline is `<= now`. Called FIRST from `on_timer_tick` on every tick.
/// Drains the due entries under [`TIMERS`], DROPS the lock, then runs the actions (`unblock` takes
/// `SCHED`; `TIMERS > SCHED`, never `unblock` with `TIMERS` held). Empty-wheel fast path is a single
/// uncontended lock + empty-map check.
pub(crate) fn service_expired() {
    let now = now_tsc();
    let due: Vec<TimerAction> = without_interrupts(|| {
        let mut t = TIMERS.lock();
        let mut actions = Vec::new();
        // Pop the ascending prefix of due deadlines. `first_key_value` peeks the smallest key.
        while let Some((&k, _)) = t.first_key_value() {
            if k > now {
                break;
            }
            let (_deadline, entries) = t.pop_first().unwrap();
            actions.extend(entries.into_iter().map(|(_id, action)| action));
        }
        actions
    });
    for action in due {
        match action {
            TimerAction::Wake { handle } => crate::sched::thread::unblock(handle),
        }
    }
}

/// Whether any timer is queued — `on_timer_tick` uses this to keep a core ticking (rather than going
/// tickless) exactly while a deadline is outstanding.
pub(crate) fn has_pending() -> bool {
    without_interrupts(|| !TIMERS.lock().is_empty())
}

/// Whether `id` is still queued under `deadline` (its bucket exists and holds it). `service_expired`
/// pops the whole bucket when it fires, so this goes false precisely when our timer fires.
fn is_queued(t: &BTreeMap<u64, Vec<(u64, TimerAction)>>, deadline: u64, id: u64) -> bool {
    t.get(&deadline)
        .is_some_and(|v| v.iter().any(|(i, _)| *i == id))
}
