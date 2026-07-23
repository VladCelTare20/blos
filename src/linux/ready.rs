//! **`Readiness` + `wait_on` — the wakeup-based blocking primitive the event loop rests on.**
//!
//! This is the shared core that lets a thread block on a *set* of readiness objects (a pipe's data,
//! a socket's RX buffer, an eventfd/timerfd count, an epoll's ready-set) and/or a timer-wheel
//! deadline, woken by ANY of them. Cornerstones 2–6 (blocking pipe/eventfd/timerfd/socket reads,
//! `poll`, and `epoll_wait`) all build on [`wait_on`]; a producer that makes an object ready calls
//! [`Readiness::wake`] to release everyone parked on it. It generalizes [`crate::linux::futex`]'s
//! single-word wait to an arbitrary set of objects, and (like the futex timed-wait) folds a timer
//! deadline into the same park.
//!
//! ## Lost-wakeup safety — enqueue, PARK, then re-check (mirrors [`crate::linux::futex`])
//! A [`Readiness`] is a per-object list of parked-thread handles. The classic lost wakeup is: a
//! waiter reads its condition (not ready), then — before it blocks — a producer makes it ready and
//! wakes an *empty* queue, and the waiter blocks forever. We defeat it with the futex discipline,
//! generalized to multiple objects:
//!   1. **Enqueue first.** The waiter pushes its `(core, slot)` handle onto EVERY object's list
//!      (each under that object's own lock, one at a time) *before* it parks.
//!   2. **Park, then RE-CHECK.** It calls [`block_current`](crate::sched::thread::block_current)
//!      (marking itself blocked) and *then* re-evaluates the condition, all under one `IF=0` region.
//!      If the condition is already satisfied it clears its own blocked flag and returns without
//!      yielding; otherwise it yields off the CPU.
//!
//! The producer's contract is the mirror image: **make ready first, wake second** — publish the
//! data (under the object's data lock) BEFORE calling [`wake`](Readiness::wake). Given that, the two
//! interleavings are exhaustive and both safe:
//!
//!   * A wake that lands *after* the enqueue but *before* the park finds the handle and calls
//!     `unblock` on a not-yet-blocked slot (a harmless no-op); the post-park re-check then sees the
//!     data and returns. (Because the producer set the data before waking, the re-check observes it.)
//!   * A wake that lands *after* the park clears the blocked flag, so the `yield_now` keeps the
//!     waiter runnable and the next re-check sees the data.
//!
//! Unlike futex (whose park is taken *under* the waker's `QUEUES` lock), here the park is NOT under
//! the object lock — so a wake genuinely can slip in between enqueue and park. The post-park
//! re-check is exactly what makes that safe; it is therefore mandatory, not an optimization.
//! [`wake`](Readiness::wake) drains the WHOLE list each time (`mem::take`); a woken-but-still-not-ready
//! waiter simply re-enqueues itself on the next loop turn, so draining-all is correct.
//!
//! ## Timeouts — folded into the same park (via the timer wheel, Node Stage 2 Task 1)
//! When `deadline` is `Some`, [`wait_on`] also registers a
//! [`Wake`](crate::linux::timer::TimerAction::Wake) entry on the [timer wheel](crate::linux::timer)
//! and pokes the LAPIC ([`timer_rearm`](crate::apic::timer_rearm)) so the wheel is serviced within a
//! quantum. The waiter is then woken by EITHER a [`Readiness::wake`] (condition became true → returns
//! `true`) OR the wheel (deadline reached → the re-check sees `now >= deadline` → returns `false`).
//! The pending timer is cancelled (idempotently) on every exit so a later reuse of this thread's
//! `(core, slot)` handle can never be woken by a stale entry.
//!
//! ## Lock position
//! Each [`Readiness`] waiter list is a **`READY` leaf** `IF=0` spinlock:
//! ```text
//!   READY  >  SCHED   (wake collects handles under READY, DROPS it, then unblock)
//! ```
//! Every critical section runs under [`without_interrupts`], and the `READY` lock is **never** held
//! across [`yield_now`](crate::sched::thread::yield_now) / `block_current`. Two `READY` locks are
//! **never** held at once (a multi-object wait enqueues/cleans up one object at a time), and `READY`
//! is never nested with `TIMERS` / `mm` / `QUEUES` (the timer is registered as a separate,
//! sequential lock acquisition). The `ready` predicate may take its own data leaf lock (e.g. a pipe
//! buffer's), but must NEVER take a `Readiness` waiter-list lock (self-deadlock) and must not be held
//! across a block.

use alloc::vec::Vec;
use spin::Mutex;
use x86_64::instructions::interrupts::without_interrupts;

use crate::linux::timer::{self, TimerAction};

/// A per-object readiness registry: the scheduling handles of the threads parked waiting for this
/// object to become ready. Embed one in each waitable object (pipe/eventfd/timerfd/socket/epoll) and
/// call [`wake`](Readiness::wake) after publishing new data.
pub(crate) struct Readiness {
    /// `(apic_id, slot)` handles from [`current_handle`](crate::sched::thread::current_handle). A
    /// thread waits on a given object at most once at a time, so a handle appears at most once. The
    /// `READY` leaf lock; see the module-level lock note.
    waiters: Mutex<Vec<(u8, usize)>>,
}

impl Readiness {
    /// A fresh, waiter-less registry. `const` so it can back a `static` or be built inside
    /// `Arc::new` at runtime.
    pub(crate) const fn new() -> Self {
        Self {
            waiters: Mutex::new(Vec::new()),
        }
    }

    /// Enqueue `handle` as a waiter (idempotent — a handle is never listed twice). `READY`, `IF=0`.
    fn enqueue(&self, handle: (u8, usize)) {
        without_interrupts(|| {
            let mut w = self.waiters.lock();
            if !w.contains(&handle) {
                w.push(handle);
            }
        });
    }

    /// Remove `handle` from the waiter list (idempotent — harmless if [`wake`](Readiness::wake)
    /// already drained it). `READY`, `IF=0`.
    fn dequeue(&self, handle: (u8, usize)) {
        without_interrupts(|| {
            self.waiters.lock().retain(|&h| h != handle);
        });
    }

    /// Wake **every** thread parked on this object: collect the whole waiter list under the `READY`
    /// lock, DROP the lock, then [`unblock`](crate::sched::thread::unblock) each (`READY > SCHED`,
    /// never `unblock` with `READY` held). Draining all is correct: a woken-but-still-not-ready
    /// waiter re-enqueues itself in [`wait_on`]'s loop. Callers MUST publish the readiness-making
    /// data BEFORE calling this (the producer half of the lost-wakeup fence — see the module note).
    pub(crate) fn wake(&self) {
        let handles = without_interrupts(|| core::mem::take(&mut *self.waiters.lock()));
        for h in handles {
            crate::sched::thread::unblock(h);
        }
    }
}

/// Block the current thread until `ready()` returns `true` or `deadline` (absolute TSC) passes,
/// woken by a [`Readiness::wake`] on any object in `objs` or by the timer wheel. Returns `true` if
/// the condition became true, `false` if it timed out. `objs` may be empty for a pure timed sleep.
///
/// See the module note for the lost-wakeup argument. The `ready` closure typically reads a data leaf
/// lock (e.g. a pipe buffer length); it must not take a `Readiness` waiter-list lock.
///
/// The caller must NOT be the sole runnable context on its core: descheduling relies on
/// [`yield_now`](crate::sched::thread::yield_now) finding another thread to run (the per-core executor
/// always is one), so that when a wake makes this thread runnable again it can be switched back to.
pub(crate) fn wait_on(
    objs: &[&Readiness],
    ready: &mut dyn FnMut() -> bool,
    deadline: Option<u64>,
) -> bool {
    // An empty `objs` with no deadline could never be woken — a caller footgun. (A pure timed sleep
    // passes an empty `objs` WITH a deadline; that is fine.)
    debug_assert!(!objs.is_empty() || deadline.is_some());
    // Fast path: already satisfied, or the deadline has already passed — no scheduler interaction.
    if ready() {
        return true;
    }
    if deadline.is_some_and(|d| timer::now_tsc() >= d) {
        return false;
    }

    // The handle we enqueue everywhere. `current_handle()` (no park) and `block_current()` (park)
    // return the identical `(apic_id, slot)` for the running thread — a thread never migrates while
    // running — so enqueuing before parking carries no handle TOCTOU.
    let handle = crate::sched::thread::current_handle();

    loop {
        // Arm: enqueue our handle on every readiness object (each under its own `READY` lock, one at
        // a time — never two `READY` locks at once) and, when timed, on the timer wheel. The wheel
        // registration is a separate, non-nested lock acquisition (`TIMERS`), following the enqueues.
        for obj in objs {
            obj.enqueue(handle);
        }
        let timer_id = deadline.map(|d| timer::register(d, TimerAction::Wake { handle }));
        // Guarantee this core ticks so the wheel is serviced within a quantum (mirrors `sleep_ns`).
        if timer_id.is_some() {
            crate::apic::timer_rearm();
        }

        // Park + re-check as ONE `IF=0` critical section: `block_current` marks us blocked BEFORE we
        // re-read the condition, so a wake that raced our arming is caught here — it either already
        // cleared our blocked flag, or the re-check observes the data the producer published before
        // waking. If satisfied we clear our own blocked flag (we keep running) and fall through to
        // cleanup + return; otherwise we drop to the yield below still blocked.
        let outcome = without_interrupts(|| {
            crate::sched::thread::block_current();
            if ready() {
                crate::sched::thread::unblock(handle);
                Some(true)
            } else if deadline.is_some_and(|d| timer::now_tsc() >= d) {
                crate::sched::thread::unblock(handle);
                Some(false)
            } else {
                None
            }
        });
        if let Some(result) = outcome {
            cleanup(objs, handle, timer_id);
            return result;
        }

        // Blocked and not yet satisfied: deschedule. A `Readiness::wake` or the timer wheel clears
        // our blocked flag and makes us runnable again. The `READY`/`TIMERS` locks are NEVER held
        // across this yield.
        crate::sched::thread::yield_now();

        // Woken (possibly spuriously): drop our registrations, then re-evaluate. If still unsatisfied
        // the loop re-arms (re-enqueue + re-park) — so a spurious wake just blocks again.
        cleanup(objs, handle, timer_id);
        if ready() {
            return true;
        }
        if deadline.is_some_and(|d| timer::now_tsc() >= d) {
            return false;
        }
    }
}

/// Remove our handle from every object's waiter list (each under its own `READY` lock) and cancel a
/// pending timer. Idempotent: a list [`wake`](Readiness::wake) already drained retains nothing, and
/// [`timer::cancel`] is a no-op once the wheel has fired.
fn cleanup(objs: &[&Readiness], handle: (u8, usize), timer_id: Option<u64>) {
    for obj in objs {
        obj.dequeue(handle);
    }
    if let Some(id) = timer_id {
        timer::cancel(id);
    }
}

#[cfg(test)]
impl Readiness {
    /// Test-only: the number of parked waiters (used to assert cleanup drained the list).
    pub(super) fn waiter_count(&self) -> usize {
        without_interrupts(|| self.waiters.lock().len())
    }
}

#[cfg(test)]
mod tests {
    use super::{wait_on, Readiness};
    use crate::linux::timer;
    use crate::sched::thread::{has_other_ready, init_current, spawn, yield_now};
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

    // ---- Test 1: a wake delivers, and the waiter genuinely PARKS (does not spin/early-return). ----
    static R1: Readiness = Readiness::new();
    static FLAG1: AtomicBool = AtomicBool::new(false);
    static A1: AtomicU8 = AtomicU8::new(0); // 0 = not returned, 1 = returned true, 2 = returned false

    extern "C" fn waiter1() -> ! {
        let got = wait_on(&[&R1], &mut || FLAG1.load(Ordering::Acquire), None);
        A1.store(if got { 1 } else { 2 }, Ordering::Release);
        crate::sched::thread::exit();
    }

    #[test_case]
    fn wake_delivers_and_waiter_parks() {
        init_current();
        spawn(waiter1);
        // Hand the CPU over until the waiter has registered and parked (block_current). Once it
        // parks it is no longer runnable, so `has_other_ready()` goes false.
        let mut spins = 0;
        while has_other_ready() && spins < 100_000 {
            yield_now();
            spins += 1;
        }
        assert!(!has_other_ready(), "waiter never parked (still runnable)");
        assert_eq!(
            A1.load(Ordering::Acquire),
            0,
            "waiter returned before it was woken — it did not block"
        );
        // Producer discipline: make ready UNDER the data flag, THEN wake.
        FLAG1.store(true, Ordering::Release);
        R1.wake();
        let mut spins = 0;
        while A1.load(Ordering::Acquire) == 0 && spins < 100_000 {
            yield_now();
            spins += 1;
        }
        assert_eq!(
            A1.load(Ordering::Acquire),
            1,
            "waiter did not return true after wake"
        );
    }

    // ---- Test 2: multi-object wait woken by the SECOND object; cleanup drains BOTH lists. ----
    static R2A: Readiness = Readiness::new();
    static R2B: Readiness = Readiness::new();
    static FLAG2: AtomicBool = AtomicBool::new(false);
    static A2: AtomicU8 = AtomicU8::new(0);

    extern "C" fn waiter2() -> ! {
        let got = wait_on(&[&R2A, &R2B], &mut || FLAG2.load(Ordering::Acquire), None);
        A2.store(if got { 1 } else { 2 }, Ordering::Release);
        crate::sched::thread::exit();
    }

    #[test_case]
    fn multi_object_woken_by_second_and_cleaned_up() {
        init_current();
        spawn(waiter2);
        let mut spins = 0;
        while has_other_ready() && spins < 100_000 {
            yield_now();
            spins += 1;
        }
        assert!(!has_other_ready(), "multi-object waiter never parked");
        assert_eq!(
            A2.load(Ordering::Acquire),
            0,
            "multi-object waiter returned before wake"
        );
        // Wake via the SECOND registered object only.
        FLAG2.store(true, Ordering::Release);
        R2B.wake();
        let mut spins = 0;
        while A2.load(Ordering::Acquire) == 0 && spins < 100_000 {
            yield_now();
            spins += 1;
        }
        assert_eq!(
            A2.load(Ordering::Acquire),
            1,
            "multi-object waiter did not return true"
        );
        // Cleanup removed our handle from BOTH objects (including the one that never fired).
        assert_eq!(
            R2A.waiter_count(),
            0,
            "handle left registered on the non-woken object"
        );
        assert_eq!(
            R2B.waiter_count(),
            0,
            "handle left registered on the woken object"
        );
    }

    // ---- Test 3: a timed wait with no wake times out (returns false) via the timer wheel. ----
    static R3: Readiness = Readiness::new();
    static A3: AtomicU8 = AtomicU8::new(0);
    static A3_ELAPSED: AtomicU64 = AtomicU64::new(0);

    extern "C" fn waiter3() -> ! {
        let t0 = timer::now_tsc();
        let deadline = t0.wrapping_add(timer::ns_to_tsc(20_000_000)); // 20 ms
        let got = wait_on(&[&R3], &mut || false, Some(deadline));
        A3_ELAPSED.store(timer::now_tsc().wrapping_sub(t0), Ordering::Release);
        A3.store(if got { 1 } else { 2 }, Ordering::Release);
        crate::sched::thread::exit();
    }

    #[test_case]
    fn timed_wait_times_out() {
        init_current();
        spawn(waiter3);
        let start = timer::now_tsc();
        let watchdog = timer::ns_to_tsc(3_000_000_000); // 3 s
        while A3.load(Ordering::Acquire) == 0 {
            yield_now();
            assert!(
                timer::now_tsc().wrapping_sub(start) < watchdog,
                "timed wait never returned — the timer wheel is not servicing the deadline"
            );
        }
        assert_eq!(
            A3.load(Ordering::Acquire),
            2,
            "timed wait should time out (return false)"
        );
        assert!(
            A3_ELAPSED.load(Ordering::Acquire) >= timer::ns_to_tsc(8_000_000),
            "timed wait returned too early — the 20 ms deadline was not honored"
        );
    }

    // ---- Test 4: fast paths need no scheduler interaction at all. ----
    static R4: Readiness = Readiness::new();

    #[test_case]
    fn fast_paths_return_without_blocking() {
        // Already-ready predicate returns true immediately.
        assert!(wait_on(&[&R4], &mut || true, None));
        // Already-past deadline with a false predicate returns false immediately.
        let past = timer::now_tsc().wrapping_sub(1);
        assert!(!wait_on(&[&R4], &mut || false, Some(past)));
        // A wake with no waiters registered is a harmless no-op.
        R4.wake();
    }
}
