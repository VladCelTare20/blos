//! A minimal async completion latch (a one-waiter `WaitGroup`): one task awaits until a
//! fixed number of others each signal completion. The last worker to finish wakes the
//! waiter directly, so the waiter never busy-polls — it sleeps until the work is genuinely
//! done. Lock-free: an atomic counter plus a single registered waker.

use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll};
use futures_util::task::AtomicWaker;

/// Await completion of `count` units of work. [`done`](WaitGroup::done) must be called
/// exactly `count` times in total; the transition to zero wakes the single waiter.
pub struct WaitGroup {
    remaining: AtomicUsize,
    waker: AtomicWaker,
}

impl WaitGroup {
    /// A group that completes after `count` calls to [`done`](Self::done).
    pub fn new(count: usize) -> Self {
        WaitGroup {
            remaining: AtomicUsize::new(count),
            waker: AtomicWaker::new(),
        }
    }

    /// Signal one unit of work complete. The call that drives the count to zero wakes the
    /// waiter. Must be called exactly `count` times overall (never more — that underflows).
    pub fn done(&self) {
        if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.waker.wake();
        }
    }

    /// Whether every unit has completed.
    pub fn is_complete(&self) -> bool {
        self.remaining.load(Ordering::Acquire) == 0
    }

    /// A future that resolves once all work is complete.
    pub fn wait(&self) -> impl Future<Output = ()> + '_ {
        Wait(self)
    }
}

struct Wait<'a>(&'a WaitGroup);

impl Future for Wait<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Register first, then re-check: this closes the race where the final `done` lands
        // between our check and our registration (AtomicWaker guarantees that `wake` after
        // our `register` is observed).
        self.0.waker.register(cx.waker());
        if self.0.is_complete() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::WaitGroup;
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    // A waker that counts wakes, so tests can assert the latch wakes exactly once.
    static WAKES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    fn counting_waker() -> Waker {
        fn wake(_: *const ()) {
            WAKES.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        }
        fn noop(_: *const ()) {}
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(core::ptr::null(), &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake, noop);
        // SAFETY: the vtable's functions are valid for a null data pointer (they ignore it).
        unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
    }

    #[test_case]
    fn wait_completes_only_after_all_done() {
        WAKES.store(0, core::sync::atomic::Ordering::SeqCst);
        let wg = WaitGroup::new(2);
        let waker = counting_waker();
        let mut cx = Context::from_waker(&waker);

        let mut fut = pin!(wg.wait());
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);

        wg.done();
        assert!(!wg.is_complete());
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);

        wg.done(); // last one: drives to zero and wakes
        assert!(wg.is_complete());
        assert_eq!(
            WAKES.load(core::sync::atomic::Ordering::SeqCst),
            1,
            "final done() must wake the waiter exactly once"
        );
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(()));
    }

    #[test_case]
    fn zero_count_is_immediately_complete() {
        let wg = WaitGroup::new(0);
        assert!(wg.is_complete());
        let waker = counting_waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = pin!(wg.wait());
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(()));
    }
}
