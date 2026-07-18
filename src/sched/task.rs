//! Runtime task: a `Send` future plus a lock-free state machine that keeps exactly one
//! scheduling reference alive and guarantees only one core polls it at a time.
//!
//! Handles stored in the run queues are raw `Arc<Task>` pointers; dequeuing takes the
//! reference back out. The `state` field coordinates spawn, wake, and poll so a task is
//! never enqueued twice nor polled concurrently.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::task::Wake;
use core::cell::UnsafeCell;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU8, AtomicUsize};
use core::task::{Context, Poll, Waker};

/// Not scheduled, not running.
pub(super) const IDLE: u8 = 0;
/// A handle sits in a run queue awaiting a poll.
pub(super) const NOTIFIED: u8 = 1;
/// Currently being polled by some core.
pub(super) const RUNNING: u8 = 2;
/// Being polled, and woken again meanwhile — must be re-enqueued after the poll.
pub(super) const RUNNING_NOTIFIED: u8 = 3;
/// Terminal: the future returned `Ready`. A late waker that finds this state is a no-op,
/// so a completed future is never polled again.
pub(super) const COMPLETE: u8 = 4;

pub struct Task {
    future: UnsafeCell<Pin<Box<dyn Future<Output = ()> + Send>>>,
    pub(super) state: AtomicU8,
    /// Index of the core that last ran this task (affinity hint; used in Stage 3).
    pub(super) last_core: AtomicUsize,
}

// SAFETY: the state machine (IDLE/NOTIFIED/RUNNING/RUNNING_NOTIFIED) guarantees a task is
// enqueued in at most one place and polled by at most one core at a time, so the
// `UnsafeCell<future>` is never aliased. Handles moving across cores is therefore sound.
unsafe impl Send for Task {}
unsafe impl Sync for Task {}

impl Task {
    pub fn new(future: impl Future<Output = ()> + Send + 'static) -> Arc<Task> {
        Arc::new(Task {
            future: UnsafeCell::new(Box::pin(future)),
            state: AtomicU8::new(IDLE),
            last_core: AtomicUsize::new(usize::MAX),
        })
    }

    /// Poll the future. The caller must hold the unique dequeued handle for this task and
    /// have set `state` to `RUNNING`, so no other core polls concurrently.
    pub(super) fn poll(self: &Arc<Task>) -> Poll<()> {
        let waker = Waker::from(self.clone());
        let mut cx = Context::from_waker(&waker);
        // SAFETY: exclusive access is guaranteed by the state machine (see type docs).
        unsafe { (*self.future.get()).as_mut().poll(&mut cx) }
    }
}

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        super::runtime::schedule(self);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        super::runtime::schedule(self.clone());
    }
}

/// Turn an owned task reference into a raw run-queue handle.
pub(super) fn into_handle(task: Arc<Task>) -> usize {
    Arc::into_raw(task) as usize
}

/// Reconstruct the owned task reference from a run-queue handle.
///
/// # Safety
/// `handle` must be a value returned by [`into_handle`] that has not yet been converted
/// back — otherwise the reference count is corrupted.
pub(super) unsafe fn from_handle(handle: usize) -> Arc<Task> {
    Arc::from_raw(handle as *const Task)
}
