//! Chase-Lev work-stealing deque (the lock-free engine behind Go/Tokio/Rayon).
//!
//! One owner pushes/pops the *bottom* (LIFO, cache-warm); any number of thieves steal the
//! *top* (FIFO). Fixed capacity — overflow is the caller's problem (it spills to the
//! injector). Memory orderings follow Lê, Pop, Cohen & Nardelli, "Correct and Efficient
//! Work-Stealing for Weak Memory Models" (2013). Items are `usize` (task handles).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicUsize, Ordering};

/// Per-deque capacity (power of two). Overflow pushes are rejected (caller uses the injector).
const CAP: usize = 1024;
const MASK: usize = CAP - 1;

/// Outcome of a steal attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Steal {
    /// The deque was observed empty.
    Empty,
    /// Lost a race with another actor; the caller may retry.
    Retry,
    /// Stole a value.
    Success(usize),
}

struct Inner {
    top: AtomicUsize,
    bottom: AtomicUsize,
    buffer: Vec<AtomicUsize>,
}

/// The single-owner end of the deque.
pub struct Worker {
    inner: Arc<Inner>,
}

/// A shareable, cloneable handle other cores steal from.
pub struct Stealer {
    inner: Arc<Inner>,
}

impl Clone for Stealer {
    fn clone(&self) -> Self {
        Stealer {
            inner: self.inner.clone(),
        }
    }
}

/// Create a linked `(Worker, Stealer)` pair over a fresh, empty deque.
pub fn new() -> (Worker, Stealer) {
    let mut buffer = Vec::with_capacity(CAP);
    buffer.resize_with(CAP, || AtomicUsize::new(0));
    let inner = Arc::new(Inner {
        top: AtomicUsize::new(0),
        bottom: AtomicUsize::new(0),
        buffer,
    });
    (
        Worker {
            inner: inner.clone(),
        },
        Stealer { inner },
    )
}

impl Worker {
    /// Get a new stealer for this deque.
    pub fn stealer(&self) -> Stealer {
        Stealer {
            inner: self.inner.clone(),
        }
    }

    /// Push a value onto the bottom. Returns `false` if the deque is full.
    pub fn push(&self, val: usize) -> bool {
        let b = self.inner.bottom.load(Ordering::Relaxed);
        let t = self.inner.top.load(Ordering::Acquire);
        if b.wrapping_sub(t) >= CAP {
            return false;
        }
        self.inner.buffer[b & MASK].store(val, Ordering::Relaxed);
        fence(Ordering::Release);
        self.inner
            .bottom
            .store(b.wrapping_add(1), Ordering::Relaxed);
        true
    }

    /// Pop a value from the bottom (LIFO). Resolves the last-element race with stealers.
    pub fn pop(&self) -> Option<usize> {
        let b = self.inner.bottom.load(Ordering::Relaxed).wrapping_sub(1);
        self.inner.bottom.store(b, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        let t = self.inner.top.load(Ordering::Relaxed);
        let size = b.wrapping_sub(t) as isize;
        if size < 0 {
            // Empty; restore bottom.
            self.inner
                .bottom
                .store(b.wrapping_add(1), Ordering::Relaxed);
            return None;
        }
        let val = self.inner.buffer[b & MASK].load(Ordering::Relaxed);
        if size > 0 {
            return Some(val);
        }
        // Exactly one element: race a concurrent steal for it via CAS on `top`.
        let won = self
            .inner
            .top
            .compare_exchange(t, t.wrapping_add(1), Ordering::SeqCst, Ordering::Relaxed)
            .is_ok();
        self.inner
            .bottom
            .store(t.wrapping_add(1), Ordering::Relaxed);
        if won {
            Some(val)
        } else {
            None
        }
    }
}

impl Worker {
    /// Approximate number of queued items (owner's view). Non-destructive.
    pub fn len(&self) -> usize {
        let b = self.inner.bottom.load(Ordering::Relaxed);
        let t = self.inner.top.load(Ordering::Acquire);
        (b.wrapping_sub(t) as isize).max(0) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Stealer {
    /// Whether the deque currently appears empty. Non-destructive (unlike [`Stealer::steal`]).
    pub fn is_empty(&self) -> bool {
        let t = self.inner.top.load(Ordering::Acquire);
        let b = self.inner.bottom.load(Ordering::Acquire);
        (b.wrapping_sub(t) as isize) <= 0
    }

    /// Attempt to steal a value from the top (FIFO).
    pub fn steal(&self) -> Steal {
        let t = self.inner.top.load(Ordering::Acquire);
        fence(Ordering::SeqCst);
        let b = self.inner.bottom.load(Ordering::Acquire);
        let size = b.wrapping_sub(t) as isize;
        if size <= 0 {
            return Steal::Empty;
        }
        let val = self.inner.buffer[t & MASK].load(Ordering::Relaxed);
        if self
            .inner
            .top
            .compare_exchange(t, t.wrapping_add(1), Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
        {
            Steal::Success(val)
        } else {
            Steal::Retry
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{new, Steal, CAP};

    #[test_case]
    fn push_pop_is_lifo() {
        let (w, _s) = new();
        assert!(w.push(1) && w.push(2) && w.push(3));
        assert_eq!(w.pop(), Some(3));
        assert_eq!(w.pop(), Some(2));
        assert_eq!(w.pop(), Some(1));
        assert_eq!(w.pop(), None);
    }

    #[test_case]
    fn steal_is_fifo() {
        let (w, s) = new();
        w.push(10);
        w.push(20);
        w.push(30);
        assert_eq!(s.steal(), Steal::Success(10));
        assert_eq!(s.steal(), Steal::Success(20));
    }

    #[test_case]
    fn empty_pop_and_steal() {
        let (w, s) = new();
        assert_eq!(w.pop(), None);
        assert_eq!(s.steal(), Steal::Empty);
    }

    #[test_case]
    fn pop_takes_the_last_before_steal_sees_it() {
        let (w, s) = new();
        w.push(7);
        assert_eq!(w.pop(), Some(7));
        assert_eq!(s.steal(), Steal::Empty);
    }

    #[test_case]
    fn full_deque_rejects_push() {
        let (w, _s) = new();
        for i in 0..CAP {
            assert!(w.push(i), "push {i} should fit");
        }
        assert!(!w.push(9999), "deque should now be full");
    }
}
