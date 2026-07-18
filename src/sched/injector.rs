//! Global injector queue: the shared entry point for freshly spawned tasks and for
//! wake-ups raised outside any core's run loop.
//!
//! The fast path is a **lock-free bounded MPMC queue** (Vyukov's algorithm: a ring of
//! sequence-stamped cells, no locks and no memory reclamation hazards). If it ever fills,
//! pushes spill to a spin-locked overflow deque, so the injector is still unbounded and
//! **never drops a task** — the per-core Chase-Lev deques carry the hot path, so both the
//! lock-free ring and the overflow stay uncontended in practice.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};
use spin::Mutex;

/// A cache-line-aligned counter to avoid false sharing between the two positions.
#[repr(align(64))]
struct Padded(AtomicUsize);

struct Slot {
    sequence: AtomicUsize,
    value: UnsafeCell<usize>,
}

pub struct Injector {
    buffer: Vec<Slot>,
    mask: usize,
    enqueue_pos: Padded,
    dequeue_pos: Padded,
    /// Correctness backstop: holds pushes when the lock-free ring is momentarily full.
    overflow: Mutex<VecDeque<usize>>,
}

// SAFETY: the Vyukov protocol coordinates all access to `buffer`/positions through atomic
// sequence numbers; `overflow` is mutex-guarded. Sharing across cores is the intent.
unsafe impl Sync for Injector {}
unsafe impl Send for Injector {}

impl Injector {
    /// Create an injector whose lock-free ring holds up to `capacity` (rounded up to a
    /// power of two) items before spilling to the overflow deque.
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.next_power_of_two();
        let mut buffer = Vec::with_capacity(cap);
        for i in 0..cap {
            buffer.push(Slot {
                sequence: AtomicUsize::new(i),
                value: UnsafeCell::new(0),
            });
        }
        Injector {
            buffer,
            mask: cap - 1,
            enqueue_pos: Padded(AtomicUsize::new(0)),
            dequeue_pos: Padded(AtomicUsize::new(0)),
            overflow: Mutex::new(VecDeque::new()),
        }
    }

    /// Lock-free enqueue; `false` if the ring is full.
    fn try_push(&self, val: usize) -> bool {
        let mut pos = self.enqueue_pos.0.load(Ordering::Relaxed);
        loop {
            let slot = &self.buffer[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = seq as isize - pos as isize;
            if diff == 0 {
                if self
                    .enqueue_pos
                    .0
                    .compare_exchange_weak(pos, pos + 1, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                {
                    // SAFETY: we uniquely own this slot until we publish the new sequence.
                    unsafe { *slot.value.get() = val };
                    slot.sequence.store(pos + 1, Ordering::Release);
                    return true;
                }
                pos = self.enqueue_pos.0.load(Ordering::Relaxed);
            } else if diff < 0 {
                return false; // full
            } else {
                pos = self.enqueue_pos.0.load(Ordering::Relaxed);
            }
        }
    }

    /// Lock-free dequeue; `None` if the ring is empty.
    fn try_pop(&self) -> Option<usize> {
        let mut pos = self.dequeue_pos.0.load(Ordering::Relaxed);
        loop {
            let slot = &self.buffer[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = seq as isize - (pos + 1) as isize;
            if diff == 0 {
                if self
                    .dequeue_pos
                    .0
                    .compare_exchange_weak(pos, pos + 1, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                {
                    // SAFETY: we uniquely own this slot until we publish the new sequence.
                    let val = unsafe { *slot.value.get() };
                    slot.sequence.store(pos + self.mask + 1, Ordering::Release);
                    return Some(val);
                }
                pos = self.dequeue_pos.0.load(Ordering::Relaxed);
            } else if diff < 0 {
                return None; // empty
            } else {
                pos = self.dequeue_pos.0.load(Ordering::Relaxed);
            }
        }
    }

    /// Enqueue a handle (lock-free fast path; overflow spills to the backstop deque).
    pub fn push(&self, val: usize) {
        if !self.try_push(val) {
            self.overflow.lock().push_back(val);
        }
    }

    /// Dequeue a handle from the ring, then the overflow deque.
    pub fn pop(&self) -> Option<usize> {
        self.try_pop().or_else(|| self.overflow.lock().pop_front())
    }

    /// Whether both the ring and the overflow are empty (non-destructive).
    pub fn is_empty(&self) -> bool {
        let pos = self.dequeue_pos.0.load(Ordering::Relaxed);
        let seq = self.buffer[pos & self.mask]
            .sequence
            .load(Ordering::Acquire);
        let ring_empty = (seq as isize - (pos + 1) as isize) < 0;
        ring_empty && self.overflow.lock().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::Injector;

    #[test_case]
    fn push_pop_is_fifo() {
        let inj = Injector::with_capacity(16);
        for i in 1..=3 {
            inj.push(i);
        }
        assert_eq!(inj.pop(), Some(1));
        assert_eq!(inj.pop(), Some(2));
        assert_eq!(inj.pop(), Some(3));
        assert_eq!(inj.pop(), None);
    }

    #[test_case]
    fn overflow_beyond_ring_capacity_is_not_lost() {
        // Ring capacity 4, push 10 → 6 must spill to overflow and still come back.
        let inj = Injector::with_capacity(4);
        for i in 0..10 {
            inj.push(i);
        }
        let mut got = 0;
        while inj.pop().is_some() {
            got += 1;
        }
        assert_eq!(got, 10, "tasks were lost on overflow");
    }

    #[test_case]
    fn empty_reports_empty() {
        let inj = Injector::with_capacity(8);
        assert!(inj.is_empty());
        inj.push(42);
        assert!(!inj.is_empty());
        assert_eq!(inj.pop(), Some(42));
        assert!(inj.is_empty());
    }
}
