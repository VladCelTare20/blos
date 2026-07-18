//! Global injector queue: the shared entry point for freshly spawned tasks and for
//! wake-ups raised outside any core's run loop. Spin-locked for obvious correctness; the
//! per-core Chase-Lev deques carry the hot path, so contention here stays low.

use alloc::collections::VecDeque;
use spin::Mutex;

/// An MPMC FIFO queue of task handles (`usize`).
pub struct Injector {
    queue: Mutex<VecDeque<usize>>,
}

impl Injector {
    pub const fn new() -> Self {
        Injector {
            queue: Mutex::new(VecDeque::new()),
        }
    }

    /// Enqueue a handle at the back.
    pub fn push(&self, val: usize) {
        self.queue.lock().push_back(val);
    }

    /// Dequeue a handle from the front, if any.
    pub fn pop(&self) -> Option<usize> {
        self.queue.lock().pop_front()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.lock().is_empty()
    }
}

impl Default for Injector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::Injector;

    #[test_case]
    fn push_pop_is_fifo() {
        let inj = Injector::new();
        inj.push(1);
        inj.push(2);
        inj.push(3);
        assert_eq!(inj.pop(), Some(1));
        assert_eq!(inj.pop(), Some(2));
        assert_eq!(inj.pop(), Some(3));
        assert_eq!(inj.pop(), None);
    }

    #[test_case]
    fn empty_reports_empty() {
        let inj = Injector::new();
        assert!(inj.is_empty());
        inj.push(42);
        assert!(!inj.is_empty());
        assert_eq!(inj.pop(), Some(42));
        assert!(inj.is_empty());
    }
}
