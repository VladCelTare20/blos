//! A waker-driven cooperative executor.
//!
//! Ready task IDs live in a lock-free `ArrayQueue`. Each task gets a `Waker` that,
//! when woken, pushes its ID back onto that queue. `run` drains the queue, polling
//! tasks, and halts the CPU (interrupts-then-`hlt`, race-free) whenever it goes idle.

use super::{Task, TaskId};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::task::Wake;
use core::task::{Context, Poll, Waker};
use crossbeam_queue::ArrayQueue;

/// Maximum number of simultaneously-ready wakeups the queue can hold.
const TASK_QUEUE_CAPACITY: usize = 256;

pub struct Executor {
    tasks: BTreeMap<TaskId, Task>,
    task_queue: Arc<ArrayQueue<TaskId>>,
    waker_cache: BTreeMap<TaskId, Waker>,
}

impl Executor {
    pub fn new() -> Self {
        Executor {
            tasks: BTreeMap::new(),
            task_queue: Arc::new(ArrayQueue::new(TASK_QUEUE_CAPACITY)),
            waker_cache: BTreeMap::new(),
        }
    }

    /// Register a task and mark it ready for its first poll.
    pub fn spawn(&mut self, task: Task) {
        let task_id = task.id;
        if self.tasks.insert(task.id, task).is_some() {
            panic!("task with the same ID is already spawned");
        }
        self.task_queue.push(task_id).expect("task_queue full");
    }

    /// Poll every currently-ready task once (a task that re-wakes itself is polled
    /// again in the same drain). Returns when the ready queue is empty.
    pub fn run_ready_tasks(&mut self) {
        let Self {
            tasks,
            task_queue,
            waker_cache,
        } = self;

        while let Some(task_id) = task_queue.pop() {
            let task = match tasks.get_mut(&task_id) {
                Some(task) => task,
                None => continue, // task no longer exists
            };
            let waker = waker_cache
                .entry(task_id)
                .or_insert_with(|| TaskWaker::waker(task_id, task_queue.clone()));
            let mut context = Context::from_waker(waker);
            match task.poll(&mut context) {
                Poll::Ready(()) => {
                    // Done: drop the task and its cached waker.
                    tasks.remove(&task_id);
                    waker_cache.remove(&task_id);
                }
                Poll::Pending => {}
            }
        }
    }

    /// Run forever: drain ready tasks, then sleep until the next interrupt.
    pub fn run(&mut self) -> ! {
        loop {
            self.run_ready_tasks();
            self.sleep_if_idle();
        }
    }

    /// Halt the CPU if no task is ready, closing the wakeup race by disabling
    /// interrupts around the queue check and re-enabling them atomically with `hlt`.
    fn sleep_if_idle(&self) {
        use x86_64::instructions::interrupts::{self, enable_and_hlt};

        interrupts::disable();
        if self.task_queue.is_empty() {
            enable_and_hlt();
        } else {
            interrupts::enable();
        }
    }
}

impl Default for Executor {
    fn default() -> Self {
        Self::new()
    }
}

/// Wakes a task by pushing its ID back onto the shared ready queue.
struct TaskWaker {
    task_id: TaskId,
    task_queue: Arc<ArrayQueue<TaskId>>,
}

impl TaskWaker {
    fn waker(task_id: TaskId, task_queue: Arc<ArrayQueue<TaskId>>) -> Waker {
        Waker::from(Arc::new(TaskWaker {
            task_id,
            task_queue,
        }))
    }

    fn wake_task(&self) {
        self.task_queue.push(self.task_id).expect("task_queue full");
    }
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.wake_task();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wake_task();
    }
}

#[cfg(test)]
mod tests {
    use super::Executor;
    use crate::task::Task;
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::{Context, Poll};

    #[test_case]
    fn spawned_future_runs_to_completion() {
        static RESULT: AtomicU32 = AtomicU32::new(0);
        async fn set_result() {
            RESULT.store(42, Ordering::SeqCst);
        }
        let mut executor = Executor::new();
        executor.spawn(Task::new(set_result()));
        executor.run_ready_tasks();
        assert_eq!(RESULT.load(Ordering::SeqCst), 42);
    }

    #[test_case]
    fn self_waking_future_is_repolled_and_completes() {
        static POLLS: AtomicU32 = AtomicU32::new(0);

        struct YieldOnce {
            yielded: bool,
        }
        impl Future for YieldOnce {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
                POLLS.fetch_add(1, Ordering::SeqCst);
                if self.yielded {
                    Poll::Ready(())
                } else {
                    self.yielded = true;
                    // Ask to be polled again; the waker must re-queue this task.
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }

        let mut executor = Executor::new();
        executor.spawn(Task::new(async {
            YieldOnce { yielded: false }.await;
        }));
        // One drain must poll twice: Pending (self-wake) then Ready.
        executor.run_ready_tasks();
        assert_eq!(POLLS.load(Ordering::SeqCst), 2);
    }
}
