//! Async keyboard input.
//!
//! The keyboard IRQ handler is not allowed to allocate, lock the VGA writer, or block,
//! so it does the bare minimum: push the raw scancode onto a bounded lock-free queue
//! ([`add_scancode`]) and wake the consumer. The [`ScancodeStream`] yields those bytes
//! to an async task ([`print_keypresses`]) that decodes and displays them.

use crate::{print, println};
use conquer_once::spin::OnceCell;
use core::pin::Pin;
use core::task::{Context, Poll};
use crossbeam_queue::ArrayQueue;
use futures_util::stream::{Stream, StreamExt};
use futures_util::task::AtomicWaker;
use pc_keyboard::{layouts, DecodedKey, HandleControl, Keyboard, ScancodeSet1};

static SCANCODE_QUEUE: OnceCell<ArrayQueue<u8>> = OnceCell::uninit();
static WAKER: AtomicWaker = AtomicWaker::new();

const SCANCODE_QUEUE_CAPACITY: usize = 128;

/// Push a scancode from the keyboard interrupt handler. Must stay allocation-free and
/// non-blocking; on a full or uninitialized queue it drops the byte with a warning.
pub(crate) fn add_scancode(scancode: u8) {
    if let Ok(queue) = SCANCODE_QUEUE.try_get() {
        if queue.push(scancode).is_err() {
            println!("WARNING: scancode queue full; dropping input");
        } else {
            WAKER.wake();
        }
    } else {
        println!("WARNING: scancode queue uninitialized; dropping input");
    }
}

/// A `Stream` of raw scancodes. Construct once (it initializes the shared queue).
pub struct ScancodeStream {
    _private: (),
}

impl ScancodeStream {
    pub fn new() -> Self {
        SCANCODE_QUEUE
            .try_init_once(|| ArrayQueue::new(SCANCODE_QUEUE_CAPACITY))
            .expect("ScancodeStream::new must be called only once");
        ScancodeStream { _private: () }
    }
}

impl Default for ScancodeStream {
    fn default() -> Self {
        Self::new()
    }
}

impl Stream for ScancodeStream {
    type Item = u8;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<u8>> {
        let queue = SCANCODE_QUEUE
            .try_get()
            .expect("scancode queue not initialized");

        // Fast path: a byte is already waiting.
        if let Some(scancode) = queue.pop() {
            return Poll::Ready(Some(scancode));
        }

        // Slow path: register interest, then re-check to close the race where a byte
        // arrives between the pop above and the registration.
        WAKER.register(cx.waker());
        match queue.pop() {
            Some(scancode) => {
                WAKER.take();
                Poll::Ready(Some(scancode))
            }
            None => Poll::Pending,
        }
    }
}

/// Async task: decode scancodes from the stream and echo characters to the screen.
pub async fn print_keypresses() {
    let mut scancodes = ScancodeStream::new();
    let mut keyboard = Keyboard::new(
        ScancodeSet1::new(),
        layouts::Us104Key,
        HandleControl::Ignore,
    );

    while let Some(scancode) = scancodes.next().await {
        if let Ok(Some(key_event)) = keyboard.add_byte(scancode) {
            if let Some(key) = keyboard.process_keyevent(key_event) {
                match key {
                    DecodedKey::Unicode(character) => print!("{}", character),
                    DecodedKey::RawKey(key) => print!("{:?}", key),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{add_scancode, ScancodeStream};
    use crate::task::{executor::Executor, Task};
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, Ordering};
    use futures_util::stream::StreamExt;
    use spin::Mutex;

    #[test_case]
    fn scancode_stream_roundtrip() {
        static GOT: Mutex<Vec<u8>> = Mutex::new(Vec::new());
        static DONE: AtomicBool = AtomicBool::new(false);

        async fn read_two() {
            let mut stream = ScancodeStream::new();
            for _ in 0..2 {
                let scancode = stream.next().await.expect("stream ended early");
                GOT.lock().push(scancode);
            }
            DONE.store(true, Ordering::SeqCst);
        }

        let mut executor = Executor::new();
        executor.spawn(Task::new(read_two()));
        // First drain initializes the queue and parks on an empty stream.
        executor.run_ready_tasks();
        // Injecting scancodes (as the IRQ would) must wake the task and deliver them.
        add_scancode(0x1E);
        add_scancode(0x9E);
        executor.run_ready_tasks();

        assert!(DONE.load(Ordering::SeqCst), "task did not complete");
        assert_eq!(&GOT.lock()[..], &[0x1E, 0x9E]);
    }

    #[test_case]
    fn scancode_set1_decodes_letter_a() {
        use pc_keyboard::{layouts, DecodedKey, HandleControl, Keyboard, ScancodeSet1};
        let mut keyboard = Keyboard::new(
            ScancodeSet1::new(),
            layouts::Us104Key,
            HandleControl::Ignore,
        );
        // 0x1E is the make (press) code for the 'a' key in scancode set 1.
        let event = keyboard
            .add_byte(0x1E)
            .expect("valid scancode")
            .expect("a key event");
        let decoded = keyboard.process_keyevent(event).expect("a decoded key");
        assert_eq!(decoded, DecodedKey::Unicode('a'));
    }
}
