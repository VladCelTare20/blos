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
use lazy_static::lazy_static;
use pc_keyboard::{layouts, DecodedKey, HandleControl, Keyboard, ScancodeSet1};
use spin::Mutex;

static SCANCODE_QUEUE: OnceCell<ArrayQueue<u8>> = OnceCell::uninit();
static WAKER: AtomicWaker = AtomicWaker::new();

const SCANCODE_QUEUE_CAPACITY: usize = 128;

/// Initialize the shared scancode queue if it isn't already, and return it. Idempotent, so both
/// the async [`ScancodeStream`] and the synchronous [`read_line`] can bring it up.
fn scancode_queue() -> &'static ArrayQueue<u8> {
    let _ = SCANCODE_QUEUE.try_init_once(|| ArrayQueue::new(SCANCODE_QUEUE_CAPACITY));
    SCANCODE_QUEUE
        .try_get()
        .expect("scancode queue initialized just above")
}

lazy_static! {
    /// Decoder for synchronous line reads (`SYS_READLINE`). Separate from the async task's
    /// decoder; only one consumer of the scancode queue is active at a time (a foreground user
    /// program while it runs, otherwise the async echo task).
    static ref LINE_KEYBOARD: Mutex<Keyboard<layouts::Us104Key, ScancodeSet1>> =
        Mutex::new(Keyboard::new(ScancodeSet1::new(), layouts::Us104Key, HandleControl::Ignore));
}

/// Read a line of console input into `buf` (up to its length), blocking cooperatively until
/// Enter. Backspace edits; typed characters are echoed. Returns the line length (no newline).
/// Used to service `SYS_READLINE` for userspace programs like the shell.
pub fn read_line(buf: &mut [u8]) -> usize {
    let queue = scancode_queue();
    let mut len = 0usize;
    loop {
        while let Some(scancode) = queue.pop() {
            let decoded = {
                let mut kb = LINE_KEYBOARD.lock();
                kb.add_byte(scancode)
                    .ok()
                    .flatten()
                    .and_then(|ev| kb.process_keyevent(ev))
            };
            let Some(DecodedKey::Unicode(c)) = decoded else {
                continue;
            };
            // Echo to both the VGA screen and the serial console, so an interactive session
            // works over a serial line (headless server) as well as on a monitor.
            match c {
                '\n' | '\r' => {
                    println!();
                    crate::serial_println!();
                    return len;
                }
                '\u{8}' | '\u{7f}' => {
                    if len > 0 {
                        len -= 1;
                        crate::vga_buffer::backspace();
                        crate::serial_print!("\u{8} \u{8}");
                    }
                }
                c if !c.is_control() && len < buf.len() => {
                    buf[len] = c as u8;
                    len += 1;
                    print!("{c}");
                    crate::serial_print!("{c}");
                }
                _ => {}
            }
        }
        // Nothing buffered; yield so input can arrive and other threads run.
        crate::sched::thread::yield_now();
    }
}

/// Codes returned by [`read_key`] for keys that don't map to a character. They sit above the
/// Unicode range (max `0x10_FFFF`) so a caller can tell a navigation key from a typed character
/// with a single comparison. Mirrored in the userland `rt` crate.
pub const KEY_SPECIAL_BASE: u64 = 0x1100_0000;
pub const KEY_LEFT: u64 = KEY_SPECIAL_BASE + 1;
pub const KEY_RIGHT: u64 = KEY_SPECIAL_BASE + 2;
pub const KEY_UP: u64 = KEY_SPECIAL_BASE + 3;
pub const KEY_DOWN: u64 = KEY_SPECIAL_BASE + 4;
pub const KEY_HOME: u64 = KEY_SPECIAL_BASE + 5;
pub const KEY_END: u64 = KEY_SPECIAL_BASE + 6;
pub const KEY_DELETE: u64 = KEY_SPECIAL_BASE + 7;
pub const KEY_PGUP: u64 = KEY_SPECIAL_BASE + 8;
pub const KEY_PGDN: u64 = KEY_SPECIAL_BASE + 9;
pub const KEY_ESC: u64 = KEY_SPECIAL_BASE + 10;

/// Read one keypress, blocking cooperatively until a key is decoded. A printable or control key
/// returns its Unicode scalar (Enter = `\n`, Tab = `\t`, Backspace = `0x08`); a navigation key
/// (arrows, Home/End, Delete, …) returns a `KEY_*` code. This is the raw-input primitive behind
/// `SYS_READKEY`, letting a userspace program (the shell's line editor, a text editor) drive its
/// own editing and redisplay instead of the kernel's cooked [`read_line`].
pub fn read_key() -> u64 {
    let queue = scancode_queue();
    loop {
        while let Some(scancode) = queue.pop() {
            let decoded = {
                let mut kb = LINE_KEYBOARD.lock();
                kb.add_byte(scancode)
                    .ok()
                    .flatten()
                    .and_then(|ev| kb.process_keyevent(ev))
            };
            match decoded {
                // Escape often arrives as the control character rather than a raw key; normalize it
                // so callers only ever see `KEY_ESC`.
                Some(DecodedKey::Unicode('\u{1b}')) => return KEY_ESC,
                Some(DecodedKey::Unicode(c)) => return c as u64,
                Some(DecodedKey::RawKey(k)) => {
                    use pc_keyboard::KeyCode;
                    return match k {
                        KeyCode::ArrowLeft => KEY_LEFT,
                        KeyCode::ArrowRight => KEY_RIGHT,
                        KeyCode::ArrowUp => KEY_UP,
                        KeyCode::ArrowDown => KEY_DOWN,
                        KeyCode::Home => KEY_HOME,
                        KeyCode::End => KEY_END,
                        KeyCode::Delete => KEY_DELETE,
                        KeyCode::PageUp => KEY_PGUP,
                        KeyCode::PageDown => KEY_PGDN,
                        KeyCode::Escape => KEY_ESC,
                        KeyCode::Return => '\n' as u64,
                        KeyCode::Backspace => 0x08,
                        KeyCode::Tab => '\t' as u64,
                        _ => continue, // modifiers and other keys: keep waiting
                    };
                }
                None => {}
            }
        }
        // Nothing buffered; yield so input can arrive and other threads run.
        crate::sched::thread::yield_now();
    }
}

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

/// Inject a raw scancode as if it came from the keyboard IRQ, initializing the queue if needed.
/// For feeding synthetic input (tests) to the console line reader.
pub fn inject_scancode(scancode: u8) {
    let _ = scancode_queue().push(scancode);
}

/// A `Stream` of raw scancodes. Construct once (it initializes the shared queue).
pub struct ScancodeStream {
    _private: (),
}

impl ScancodeStream {
    pub fn new() -> Self {
        // Idempotent: the synchronous `read_line` path may have already initialized the queue.
        let _ = SCANCODE_QUEUE.try_init_once(|| ArrayQueue::new(SCANCODE_QUEUE_CAPACITY));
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
