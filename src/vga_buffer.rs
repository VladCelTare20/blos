//! VGA text-mode driver: a `Writer` over the 0xb8000 text buffer plus the
//! `print!`/`println!` macros. All buffer accesses are volatile so the compiler
//! never elides or reorders writes to memory-mapped I/O.

use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};
use lazy_static::lazy_static;
use spin::Mutex;
use volatile::Volatile;
use x86_64::instructions::interrupts;

/// Whether a real, mapped text console is available. It is **false** during early UEFI boot: the
/// bootloader hands us a linear framebuffer, not the legacy `0xb8000` text buffer (which is
/// unmapped), so every rendering entry point below short-circuits until a console is brought up.
/// Stage 2 replaces this driver with a framebuffer console and flips this on. Serial logging is
/// independent and always works.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Enable or disable text-console rendering (see [`ACTIVE`]).
pub fn set_active(on: bool) {
    ACTIVE.store(on, Ordering::Relaxed);
}

#[inline]
fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// The 16 VGA text-mode colors.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Color {
    Black = 0,
    Blue = 1,
    Green = 2,
    Cyan = 3,
    Red = 4,
    Magenta = 5,
    Brown = 6,
    LightGray = 7,
    DarkGray = 8,
    LightBlue = 9,
    LightGreen = 10,
    LightCyan = 11,
    LightRed = 12,
    Pink = 13,
    Yellow = 14,
    White = 15,
}

/// A packed foreground/background attribute byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct ColorCode(u8);

impl ColorCode {
    pub const fn new(foreground: Color, background: Color) -> ColorCode {
        ColorCode((background as u8) << 4 | (foreground as u8))
    }
}

/// A character cell: code point + attribute, laid out exactly as the hardware expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
struct ScreenChar {
    ascii_character: u8,
    color_code: ColorCode,
}

const BUFFER_HEIGHT: usize = 25;
const BUFFER_WIDTH: usize = 80;

#[repr(transparent)]
struct Buffer {
    chars: [[Volatile<ScreenChar>; BUFFER_WIDTH]; BUFFER_HEIGHT],
}

/// Cursor + color state writing into the memory-mapped VGA buffer.
pub struct Writer {
    column_position: usize,
    color_code: ColorCode,
    buffer: &'static mut Buffer,
}

impl Writer {
    /// Write one byte, wrapping at the line end and scrolling at the screen bottom.
    pub fn write_byte(&mut self, byte: u8) {
        match byte {
            b'\n' => self.new_line(),
            byte => {
                if self.column_position >= BUFFER_WIDTH {
                    self.new_line();
                }
                let row = BUFFER_HEIGHT - 1;
                let col = self.column_position;
                let color_code = self.color_code;
                self.buffer.chars[row][col].write(ScreenChar {
                    ascii_character: byte,
                    color_code,
                });
                self.column_position += 1;
            }
        }
    }

    /// Write a string, substituting `■` for bytes outside the printable range.
    pub fn write_string(&mut self, s: &str) {
        for byte in s.bytes() {
            match byte {
                0x20..=0x7e | b'\n' => self.write_byte(byte),
                _ => self.write_byte(0xfe),
            }
        }
    }

    /// Set the active color for subsequently written characters.
    pub fn set_color(&mut self, color_code: ColorCode) {
        self.color_code = color_code;
    }

    /// Clear the whole screen and return the cursor to the top-left.
    pub fn clear_screen(&mut self) {
        for row in 0..BUFFER_HEIGHT {
            self.clear_row(row);
        }
        self.column_position = 0;
    }

    /// Render a whole screen at once: write `cells` (row-major ASCII, up to WIDTH×HEIGHT bytes)
    /// into the text buffer with the active color, padding any shortfall with spaces. For
    /// full-screen programs (a text editor) that own the entire screen and redraw it themselves,
    /// rather than the scrolling line model of [`write_byte`].
    pub fn blit(&mut self, cells: &[u8]) {
        for row in 0..BUFFER_HEIGHT {
            for col in 0..BUFFER_WIDTH {
                let raw = cells.get(row * BUFFER_WIDTH + col).copied().unwrap_or(b' ');
                let ascii = if (0x20..=0x7e).contains(&raw) {
                    raw
                } else {
                    b' '
                };
                self.buffer.chars[row][col].write(ScreenChar {
                    ascii_character: ascii,
                    color_code: self.color_code,
                });
            }
        }
        self.column_position = 0;
    }

    /// Erase the character before the cursor on the current (bottom) line, if any.
    pub fn backspace(&mut self) {
        if self.column_position > 0 {
            self.column_position -= 1;
            self.buffer.chars[BUFFER_HEIGHT - 1][self.column_position].write(ScreenChar {
                ascii_character: b' ',
                color_code: self.color_code,
            });
        }
    }

    fn new_line(&mut self) {
        for row in 1..BUFFER_HEIGHT {
            for col in 0..BUFFER_WIDTH {
                let character = self.buffer.chars[row][col].read();
                self.buffer.chars[row - 1][col].write(character);
            }
        }
        self.clear_row(BUFFER_HEIGHT - 1);
        self.column_position = 0;
    }

    fn clear_row(&mut self, row: usize) {
        let blank = ScreenChar {
            ascii_character: b' ',
            color_code: self.color_code,
        };
        for col in 0..BUFFER_WIDTH {
            self.buffer.chars[row][col].write(blank);
        }
    }
}

impl fmt::Write for Writer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_string(s);
        Ok(())
    }
}

lazy_static! {
    /// The global VGA writer. Interior mutability behind a spinlock; callers must go
    /// through [`_print`] (or lock explicitly) so access is serialized.
    pub static ref WRITER: Mutex<Writer> = Mutex::new(Writer {
        column_position: 0,
        color_code: crate::config::DEFAULT_VGA_COLOR,
        // SAFETY: 0xb8000 is the fixed address of the VGA text buffer, identity-mapped
        // by the bootloader. This is the only `&mut Buffer` in the kernel and every
        // access to it is serialized by the enclosing Mutex, so the aliasing is sound.
        buffer: unsafe { &mut *(0xb8000 as *mut Buffer) },
    });
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => ($crate::vga_buffer::_print(format_args!($($arg)*)));
}

#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ($crate::print!("{}\n", format_args!($($arg)*)));
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments) {
    use core::fmt::Write;
    if !active() {
        return;
    }
    // Hold the lock with interrupts disabled so a print from an IRQ can't deadlock.
    interrupts::without_interrupts(|| {
        WRITER.lock().write_fmt(args).unwrap();
    });
}

/// Clear the screen (interrupt-safe convenience wrapper over [`Writer::clear_screen`]).
pub fn clear_screen() {
    if !active() {
        return;
    }
    interrupts::without_interrupts(|| WRITER.lock().clear_screen());
}

/// Erase the previous character (interrupt-safe wrapper over [`Writer::backspace`]).
pub fn backspace() {
    if !active() {
        return;
    }
    interrupts::without_interrupts(|| WRITER.lock().backspace());
}

/// The text-mode screen dimensions, for full-screen programs.
pub const SCREEN_ROWS: usize = BUFFER_HEIGHT;
pub const SCREEN_COLS: usize = BUFFER_WIDTH;

/// Render a full screen from `cells` (interrupt-safe wrapper over [`Writer::blit`]).
pub fn blit(cells: &[u8]) {
    if !active() {
        return;
    }
    interrupts::without_interrupts(|| WRITER.lock().blit(cells));
}

/// Position the hardware text cursor at `(row, col)` via the VGA CRTC registers. Independent of
/// the writer's software column state (the buffer isn't touched), so a full-screen program can
/// place the blinking cursor wherever its own cursor logically is.
pub fn set_cursor(row: usize, col: usize) {
    use x86_64::instructions::port::Port;
    if !active() {
        return;
    }
    let pos = (row.min(BUFFER_HEIGHT - 1) * BUFFER_WIDTH + col.min(BUFFER_WIDTH - 1)) as u16;
    // SAFETY: 0x3D4/0x3D5 are the VGA CRTC index/data ports; writing the cursor-location
    // registers (0x0E/0x0F) only moves the blinking cursor.
    interrupts::without_interrupts(|| unsafe {
        let mut index: Port<u8> = Port::new(0x3D4);
        let mut data: Port<u8> = Port::new(0x3D5);
        index.write(0x0Fu8);
        data.write((pos & 0xFF) as u8);
        index.write(0x0Eu8);
        data.write((pos >> 8) as u8);
    });
}

// The legacy VGA text buffer at 0xb8000 does not exist under UEFI (the firmware gives us a linear
// framebuffer instead), so the old buffer-content unit tests were removed. A framebuffer console
// with its own tests replaces this driver in Stage 2.
