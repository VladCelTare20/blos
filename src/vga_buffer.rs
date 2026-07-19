//! Text console over the UEFI **linear framebuffer**.
//!
//! Under UEFI there is no legacy `0xb8000` VGA text buffer; the bootloader hands us a linear
//! framebuffer (a grid of RGB pixels). This module renders a text console into it: an embedded 8×8
//! bitmap font ([`font8x8`]) scaled up, a cursor, line wrapping, and hardware-fast scrolling by
//! moving framebuffer memory. It keeps the historical `vga_buffer` name and public surface — the
//! `print!`/`println!` macros, [`blit`]/[`set_cursor`]/[`clear_screen`]/[`backspace`], and the
//! [`Color`]/[`ColorCode`] palette — so the shell, the full-screen editor, and every caller work
//! unchanged. All rendering short-circuits until [`init`] installs a framebuffer (see [`ACTIVE`]),
//! so early boot and the test kernels (which have no console) never touch video memory.

use bootloader_api::info::{FrameBuffer, PixelFormat};
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts;

/// Scale factor applied to the 8×8 font, so a glyph cell is `8 * SCALE` pixels square. On the
/// typical 1280×800 framebuffer this yields an 80×50 character grid at a readable size.
const SCALE: usize = 2;
const GLYPH: usize = 8;
const CELL: usize = GLYPH * SCALE;

/// The 16 classic text-mode colors (kept for source compatibility; mapped to RGB when rendering).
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

impl Color {
    /// The classic VGA palette entry for this color, as a `0x00RRGGBB` value.
    const fn rgb(self) -> u32 {
        match self {
            Color::Black => 0x0000_0000,
            Color::Blue => 0x0000_00AA,
            Color::Green => 0x0000_AA00,
            Color::Cyan => 0x0000_AAAA,
            Color::Red => 0x00AA_0000,
            Color::Magenta => 0x00AA_00AA,
            Color::Brown => 0x00AA_5500,
            Color::LightGray => 0x00AA_AAAA,
            Color::DarkGray => 0x0055_5555,
            Color::LightBlue => 0x0055_55FF,
            Color::LightGreen => 0x0055_FF55,
            Color::LightCyan => 0x0055_FFFF,
            Color::LightRed => 0x00FF_5555,
            Color::Pink => 0x00FF_55FF,
            Color::Yellow => 0x00FF_FF55,
            Color::White => 0x00FF_FFFF,
        }
    }
}

/// A packed foreground/background color pair (kept API-compatible with the old VGA attribute byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct ColorCode(u8);

impl ColorCode {
    pub const fn new(foreground: Color, background: Color) -> ColorCode {
        ColorCode((background as u8) << 4 | (foreground as u8))
    }
    fn fg(self) -> Color {
        COLORS[(self.0 & 0x0F) as usize]
    }
    fn bg(self) -> Color {
        COLORS[(self.0 >> 4) as usize]
    }
}

/// Index → `Color`, so a packed `ColorCode` nibble maps back to a palette entry.
const COLORS: [Color; 16] = [
    Color::Black,
    Color::Blue,
    Color::Green,
    Color::Cyan,
    Color::Red,
    Color::Magenta,
    Color::Brown,
    Color::LightGray,
    Color::DarkGray,
    Color::LightBlue,
    Color::LightGreen,
    Color::LightCyan,
    Color::LightRed,
    Color::Pink,
    Color::Yellow,
    Color::White,
];

/// Whether a framebuffer console is installed. False during early boot and in test kernels (which
/// print over serial); every rendering entry point short-circuits until [`init`] flips it on.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Enable or disable console rendering.
pub fn set_active(on: bool) {
    ACTIVE.store(on, Ordering::Relaxed);
}

#[inline]
fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// The framebuffer text console: a pixel surface plus a character grid, cursor, and color.
struct Console {
    buf: &'static mut [u8],
    width: usize,
    height: usize,
    stride_bytes: usize,
    bpp: usize,
    format: PixelFormat,
    cols: usize,
    rows: usize,
    cx: usize,
    cy: usize,
    color: ColorCode,
}

// SAFETY: the framebuffer is a stable, uniquely-owned MMIO region; the enclosing Mutex serializes
// all access, so the `&'static mut` inside is never aliased.
unsafe impl Send for Console {}

impl Console {
    /// Write one pixel at `(x, y)` in `rgb` (`0x00RRGGBB`), honoring the framebuffer's byte order.
    #[inline]
    fn pixel(&mut self, x: usize, y: usize, rgb: u32) {
        if x >= self.width || y >= self.height {
            return;
        }
        let off = y * self.stride_bytes + x * self.bpp;
        if off + self.bpp > self.buf.len() {
            return;
        }
        let (r, g, b) = ((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8);
        match self.format {
            PixelFormat::Rgb => {
                self.buf[off] = r;
                self.buf[off + 1] = g;
                self.buf[off + 2] = b;
            }
            PixelFormat::Bgr => {
                self.buf[off] = b;
                self.buf[off + 1] = g;
                self.buf[off + 2] = r;
            }
            PixelFormat::U8 => {
                // Rec. 601 luma approximation, cheap integer form.
                self.buf[off] = ((r as u32 * 54 + g as u32 * 183 + b as u32 * 19) >> 8) as u8;
            }
            _ => {}
        }
    }

    /// Fill the `SCALE×SCALE` block whose top-left cell-pixel is `(cx_px, cy_px)` offset by the
    /// glyph pixel `(gx, gy)`.
    #[inline]
    fn block(&mut self, cx_px: usize, cy_px: usize, gx: usize, gy: usize, rgb: u32) {
        for dy in 0..SCALE {
            for dx in 0..SCALE {
                self.pixel(cx_px + gx * SCALE + dx, cy_px + gy * SCALE + dy, rgb);
            }
        }
    }

    /// Render `ch` into character cell `(col, row)` with the given colors.
    fn draw_glyph(&mut self, col: usize, row: usize, ch: u8, color: ColorCode) {
        let glyph = font8x8::legacy::BASIC_LEGACY[(ch as usize).min(127)];
        let (fg, bg) = (color.fg().rgb(), color.bg().rgb());
        let (px, py) = (col * CELL, row * CELL);
        for (gy, bits) in glyph.iter().enumerate() {
            for gx in 0..GLYPH {
                let on = (bits >> gx) & 1 != 0;
                self.block(px, py, gx, gy, if on { fg } else { bg });
            }
        }
    }

    /// Advance to the start of the next line, scrolling if the cursor falls off the bottom.
    fn newline(&mut self) {
        self.cx = 0;
        self.cy += 1;
        if self.cy >= self.rows {
            self.scroll();
            self.cy = self.rows - 1;
        }
    }

    /// Scroll the text up one line by moving framebuffer memory, then clear the new bottom line.
    fn scroll(&mut self) {
        let row_bytes = CELL * self.stride_bytes;
        let used = self.rows * row_bytes;
        let used = used.min(self.buf.len());
        // Move rows [1..rows] up to [0..rows-1].
        self.buf.copy_within(row_bytes..used, 0);
        // Clear the bottom cell-row.
        let bg = self.color.bg().rgb();
        for y in (self.rows - 1) * CELL..self.rows * CELL {
            for x in 0..self.width {
                self.pixel(x, y, bg);
            }
        }
    }

    /// Write one byte to the console, handling newlines, wrapping, and scrolling.
    fn write_byte(&mut self, byte: u8) {
        match byte {
            b'\n' => self.newline(),
            b'\r' => self.cx = 0,
            byte => {
                if self.cx >= self.cols {
                    self.newline();
                }
                let ch = if (0x20..=0x7e).contains(&byte) {
                    byte
                } else {
                    0xfe
                };
                let (col, row, color) = (self.cx, self.cy, self.color);
                self.draw_glyph(col, row, ch, color);
                self.cx += 1;
            }
        }
    }

    fn write_string(&mut self, s: &str) {
        for b in s.bytes() {
            self.write_byte(b);
        }
    }

    /// Erase the character before the cursor on the current line.
    fn backspace(&mut self) {
        if self.cx > 0 {
            self.cx -= 1;
            let (col, row, color) = (self.cx, self.cy, self.color);
            self.draw_glyph(col, row, b' ', color);
        }
    }

    /// Clear the whole screen and home the cursor.
    fn clear(&mut self) {
        let bg = self.color.bg().rgb();
        for y in 0..self.height {
            for x in 0..self.width {
                self.pixel(x, y, bg);
            }
        }
        self.cx = 0;
        self.cy = 0;
    }

    /// Render a full screen from `cells` (row-major ASCII), for full-screen programs.
    fn blit(&mut self, cells: &[u8]) {
        let color = self.color;
        for row in 0..self.rows {
            for col in 0..self.cols {
                let raw = cells.get(row * self.cols + col).copied().unwrap_or(b' ');
                let ch = if (0x20..=0x7e).contains(&raw) {
                    raw
                } else {
                    b' '
                };
                self.draw_glyph(col, row, ch, color);
            }
        }
        self.cx = 0;
        self.cy = 0;
    }
}

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_string(s);
        Ok(())
    }
}

/// The global console, installed by [`init`] once the bootloader's framebuffer is available.
static CONSOLE: Mutex<Option<Console>> = Mutex::new(None);

/// Install the framebuffer console over `fb` and start rendering. Call once, early in boot.
pub fn init(fb: FrameBuffer) {
    let info = fb.info();
    let buf = fb.into_buffer();
    let mut console = Console {
        buf,
        width: info.width,
        height: info.height,
        stride_bytes: info.stride * info.bytes_per_pixel,
        bpp: info.bytes_per_pixel,
        format: info.pixel_format,
        cols: info.width / CELL,
        rows: info.height / CELL,
        cx: 0,
        cy: 0,
        color: crate::config::DEFAULT_VGA_COLOR,
    };
    console.clear();
    *CONSOLE.lock() = Some(console);
    set_active(true);
}

/// Run `f` with the console locked and interrupts off (so an IRQ-context print can't deadlock),
/// if a console is installed and active.
fn with_console<R>(f: impl FnOnce(&mut Console) -> R) -> Option<R> {
    if !active() {
        return None;
    }
    interrupts::without_interrupts(|| CONSOLE.lock().as_mut().map(f))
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
    with_console(|c| c.write_fmt(args).ok());
}

/// Clear the screen.
pub fn clear_screen() {
    with_console(|c| c.clear());
}

/// Erase the previous character.
pub fn backspace() {
    with_console(|c| c.backspace());
}

/// Render a full screen from `cells` (row-major ASCII), for full-screen programs.
pub fn blit(cells: &[u8]) {
    with_console(|c| c.blit(cells));
}

/// The console's character-grid size as `(rows, cols)`. Falls back to a classic 25×80 when no
/// console is installed (e.g. in a test kernel), so callers of the screen-dimensions syscall always
/// get sane values.
pub fn screen_dims() -> (usize, usize) {
    with_console(|c| (c.rows, c.cols)).unwrap_or((25, 80))
}

/// Position the cursor at character cell `(row, col)`. On the framebuffer the cursor is purely
/// logical (there is no hardware cursor), so this moves where the next glyph will be drawn.
pub fn set_cursor(row: usize, col: usize) {
    with_console(|c| {
        c.cy = row.min(c.rows.saturating_sub(1));
        c.cx = col.min(c.cols.saturating_sub(1));
    });
}
