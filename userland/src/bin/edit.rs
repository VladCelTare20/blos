//! `edit <file>` — a minimal full-screen text editor. It loads a file into a fixed text buffer,
//! renders the visible window each keystroke (scrolling to follow the cursor) with a status line,
//! and supports insert/Backspace/Delete, Enter, arrow/Home/End navigation, and an Esc menu to
//! save-and-quit or quit. The whole screen is repainted with one `screen_blit` per keypress and
//! the hardware cursor is placed to match. Text lives in static (BSS) memory, so the user stack
//! stays small.
#![no_std]
#![no_main]

use rt::{
    args, close, entry, open, println, read_all, read_key, screen_blit, screen_cursor, screen_dims,
    write_file, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ESC, KEY_HOME, KEY_LEFT, KEY_RIGHT, KEY_UP,
    O_READ,
};

const CAP: usize = 64 * 1024;
static mut TEXT: [u8; CAP] = [0; CAP];

/// The editable text buffer (static BSS). Single-use: this program is single-threaded.
fn text_buf() -> &'static mut [u8] {
    // SAFETY: single-threaded, non-reentrant userspace program; one live borrow at a time.
    unsafe { &mut *core::ptr::addr_of_mut!(TEXT) }
}

fn main() -> u64 {
    let Some(path) = args().nth(1) else {
        println!("usage: edit <file>");
        return 1;
    };
    let text = text_buf();

    // Load the file (an absent file starts an empty buffer, created on save).
    let mut len = 0usize;
    if let Some(fd) = open(path, O_READ) {
        len = read_all(fd, text);
        close(fd);
    }

    let (rows, cols) = screen_dims();
    let textrows = rows - 1; // last row is the status line
    let mut scr = [b' '; 2000];
    let mut cursor = 0usize;
    let mut top = 0usize; // first visible text line

    loop {
        // --- render ---
        let (crow, ccol) = row_col(&text[..len], cursor);
        if crow < top {
            top = crow;
        } else if crow >= top + textrows {
            top = crow - textrows + 1;
        }
        render(&mut scr, &text[..len], top, textrows, cols);
        let mut st = [b' '; 80];
        let mut w = 0;
        put(&mut st, &mut w, b"edit ");
        put(&mut st, &mut w, path.as_bytes());
        put(&mut st, &mut w, b"  Ln ");
        put_num(&mut st, &mut w, crow + 1);
        put(&mut st, &mut w, b" Col ");
        put_num(&mut st, &mut w, ccol + 1);
        put(&mut st, &mut w, b"   Esc: menu");
        set_status(&mut scr, rows, cols, &st[..w]);
        screen_blit(&scr[..rows * cols]);
        screen_cursor(crow - top, ccol.min(cols - 1));

        // --- input ---
        let key = read_key();
        if key == KEY_ESC {
            set_status(
                &mut scr,
                rows,
                cols,
                b"Save changes?   [s] save & quit    [q] quit without saving    [c] cancel",
            );
            screen_blit(&scr[..rows * cols]);
            match read_key() {
                k if k == 's' as u64 => {
                    write_file(path, &text[..len]);
                    return 0;
                }
                k if k == 'q' as u64 => return 0,
                _ => {} // cancel: fall through and keep editing
            }
        } else if key == 0x08 {
            if cursor > 0 {
                text.copy_within(cursor..len, cursor - 1);
                len -= 1;
                cursor -= 1;
            }
        } else if key == KEY_DELETE {
            if cursor < len {
                text.copy_within(cursor + 1..len, cursor);
                len -= 1;
            }
        } else if key == KEY_LEFT {
            cursor = cursor.saturating_sub(1);
        } else if key == KEY_RIGHT {
            if cursor < len {
                cursor += 1;
            }
        } else if key == KEY_HOME {
            cursor = line_start(&text[..len], cursor);
        } else if key == KEY_END {
            cursor = line_end(&text[..len], cursor);
        } else if key == KEY_UP {
            cursor = move_up(&text[..len], cursor);
        } else if key == KEY_DOWN {
            cursor = move_down(&text[..len], cursor);
        } else if key == '\n' as u64 || key == '\r' as u64 {
            if len < CAP {
                text.copy_within(cursor..len, cursor + 1);
                text[cursor] = b'\n'; // store a canonical newline whichever key delivered it
                len += 1;
                cursor += 1;
            }
        } else if (0x20..0x7f).contains(&key) && len < CAP {
            text.copy_within(cursor..len, cursor + 1);
            text[cursor] = key as u8;
            len += 1;
            cursor += 1;
        }
    }
}

/// The (row, column) of byte offset `pos` within `text`.
fn row_col(text: &[u8], pos: usize) -> (usize, usize) {
    let mut row = 0;
    let mut col = 0;
    for &b in &text[..pos.min(text.len())] {
        if b == b'\n' {
            row += 1;
            col = 0;
        } else {
            col += 1;
        }
    }
    (row, col)
}

/// Offset of the start of the line containing `pos`.
fn line_start(text: &[u8], pos: usize) -> usize {
    let mut i = pos.min(text.len());
    while i > 0 && text[i - 1] != b'\n' {
        i -= 1;
    }
    i
}

/// Offset of the end (the newline, or end of text) of the line containing `pos`.
fn line_end(text: &[u8], pos: usize) -> usize {
    let mut i = pos.min(text.len());
    while i < text.len() && text[i] != b'\n' {
        i += 1;
    }
    i
}

fn move_up(text: &[u8], pos: usize) -> usize {
    let ls = line_start(text, pos);
    if ls == 0 {
        return pos;
    }
    let col = pos - ls;
    let prev_ls = line_start(text, ls - 1);
    let prev_len = (ls - 1) - prev_ls;
    prev_ls + col.min(prev_len)
}

fn move_down(text: &[u8], pos: usize) -> usize {
    let le = line_end(text, pos);
    if le >= text.len() {
        return pos;
    }
    let col = pos - line_start(text, pos);
    let next_ls = le + 1;
    let next_len = line_end(text, next_ls) - next_ls;
    next_ls + col.min(next_len)
}

/// Fill `scr` with the text window: lines `[top, top+textrows)` laid out row-major with `cols`
/// columns; the status row is left blank for [`set_status`].
fn render(scr: &mut [u8; 2000], text: &[u8], top: usize, textrows: usize, cols: usize) {
    for c in scr.iter_mut() {
        *c = b' ';
    }
    let mut line = 0;
    let mut col = 0;
    for &b in text {
        if b == b'\n' {
            line += 1;
            col = 0;
            continue;
        }
        if line >= top && line < top + textrows && col < cols {
            scr[(line - top) * cols + col] = b;
        }
        col += 1;
    }
}

/// Write `msg` into the status (last) row, padded with spaces.
fn set_status(scr: &mut [u8; 2000], rows: usize, cols: usize, msg: &[u8]) {
    let base = (rows - 1) * cols;
    for col in 0..cols {
        scr[base + col] = msg.get(col).copied().unwrap_or(b' ');
    }
}

/// Append `s` to a fixed status buffer at `*w`.
fn put(st: &mut [u8; 80], w: &mut usize, s: &[u8]) {
    for &c in s {
        if *w < st.len() {
            st[*w] = c;
            *w += 1;
        }
    }
}

/// Append the decimal digits of `n` to the status buffer.
fn put_num(st: &mut [u8; 80], w: &mut usize, mut n: usize) {
    let mut digits = [0u8; 20];
    let mut d = 0;
    loop {
        digits[d] = b'0' + (n % 10) as u8;
        d += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in (0..d).rev() {
        if *w < st.len() {
            st[*w] = digits[i];
            *w += 1;
        }
    }
}

entry!(main);
