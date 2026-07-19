//! Per-process **file descriptors** — the Unix I/O foundation.
//!
//! Each process owns a small table mapping descriptor numbers to open objects: the console
//! (`stdin`/`stdout`/`stderr` at 0/1/2) or an open file (a path plus a byte offset). Programs use
//! the usual `open`/`read`/`write`/`lseek`/`close`/`dup` on these numbers, and a child inherits a
//! *copy* of its parent's table on `fork`/spawn. Later objects (pipes, sockets) slot into the same
//! `Fd` enum, so pipes and redirection can be built on top without changing the syscall surface.
//!
//! **Locking:** like the process table, `FD_TABLES` is reached both from syscalls (interrupts off)
//! and could be touched by a preemptible context, so every access holds interrupts off for its
//! (short) critical section ([`with_tables`]). I/O that can block or yield — a console read — is
//! done *outside* the lock via a snapshot-then-act pattern, so the table lock is never held across
//! a yield.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use lazy_static::lazy_static;
use spin::Mutex;

/// `open` flags (bitmask), matching the userland `rt`.
pub const O_READ: u64 = 1;
pub const O_WRITE: u64 = 2;
pub const O_CREATE: u64 = 4;
pub const O_APPEND: u64 = 8;
pub const O_TRUNC: u64 = 16;

/// `lseek` whence values.
pub const SEEK_SET: u64 = 0;
pub const SEEK_CUR: u64 = 1;
pub const SEEK_END: u64 = 2;

/// Which standard stream a console descriptor is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Console {
    In,
    Out,
    Err,
}

/// One open I/O object behind a descriptor.
#[derive(Clone)]
enum Fd {
    /// The console: `In` reads a line of keyboard input; `Out`/`Err` write to the screen + serial.
    Console(Console),
    /// An open file: its path in the VFS plus the current byte offset.
    File {
        path: String,
        offset: usize,
        writable: bool,
        append: bool,
    },
}

/// A process's descriptor table: descriptor number → open object (or a hole from a `close`).
#[derive(Clone)]
struct FdTable {
    slots: Vec<Option<Fd>>,
}

impl FdTable {
    /// A fresh table with the three standard streams open at 0/1/2.
    fn standard() -> Self {
        FdTable {
            slots: vec![
                Some(Fd::Console(Console::In)),
                Some(Fd::Console(Console::Out)),
                Some(Fd::Console(Console::Err)),
            ],
        }
    }

    /// Install `fd` at the lowest free descriptor number and return it.
    fn insert(&mut self, fd: Fd) -> usize {
        if let Some(i) = self.slots.iter().position(|s| s.is_none()) {
            self.slots[i] = Some(fd);
            i
        } else {
            self.slots.push(Some(fd));
            self.slots.len() - 1
        }
    }

    fn get(&self, fd: usize) -> Option<&Fd> {
        self.slots.get(fd).and_then(|s| s.as_ref())
    }

    fn get_mut(&mut self, fd: usize) -> Option<&mut Fd> {
        self.slots.get_mut(fd).and_then(|s| s.as_mut())
    }
}

lazy_static! {
    /// Every process's descriptor table, by pid. See the module-level locking note.
    static ref FD_TABLES: Mutex<BTreeMap<u64, FdTable>> = Mutex::new(BTreeMap::new());
}

/// Run `f` with the descriptor tables locked and interrupts off.
fn with_tables<R>(f: impl FnOnce(&mut BTreeMap<u64, FdTable>) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut FD_TABLES.lock()))
}

/// Run `f` with process `pid`'s table — creating the standard one (0/1/2 = console) if it has
/// none — and interrupts off. So any process gets sensible stdio the first time it touches an fd,
/// even one spawned outside the normal launchers (a hand-assembled demo, say).
fn with_table<R>(pid: u64, f: impl FnOnce(&mut FdTable) -> R) -> R {
    with_tables(|t| f(t.entry(pid).or_insert_with(FdTable::standard)))
}

/// Give process `pid` a fresh table with the standard streams open. Called when a process is
/// registered, before it runs.
pub fn init_process(pid: u64) {
    with_tables(|t| {
        t.insert(pid, FdTable::standard());
    });
}

/// Give the forked/spawned child `child` a *copy* of `parent`'s open descriptors (or the standard
/// streams if the parent has no table). Called before the child runs, so it inherits the parent's
/// I/O — the basis for shell redirection.
pub fn inherit(parent: u64, child: u64) {
    with_tables(|t| {
        let table = t.get(&parent).cloned().unwrap_or_else(FdTable::standard);
        t.insert(child, table);
    });
}

/// Release process `pid`'s descriptor table (called on exit).
pub fn exit_process(pid: u64) {
    with_tables(|t| {
        t.remove(&pid);
    });
}

/// `open(path, flags)` → a new descriptor, or `None` on error. Honours `O_CREATE`/`O_TRUNC`/
/// `O_APPEND`.
pub fn open(pid: u64, path: &str, flags: u64) -> Option<usize> {
    let exists = crate::fs::exists(path);
    if !exists {
        if flags & O_CREATE == 0 {
            return None;
        }
        crate::fs::write(path, &[]).ok()?; // create empty
    } else if flags & O_TRUNC != 0 && flags & O_WRITE != 0 {
        crate::fs::write(path, &[]).ok()?; // truncate
    }
    let writable = flags & O_WRITE != 0;
    let append = flags & O_APPEND != 0;
    let offset = if append { file_len(path) } else { 0 };
    Some(with_table(pid, |tb| {
        tb.insert(Fd::File {
            path: path.into(),
            offset,
            writable,
            append,
        })
    }))
}

/// `close(fd)` → whether it was open.
pub fn close(pid: u64, fd: usize) -> bool {
    with_table(pid, |tb| {
        tb.slots
            .get_mut(fd)
            .map(|s| s.take().is_some())
            .unwrap_or(false)
    })
}

/// `dup(fd)` → a new descriptor referring to the same object, or `None` if `fd` is closed.
pub fn dup(pid: u64, fd: usize) -> Option<usize> {
    with_table(pid, |tb| {
        let obj = tb.get(fd)?.clone();
        Some(tb.insert(obj))
    })
}

/// `dup2(oldfd, newfd)` → make `newfd` refer to `oldfd`'s object (closing whatever `newfd` was),
/// returning `newfd`. `None` if `oldfd` is closed.
pub fn dup2(pid: u64, oldfd: usize, newfd: usize) -> Option<usize> {
    with_table(pid, |tb| {
        let obj = tb.get(oldfd)?.clone();
        if newfd >= tb.slots.len() {
            tb.slots.resize(newfd + 1, None);
        }
        tb.slots[newfd] = Some(obj);
        Some(newfd)
    })
}

/// `lseek(fd, off, whence)` → the new offset, or `None` on error / non-seekable descriptor.
pub fn lseek(pid: u64, fd: usize, off: i64, whence: u64) -> Option<usize> {
    // Snapshot the file path + current offset (SEEK_END reads the file) outside the fs read.
    let (path, cur) = with_table(pid, |tb| match tb.get(fd)? {
        Fd::File { path, offset, .. } => Some((path.clone(), *offset)),
        Fd::Console(_) => None,
    })?;
    let base = match whence {
        SEEK_SET => 0i64,
        SEEK_CUR => cur as i64,
        SEEK_END => file_len(&path) as i64,
        _ => return None,
    };
    let new = base.checked_add(off)?;
    if new < 0 {
        return None;
    }
    let new = new as usize;
    set_offset(pid, fd, new);
    Some(new)
}

/// `read(fd, buf)` → bytes read (0 = EOF / no input), or `None` on a bad/unreadable descriptor.
pub fn read(pid: u64, fd: usize, buf: &mut [u8]) -> Option<usize> {
    // Snapshot the descriptor's kind + state, then do the (possibly blocking) I/O outside the lock.
    enum Act {
        ConsoleIn,
        File(String, usize),
    }
    let act = with_table(pid, |tb| match tb.get(fd)? {
        Fd::Console(Console::In) => Some(Act::ConsoleIn),
        Fd::Console(_) => None, // stdout/stderr are not readable
        Fd::File { path, offset, .. } => Some(Act::File(path.clone(), *offset)),
    })?;
    match act {
        Act::ConsoleIn => Some(crate::task::keyboard::read_line(buf)),
        Act::File(path, offset) => {
            let data = crate::fs::read(&path).ok()?;
            if offset >= data.len() || buf.is_empty() {
                return Some(0); // at or past end of file
            }
            let n = core::cmp::min(buf.len(), data.len() - offset);
            buf[..n].copy_from_slice(&data[offset..offset + n]);
            advance(pid, fd, n);
            Some(n)
        }
    }
}

/// `write(fd, data)` → bytes written, or `None` on a bad/unwritable descriptor.
pub fn write(pid: u64, fd: usize, data: &[u8]) -> Option<usize> {
    enum Act {
        ConsoleOut,
        File {
            path: String,
            offset: usize,
            append: bool,
        },
    }
    let act = with_table(pid, |tb| match tb.get(fd)? {
        Fd::Console(Console::In) => None,
        Fd::Console(_) => Some(Act::ConsoleOut),
        Fd::File {
            writable: false, ..
        } => None,
        Fd::File {
            path,
            offset,
            append,
            ..
        } => Some(Act::File {
            path: path.clone(),
            offset: *offset,
            append: *append,
        }),
    })?;
    match act {
        Act::ConsoleOut => {
            if let Ok(s) = core::str::from_utf8(data) {
                crate::serial_print!("{s}");
                crate::print!("{s}");
            }
            Some(data.len())
        }
        Act::File {
            path,
            offset,
            append,
        } => {
            if append {
                let n = crate::fs::append(&path, data).ok()?;
                set_offset(pid, fd, file_len(&path));
                Some(n)
            } else {
                // Splice `data` in at `offset` (read-modify-write of the whole file).
                let mut cur = crate::fs::read(&path).unwrap_or_default();
                let end = offset + data.len();
                if end > cur.len() {
                    cur.resize(end, 0);
                }
                cur[offset..end].copy_from_slice(data);
                crate::fs::write(&path, &cur).ok()?;
                set_offset(pid, fd, end);
                Some(data.len())
            }
        }
    }
}

/// Length of the file at `path` (0 if it can't be read).
fn file_len(path: &str) -> usize {
    crate::fs::read(path).map(|d| d.len()).unwrap_or(0)
}

/// Advance an open file descriptor's offset by `n`.
fn advance(pid: u64, fd: usize, n: usize) {
    with_table(pid, |tb| {
        if let Some(Fd::File { offset, .. }) = tb.get_mut(fd) {
            *offset += n;
        }
    });
}

/// Set an open file descriptor's offset.
fn set_offset(pid: u64, fd: usize, value: usize) {
    with_table(pid, |tb| {
        if let Some(Fd::File { offset, .. }) = tb.get_mut(fd) {
            *offset = value;
        }
    });
}
