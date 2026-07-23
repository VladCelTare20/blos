//! Linux VFS: the file syscalls (`openat`/`read`/`write`/`lseek`/`fstat`/`getdents64`/…) over
//! BlOS's in-memory filesystem ([`crate::fs`]), with a **per-process Linux file-descriptor table**.
//!
//! Each Linux process gets its own table: fds 0/1/2 are the console (stdin/stdout/stderr), and
//! `openat` returns further fds backed by an open file, a directory (buffered for `getdents64`), or
//! one of the `/dev` special files. Paths are resolved relative to the process's cwd (`AT_FDCWD`) or
//! a directory fd, then handed to `fs`. This is what makes a Linux program able to open, read,
//! write, list, and stat files on BlOS. (Pipes and a real TTY line discipline arrive in P3/P4.)

use crate::fs::{self, FileKind};
use crate::linux::ready::{wait_on, Readiness};
use crate::user;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use spin::Mutex;

// errno values (returned as -errno).
const EBADF: i64 = 9;
const ENOENT: i64 = 2;
const EINVAL: i64 = 22;
const EACCES: i64 = 13;
const ENOTDIR: i64 = 20;
const EISDIR: i64 = 21;
const EEXIST: i64 = 17;
const ENOSYS: i64 = 38;
const ESPIPE: i64 = 29;
const ERANGE: i64 = 34;
const EFAULT: i64 = 14;
const EPIPE: i64 = 32;
const EAFNOSUPPORT: i64 = 97;
const ENOTCONN: i64 = 107;
const ECONNREFUSED: i64 = 111;

const AT_FDCWD: i64 = -100;

// open() flags (octal, as Linux defines them).
const O_TRUNC: u32 = 0o1000;
const O_APPEND: u32 = 0o2000;
const O_DIRECTORY: u32 = 0o200000;
const O_CLOEXEC: u32 = 0o2000000;
const O_CREAT: u32 = 0o100;

// lseek whence.
const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const SEEK_END: u64 = 2;

/// What a Linux file descriptor refers to.
#[derive(Clone)]
enum Obj {
    Stdin,
    Stdout,
    Stderr,
    File {
        path: String,
        pos: usize,
        append: bool,
    },
    Dir {
        entries: Vec<(String, FileKind)>,
        pos: usize,
    },
    Null,
    Zero,
    Random,
    /// The read / write end of an anonymous pipe (`pipe2`). The end wrappers refcount how many file
    /// descriptors hold each end, so the reader sees EOF when the last writer closes and the writer
    /// sees `EPIPE` when the last reader closes — the standard pipe semantics that make shell
    /// pipelines (`a | b`) work.
    PipeRead(ReadEnd),
    PipeWrite(WriteEnd),
    /// A TCP socket (`socket(AF_INET, SOCK_STREAM)`), backed by the kernel's [`crate::net::socket`]
    /// table once connected. Lets a Linux program open network connections — the basis for
    /// downloading software over the network.
    Socket(SockState),
}

/// The lifecycle of a Linux TCP socket fd.
#[derive(Clone)]
enum SockState {
    /// Freshly `socket()`-ed: no address, not connected.
    New,
    /// `bind()`-ed to a local port (a would-be server), not yet listening.
    Bound(u16),
    /// `listen()`-ing on a local port; `accept()` returns established connections.
    Listening(u16),
    /// An established connection: the handle into [`crate::net::socket`].
    Connected(usize),
}

/// The shared state of an anonymous pipe: a byte queue plus a count of how many fds hold each end,
/// and a [`Readiness`] registry per direction so blocked readers/writers PARK and are woken by the
/// other side (rather than busy-yield polling — Node Stage 2, Task 4).
struct Pipe {
    buf: Mutex<VecDeque<u8>>,
    readers: AtomicUsize,
    writers: AtomicUsize,
    /// Readers parked in [`pipe_read`] on an empty pipe. Woken when a writer appends bytes
    /// ([`pipe_write`] → `rd.wake()`) or when the LAST writer closes ([`WriteEnd::drop`] → EOF).
    rd: Readiness,
    /// Writers parked in [`pipe_write`] on a full buffer. Woken when a reader drains bytes
    /// ([`pipe_read`] → `wr.wake()`) or when the LAST reader closes ([`ReadEnd::drop`] → EPIPE).
    wr: Readiness,
}

/// Largest amount a pipe buffers before a writer blocks (Linux's default is 64 KiB).
const PIPE_CAPACITY: usize = 64 * 1024;

/// Park-turns taken by blocking pipe reads/writes: bumped once each time a blocking op has to PARK (a
/// reader waiting for data/EOF, or a writer waiting for space). It counts parks, NOT spins — the
/// increment precedes each `wait_on`, so a well-behaved op logs only a turn or two per call. Read via
/// [`pipe_wait_turns`]; `tests/linux_pipe_wake.rs` asserts it stays tiny as a *coarse* parked-vs-
/// spinning signal. It is NOT a hard busy-yield guard: a reversion that busy-yields on a free core
/// would still increment once and read low here. The durable evidence that the read genuinely PARKED
/// rather than pegged its core is the companion assertions there — the real elapsed wait, the no-wedge
/// concurrent-counter progress, and byte-exact payload delivery.
static PIPE_WAIT_TURNS: AtomicU64 = AtomicU64::new(0);

/// A snapshot of [`PIPE_WAIT_TURNS`].
pub(super) fn pipe_wait_turns() -> u64 {
    PIPE_WAIT_TURNS.load(Ordering::Relaxed)
}

/// A held **read** end of a pipe. `Clone`/`Drop` keep `Pipe::readers` exactly equal to the number
/// of live read fds — across `dup`, `fork` (the fd table is cloned) and `close` (the entry is
/// dropped) — with no manual bookkeeping at those sites.
struct ReadEnd(Arc<Pipe>);
impl Clone for ReadEnd {
    fn clone(&self) -> Self {
        self.0.readers.fetch_add(1, Ordering::SeqCst);
        ReadEnd(self.0.clone())
    }
}
impl Drop for ReadEnd {
    fn drop(&mut self) {
        // Publish the reader-gone state (decrement) BEFORE waking — the producer contract. When the
        // LAST reader closes, a writer parked on a full buffer must wake to observe `readers == 0`
        // and return `-EPIPE` (its `wait_on` predicate re-reads this same atomic).
        if self.0.readers.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.wr.wake();
        }
    }
}

/// A held **write** end of a pipe (mirror of [`ReadEnd`] for `Pipe::writers`).
struct WriteEnd(Arc<Pipe>);
impl Clone for WriteEnd {
    fn clone(&self) -> Self {
        self.0.writers.fetch_add(1, Ordering::SeqCst);
        WriteEnd(self.0.clone())
    }
}
impl Drop for WriteEnd {
    fn drop(&mut self) {
        // Publish the writer-gone state (decrement) BEFORE waking — the producer contract. When the
        // LAST writer closes, a reader parked on an empty pipe must wake to observe EOF
        // (`writers == 0`) and return `0` (its `wait_on` predicate re-reads this same atomic).
        if self.0.writers.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.rd.wake();
        }
    }
}

#[derive(Clone)]
struct FdEntry {
    obj: Obj,
    cloexec: bool,
}

/// A process's Linux fd table.
#[derive(Clone)]
struct Table {
    map: BTreeMap<i32, FdEntry>,
}

impl Table {
    fn new() -> Self {
        let mut map = BTreeMap::new();
        map.insert(
            0,
            FdEntry {
                obj: Obj::Stdin,
                cloexec: false,
            },
        );
        map.insert(
            1,
            FdEntry {
                obj: Obj::Stdout,
                cloexec: false,
            },
        );
        map.insert(
            2,
            FdEntry {
                obj: Obj::Stderr,
                cloexec: false,
            },
        );
        Table { map }
    }
    /// Insert `obj` at the lowest free descriptor (POSIX semantics) and return it.
    fn alloc(&mut self, obj: Obj, cloexec: bool) -> i32 {
        let mut fd = 0;
        while self.map.contains_key(&fd) {
            fd += 1;
        }
        self.map.insert(fd, FdEntry { obj, cloexec });
        fd
    }
}

static TABLES: Mutex<BTreeMap<u64, Table>> = Mutex::new(BTreeMap::new());

fn with_table<R>(pid: u64, f: impl FnOnce(&mut Table) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut t = TABLES.lock();
        f(t.entry(pid).or_insert_with(Table::new))
    })
}

/// Create `pid`'s table (stdin/stdout/stderr).
pub fn init(pid: u64) {
    with_table(pid, |_| {});
}

/// Drop `pid`'s table on exit.
pub fn exit(pid: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        TABLES.lock().remove(&pid);
    });
}

/// Give `child` a duplicate of `parent`'s fd table (POSIX `fork` semantics: every open descriptor
/// is inherited, including its current file offset). If the parent has no table yet, the child gets
/// a fresh one.
pub fn fork(parent: u64, child: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut t = TABLES.lock();
        let copy = t.get(&parent).cloned().unwrap_or_else(Table::new);
        t.insert(child, copy);
    });
}

// --- helpers ---

fn put64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn fill_random(dst: &mut [u8]) {
    // SAFETY: RDTSC is side-effect-free.
    let mut x = unsafe { core::arch::x86_64::_rdtsc() } ^ 0x2545_F491_4F6C_DD1D;
    for b in dst.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
}

/// A `/dev` special file, if `path` names one.
fn dev_obj(path: &str) -> Option<Obj> {
    match path {
        "/dev/null" => Some(Obj::Null),
        "/dev/zero" => Some(Obj::Zero),
        "/dev/random" | "/dev/urandom" => Some(Obj::Random),
        "/dev/tty" | "/dev/console" | "/dev/stdout" => Some(Obj::Stdout),
        "/dev/stdin" => Some(Obj::Stdin),
        _ => None,
    }
}

/// Resolve a (dirfd, path pointer) pair to an absolute BlOS path.
fn resolve(pid: u64, dirfd: i64, pathptr: u64) -> Result<String, i64> {
    let path = super::read_cstr(pathptr).ok_or(EINVAL)?;
    if path.starts_with('/') {
        Ok(fs::normalize_path("/", &path))
    } else if dirfd == AT_FDCWD {
        Ok(crate::env::resolve(pid, &path))
    } else {
        // Directory-fd-relative: we don't retain the dir path per fd, so only AT_FDCWD is supported
        // for relative paths right now (musl overwhelmingly uses AT_FDCWD). Treat others as cwd.
        Ok(crate::env::resolve(pid, &path))
    }
}

fn console_write(data: &[u8]) {
    match core::str::from_utf8(data) {
        Ok(s) => {
            crate::serial_print!("{s}");
            crate::print!("{s}");
        }
        Err(_) => {
            for &b in data {
                crate::serial_print!("{}", b as char);
            }
        }
    }
}

/// The console's cooked (canonical) input buffer: a line typed at the keyboard, delivered to Linux
/// `read`s a chunk at a time. There is a single physical console, so one shared buffer models the
/// controlling terminal's line discipline. (Only the foreground process should read it, exactly as
/// on a real TTY.)
static TTY_INBUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// `read()` on the console (stdin): canonical line discipline. Blocks (cooperatively) until a whole
/// line has been typed — echoing keystrokes and honoring backspace via the kernel's cooked line
/// reader — then hands back up to `count` bytes of it (including the terminating newline). A short
/// `read` leaves the rest buffered for the next call, so byte-at-a-time readers work too.
fn console_read(buf: u64, count: u64) -> u64 {
    if count == 0 {
        return 0;
    }
    // Refill from the keyboard when our line buffer runs dry.
    loop {
        let have = x86_64::instructions::interrupts::without_interrupts(|| TTY_INBUF.lock().len());
        if have > 0 {
            break;
        }
        let mut line = [0u8; 1024];
        let n = crate::task::keyboard::read_line(&mut line); // blocks until Enter; echoes
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut b = TTY_INBUF.lock();
            b.extend_from_slice(&line[..n]);
            b.push(b'\n');
        });
    }
    let Some(dst) = user::user_bytes_mut(buf, count) else {
        return (-EINVAL) as u64;
    };
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut b = TTY_INBUF.lock();
        let k = dst.len().min(b.len());
        dst[..k].copy_from_slice(&b[..k]);
        b.drain(..k);
        k as u64
    })
}

/// Whether `fd` is a terminal for `pid` — i.e. one of the three console descriptors still bound to
/// the console (stdin/stdout/stderr). Drives `ioctl(TCGETS)` (so `isatty` reports true) and the
/// other TTY `ioctl`s.
pub fn is_tty(pid: u64, fd: u64) -> bool {
    with_table(pid, |t| {
        matches!(
            t.map.get(&(fd as i32)).map(|e| &e.obj),
            Some(Obj::Stdin) | Some(Obj::Stdout) | Some(Obj::Stderr)
        )
    })
}

// --- syscalls ---

/// `openat(dirfd, path, flags, mode)` → a new fd, or `-errno`.
pub fn openat(pid: u64, dirfd: i64, pathptr: u64, flags: u32, _mode: u32) -> u64 {
    let path = match resolve(pid, dirfd, pathptr) {
        Ok(p) => p,
        Err(e) => return (-e) as u64,
    };
    let cloexec = flags & O_CLOEXEC != 0;
    if let Some(obj) = dev_obj(&path) {
        return with_table(pid, |t| t.alloc(obj, cloexec)) as u64;
    }
    match fs::stat(&path) {
        Ok(m) if m.kind == FileKind::Dir => {
            let entries = fs::list(&path)
                .map(|v| v.into_iter().map(|e| (e.name, e.kind)).collect())
                .unwrap_or_default();
            with_table(pid, |t| t.alloc(Obj::Dir { entries, pos: 0 }, cloexec)) as u64
        }
        Ok(m) => {
            if flags & O_DIRECTORY != 0 {
                return (-ENOTDIR) as u64;
            }
            if flags & O_TRUNC != 0 {
                let _ = fs::write(&path, b"");
            }
            let append = flags & O_APPEND != 0;
            let pos = if append { m.size } else { 0 };
            with_table(pid, |t| t.alloc(Obj::File { path, pos, append }, cloexec)) as u64
        }
        Err(_) => {
            if flags & O_CREAT != 0 {
                if fs::write(&path, b"").is_err() {
                    return (-EACCES) as u64;
                }
                let append = flags & O_APPEND != 0;
                with_table(pid, |t| {
                    t.alloc(
                        Obj::File {
                            path,
                            pos: 0,
                            append,
                        },
                        cloexec,
                    )
                }) as u64
            } else {
                (-ENOENT) as u64
            }
        }
    }
}

/// `read(fd, buf, count)`.
pub fn read(pid: u64, fd: u64, buf: u64, count: u64) -> u64 {
    // The console (stdin) and pipe reads block, cooperatively yielding while they wait — so they
    // must run *without* the table lock held (it is taken interrupts-off). Peek the object kind
    // first, releasing the lock before any potential block.
    enum RKind {
        Stdin,
        Pipe(Arc<Pipe>),
        Socket(usize),
        SockNotConn,
        Other,
    }
    let kind = with_table(pid, |t| {
        t.map.get(&(fd as i32)).map(|e| match &e.obj {
            Obj::Stdin => RKind::Stdin,
            Obj::PipeRead(r) => RKind::Pipe(r.0.clone()),
            Obj::Socket(SockState::Connected(h)) => RKind::Socket(*h),
            Obj::Socket(_) => RKind::SockNotConn,
            _ => RKind::Other,
        })
    });
    match kind {
        None => return (-EBADF) as u64,
        Some(RKind::Stdin) => return console_read(buf, count),
        Some(RKind::Pipe(p)) => return pipe_read(&p, buf, count),
        Some(RKind::Socket(h)) => return socket_read(h, buf, count),
        Some(RKind::SockNotConn) => return (-ENOTCONN) as u64,
        Some(RKind::Other) => {}
    }
    let Some(dst) = user::user_bytes_mut(buf, count) else {
        return (-EINVAL) as u64;
    };
    with_table(pid, |t| {
        let Some(e) = t.map.get_mut(&(fd as i32)) else {
            return (-EBADF) as u64;
        };
        match &mut e.obj {
            // Handled above (blocking console/pipe/socket read); unreachable here.
            Obj::Stdin | Obj::PipeRead(_) | Obj::Socket(_) => 0,
            Obj::PipeWrite(_) => (-EBADF) as u64,
            Obj::Null => 0,
            Obj::Zero => {
                dst.fill(0);
                dst.len() as u64
            }
            Obj::Random => {
                fill_random(dst);
                dst.len() as u64
            }
            Obj::File { path, pos, .. } => match fs::read(path) {
                Ok(data) => {
                    if *pos >= data.len() {
                        return 0;
                    }
                    let n = (data.len() - *pos).min(dst.len());
                    dst[..n].copy_from_slice(&data[*pos..*pos + n]);
                    *pos += n;
                    n as u64
                }
                Err(_) => (-ENOENT) as u64,
            },
            Obj::Dir { .. } => (-EISDIR) as u64,
            Obj::Stdout | Obj::Stderr => (-EBADF) as u64,
        }
    })
}

/// `write(fd, buf, count)`.
pub fn write(pid: u64, fd: u64, buf: u64, count: u64) -> u64 {
    // A pipe or socket write can block, so — like the reads — peek and release the table lock
    // before the potential network/buffer I/O.
    enum WKind {
        Pipe(Arc<Pipe>),
        Socket(usize),
        SockNotConn,
        Other,
    }
    let kind = with_table(pid, |t| {
        t.map.get(&(fd as i32)).map(|e| match &e.obj {
            Obj::PipeWrite(w) => WKind::Pipe(w.0.clone()),
            Obj::Socket(SockState::Connected(h)) => WKind::Socket(*h),
            Obj::Socket(_) => WKind::SockNotConn,
            _ => WKind::Other,
        })
    });
    match kind {
        None => return (-EBADF) as u64,
        Some(WKind::Pipe(p)) => return pipe_write(&p, buf, count),
        Some(WKind::Socket(h)) => return socket_write(h, buf, count),
        Some(WKind::SockNotConn) => return (-ENOTCONN) as u64,
        Some(WKind::Other) => {}
    }
    let Some(data) = user::user_bytes(buf, count) else {
        return (-EINVAL) as u64;
    };
    with_table(pid, |t| {
        let Some(e) = t.map.get_mut(&(fd as i32)) else {
            return (-EBADF) as u64;
        };
        match &mut e.obj {
            Obj::Stdout | Obj::Stderr => {
                super::tap_push(data);
                console_write(data);
                data.len() as u64
            }
            Obj::Null | Obj::Zero => data.len() as u64,
            Obj::File { path, pos, append } => {
                let mut content = fs::read(path).unwrap_or_default();
                let at = if *append { content.len() } else { *pos };
                let end = at + data.len();
                if end > content.len() {
                    content.resize(end, 0);
                }
                content[at..end].copy_from_slice(data);
                if fs::write(path, &content).is_err() {
                    return (-EACCES) as u64;
                }
                *pos = end;
                data.len() as u64
            }
            _ => (-EBADF) as u64,
        }
    })
}

/// `writev(fd, iov, iovcnt)`.
pub fn writev(pid: u64, fd: u64, iov: u64, iovcnt: u64) -> u64 {
    let mut total = 0u64;
    for i in 0..iovcnt.min(1024) {
        let Some(hdr) = user::user_bytes(iov + i * 16, 16) else {
            break;
        };
        let base = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        if len == 0 {
            continue;
        }
        let r = write(pid, fd, base, len);
        if (r as i64) < 0 {
            return if total > 0 { total } else { r };
        }
        total += r;
    }
    total
}

/// `lseek(fd, offset, whence)`.
pub fn lseek(pid: u64, fd: u64, offset: i64, whence: u64) -> u64 {
    with_table(pid, |t| {
        let Some(e) = t.map.get_mut(&(fd as i32)) else {
            return (-EBADF) as u64;
        };
        match &mut e.obj {
            Obj::File { path, pos, .. } => {
                let size = fs::stat(path).map(|m| m.size as i64).unwrap_or(0);
                let base = match whence {
                    SEEK_SET => 0,
                    SEEK_CUR => *pos as i64,
                    SEEK_END => size,
                    _ => return (-EINVAL) as u64,
                };
                let np = base + offset;
                if np < 0 {
                    return (-EINVAL) as u64;
                }
                *pos = np as usize;
                np as u64
            }
            _ => (-ESPIPE) as u64,
        }
    })
}

/// `close(fd)`.
pub fn close(pid: u64, fd: u64) -> u64 {
    let removed = with_table(pid, |t| t.map.remove(&(fd as i32)));
    match removed {
        Some(e) => {
            // Tear down the kernel connection behind a socket fd (idempotent for an unknown handle,
            // so a dup'd socket closing twice is harmless).
            if let Obj::Socket(SockState::Connected(h)) = e.obj {
                crate::net::socket::close(h);
            }
            0
        }
        None => (-EBADF) as u64,
    }
}

/// The Linux `struct stat` kinds we distinguish.
enum StatKind {
    Reg,
    Dir,
    Char,
    Fifo,
}

/// Write a Linux `struct stat` (x86-64, 144 bytes) for `(kind, size)` to `statbuf`.
fn write_stat(statbuf: u64, kind: StatKind, size: usize) -> u64 {
    let mode: u32 = match kind {
        StatKind::Reg => 0o100644,
        StatKind::Dir => 0o040755,
        StatKind::Char => 0o020666,
        StatKind::Fifo => 0o010644, // S_IFIFO
    };
    let mut buf = [0u8; 144];
    put64(&mut buf, 0, 1); // st_dev
    put64(&mut buf, 8, 1); // st_ino
    put64(&mut buf, 16, 1); // st_nlink
    put32(&mut buf, 24, mode); // st_mode
    put64(&mut buf, 48, size as u64); // st_size
    put64(&mut buf, 56, 4096); // st_blksize
    put64(&mut buf, 64, size as u64 / 512 + 1); // st_blocks
    if user::write_user(statbuf, &buf) {
        0
    } else {
        (-EINVAL) as u64
    }
}

fn obj_stat(obj: &Obj) -> (StatKind, usize) {
    match obj {
        Obj::Dir { .. } => (StatKind::Dir, 0),
        Obj::File { path, .. } => (StatKind::Reg, fs::stat(path).map(|m| m.size).unwrap_or(0)),
        Obj::PipeRead(_) | Obj::PipeWrite(_) => (StatKind::Fifo, 0),
        _ => (StatKind::Char, 0),
    }
}

/// `fstat(fd, statbuf)`.
pub fn fstat(pid: u64, fd: u64, statbuf: u64) -> u64 {
    let info = with_table(pid, |t| t.map.get(&(fd as i32)).map(|e| obj_stat(&e.obj)));
    match info {
        Some((kind, size)) => write_stat(statbuf, kind, size),
        None => (-EBADF) as u64,
    }
}

/// `newfstatat(dirfd, path, statbuf, flags)`.
pub fn newfstatat(pid: u64, dirfd: i64, pathptr: u64, statbuf: u64, _flags: u32) -> u64 {
    let path = match resolve(pid, dirfd, pathptr) {
        Ok(p) => p,
        Err(e) => return (-e) as u64,
    };
    if dev_obj(&path).is_some() {
        return write_stat(statbuf, StatKind::Char, 0);
    }
    match fs::stat(&path) {
        Ok(m) => {
            let kind = if m.kind == FileKind::Dir {
                StatKind::Dir
            } else {
                StatKind::Reg
            };
            write_stat(statbuf, kind, m.size)
        }
        Err(_) => (-ENOENT) as u64,
    }
}

/// `statx` — musl and Rust's std fall back to `newfstatat` when this returns `-ENOSYS`, so we
/// decline it rather than implement the (larger) statx struct for now.
pub fn statx(_pid: u64, _dirfd: i64, _pathptr: u64, _statxbuf: u64) -> u64 {
    (-ENOSYS) as u64
}

/// `getdents64(fd, buf, count)` — emit `linux_dirent64` records from a directory fd.
pub fn getdents64(pid: u64, fd: u64, buf: u64, count: u64) -> u64 {
    let Some(dst) = user::user_bytes_mut(buf, count) else {
        return (-EINVAL) as u64;
    };
    with_table(pid, |t| {
        let Some(e) = t.map.get_mut(&(fd as i32)) else {
            return (-EBADF) as u64;
        };
        let Obj::Dir { entries, pos } = &mut e.obj else {
            return (-ENOTDIR) as u64;
        };
        let mut off = 0usize;
        while *pos < entries.len() {
            let (name, kind) = &entries[*pos];
            let namelen = name.len() + 1; // include the NUL
            let reclen = (19 + namelen + 7) & !7; // 8-align; header (d_ino..d_type) is 19 bytes
            if off + reclen > dst.len() {
                break;
            }
            let d_type: u8 = match kind {
                FileKind::Dir => 4, // DT_DIR
                _ => 8,             // DT_REG
            };
            let rec = &mut dst[off..off + reclen];
            rec.fill(0);
            put64(rec, 0, *pos as u64 + 1); // d_ino
            put64(rec, 8, *pos as u64 + 1); // d_off (next entry cursor)
            rec[16] = (reclen & 0xFF) as u8; // d_reclen (u16)
            rec[17] = (reclen >> 8) as u8;
            rec[18] = d_type;
            rec[19..19 + name.len()].copy_from_slice(name.as_bytes());
            off += reclen;
            *pos += 1;
        }
        off as u64
    })
}

/// `getcwd(buf, size)` — returns the length written (including NUL), or `-errno`.
pub fn getcwd(pid: u64, buf: u64, size: u64) -> u64 {
    let cwd = crate::env::get_cwd(pid);
    let need = cwd.len() + 1;
    if need > size as usize {
        return (-ERANGE) as u64;
    }
    let mut out = Vec::with_capacity(need);
    out.extend_from_slice(cwd.as_bytes());
    out.push(0);
    if user::write_user(buf, &out) {
        need as u64
    } else {
        (-EINVAL) as u64
    }
}

/// `chdir(path)`.
pub fn chdir(pid: u64, pathptr: u64) -> u64 {
    let Some(path) = super::read_cstr(pathptr) else {
        return (-EINVAL) as u64;
    };
    if crate::env::set_cwd(pid, &path) {
        0
    } else {
        (-ENOENT) as u64
    }
}

/// `fchdir(fd)` — we don't retain dir paths per fd yet; accept as a no-op success for `.`-style use.
pub fn fchdir(_pid: u64, _fd: u64) -> u64 {
    0
}

/// `dup(oldfd)`.
pub fn dup(pid: u64, fd: u64) -> u64 {
    with_table(pid, |t| {
        match t.map.get(&(fd as i32)).map(|e| e.obj.clone()) {
            Some(obj) => t.alloc(obj, false) as u64,
            None => (-EBADF) as u64,
        }
    })
}

/// `dup3(oldfd, newfd, flags)`.
pub fn dup3(pid: u64, old: u64, new: u64, flags: u32) -> u64 {
    with_table(pid, |t| {
        let Some(obj) = t.map.get(&(old as i32)).map(|e| e.obj.clone()) else {
            return (-EBADF) as u64;
        };
        t.map.insert(
            new as i32,
            FdEntry {
                obj,
                cloexec: flags & O_CLOEXEC != 0,
            },
        );
        new
    })
}

/// `fcntl(fd, cmd, arg)` — the subset musl uses: FD flags, file flags, and F_DUPFD.
pub fn fcntl(pid: u64, fd: u64, cmd: u64, arg: u64) -> u64 {
    const F_DUPFD: u64 = 0;
    const F_GETFD: u64 = 1;
    const F_SETFD: u64 = 2;
    const F_GETFL: u64 = 3;
    const F_SETFL: u64 = 4;
    const F_DUPFD_CLOEXEC: u64 = 1030;
    with_table(pid, |t| match cmd {
        F_GETFD => t
            .map
            .get(&(fd as i32))
            .map_or((-EBADF) as u64, |e| if e.cloexec { 1 } else { 0 }),
        F_SETFD => {
            if let Some(e) = t.map.get_mut(&(fd as i32)) {
                e.cloexec = arg & 1 != 0;
                0
            } else {
                (-EBADF) as u64
            }
        }
        F_GETFL | F_SETFL => 0,
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let Some(obj) = t.map.get(&(fd as i32)).map(|e| e.obj.clone()) else {
                return (-EBADF) as u64;
            };
            let mut n = arg as i32;
            while t.map.contains_key(&n) {
                n += 1;
            }
            t.map.insert(
                n,
                FdEntry {
                    obj,
                    cloexec: cmd == F_DUPFD_CLOEXEC,
                },
            );
            n as u64
        }
        _ => (-EINVAL) as u64,
    })
}

/// `faccessat(dirfd, path, ...)` — existence check.
pub fn faccessat(pid: u64, dirfd: i64, pathptr: u64) -> u64 {
    let path = match resolve(pid, dirfd, pathptr) {
        Ok(p) => p,
        Err(e) => return (-e) as u64,
    };
    if dev_obj(&path).is_some() || fs::exists(&path) {
        0
    } else {
        (-ENOENT) as u64
    }
}

/// `mkdirat(dirfd, path, mode)`.
pub fn mkdirat(pid: u64, dirfd: i64, pathptr: u64) -> u64 {
    let path = match resolve(pid, dirfd, pathptr) {
        Ok(p) => p,
        Err(e) => return (-e) as u64,
    };
    match fs::mkdir(&path) {
        Ok(()) => 0,
        Err(_) => (-EEXIST) as u64,
    }
}

/// `unlinkat(dirfd, path, flags)` — removes a file or (with AT_REMOVEDIR) a directory.
pub fn unlinkat(pid: u64, dirfd: i64, pathptr: u64, _flags: u32) -> u64 {
    let path = match resolve(pid, dirfd, pathptr) {
        Ok(p) => p,
        Err(e) => return (-e) as u64,
    };
    match fs::remove(&path) {
        Ok(()) => 0,
        Err(_) => (-ENOENT) as u64,
    }
}

/// `readlinkat` — BlOS has no symlinks yet, so nothing is a link.
pub fn readlinkat(_pid: u64, _dirfd: i64, _pathptr: u64, _buf: u64, _size: u64) -> u64 {
    (-EINVAL) as u64
}

/// `pipe2(fds, flags)` — create an anonymous pipe and return its two fds in `fds` (`fds[0]` = read
/// end, `fds[1]` = write end). `O_CLOEXEC` is honored; other flags (e.g. `O_NONBLOCK`) are ignored
/// for now. This is what makes shell pipelines (`a | b`) work.
pub fn pipe2(pid: u64, fds: u64, flags: u32) -> u64 {
    let cloexec = flags & O_CLOEXEC != 0;
    let pipe = Arc::new(Pipe {
        buf: Mutex::new(VecDeque::new()),
        readers: AtomicUsize::new(1),
        writers: AtomicUsize::new(1),
        rd: Readiness::new(),
        wr: Readiness::new(),
    });
    let (rfd, wfd) = with_table(pid, |t| {
        let r = t.alloc(Obj::PipeRead(ReadEnd(pipe.clone())), cloexec);
        let w = t.alloc(Obj::PipeWrite(WriteEnd(pipe.clone())), cloexec);
        (r, w)
    });
    let mut buf = [0u8; 8];
    buf[0..4].copy_from_slice(&rfd.to_le_bytes());
    buf[4..8].copy_from_slice(&wfd.to_le_bytes());
    if user::write_user(fds, &buf) {
        0
    } else {
        (-EFAULT) as u64
    }
}

/// Read from a pipe's read end. PARKS (via [`wait_on`]) while the buffer is empty and at least one
/// writer remains, woken by a writer's [`Readiness::wake`] (`pipe.rd`); returns 0 (EOF) once the last
/// writer has closed. After draining bytes it wakes any writer parked on freed space (`pipe.wr`).
fn pipe_read(pipe: &Arc<Pipe>, buf: u64, count: u64) -> u64 {
    if count == 0 {
        return 0;
    }
    // Readable ⇔ data is available OR every writer has closed (EOF). The predicate takes only the
    // `buf` leaf lock + the `writers` atomic (NEVER a `Readiness` lock, and it is not held across the
    // park) — the `wait_on` contract. `wait_on` with `deadline: None` returns only once this is true.
    let mut readable = || {
        x86_64::instructions::interrupts::without_interrupts(|| {
            !pipe.buf.lock().is_empty() || pipe.writers.load(Ordering::SeqCst) == 0
        })
    };
    // Re-drain loop. `wait_on` only guarantees the pipe was readable (data OR EOF) at the instant it
    // returned, and it releases the `buf` lock before we re-take it to drain. So a SECOND reader on
    // another core can win the drain and leave the buffer EMPTY under us — draining 0 bytes while
    // writers still remain. Returning that 0 would be a spurious EOF (cf. `pipe_write`, whose `while`
    // loop already re-checks). Instead we re-park via the loop; the peek-then-block structure is kept
    // (the dispatch already dropped the TABLES lock) and the `buf` lock is never held across a park.
    loop {
        if !readable() {
            PIPE_WAIT_TURNS.fetch_add(1, Ordering::Relaxed);
            wait_on(&[&pipe.rd], &mut readable, None);
        }
        let Some(dst) = user::user_bytes_mut(buf, count) else {
            return (-EFAULT) as u64;
        };
        let n = x86_64::instructions::interrupts::without_interrupts(|| {
            let mut b = pipe.buf.lock();
            let n = dst.len().min(b.len());
            for (slot, byte) in dst.iter_mut().zip(b.drain(..n)) {
                *slot = byte;
            }
            n
        });
        if n > 0 {
            // Drained bytes freed buffer space (published above under the `buf` lock): wake writers.
            pipe.wr.wake();
            return n as u64;
        }
        // `n == 0`: the buffer was empty. Genuine EOF once the last writer has closed — return 0.
        // Otherwise we LOST the drain race to another reader while writers remain: loop back, where
        // `readable()` now observes the empty buffer + live writers and re-parks (no spurious EOF,
        // and no busy-spin — the only `continue` re-enters `wait_on`).
        if pipe.writers.load(Ordering::SeqCst) == 0 {
            return 0;
        }
    }
}

/// Write to a pipe's write end. PARKS (via [`wait_on`]) while the buffer is full and a reader remains,
/// woken by a reader's [`Readiness::wake`] (`pipe.wr`); returns `-EPIPE` if every reader has closed
/// (with no bytes yet written) — the standard broken-pipe error. After appending bytes it wakes any
/// reader parked on an empty pipe (`pipe.rd`).
fn pipe_write(pipe: &Arc<Pipe>, buf: u64, count: u64) -> u64 {
    if count == 0 {
        return 0;
    }
    let Some(src) = user::user_bytes(buf, count) else {
        return (-EFAULT) as u64;
    };
    // Writable ⇔ the buffer has space OR every reader has closed (then the write breaks with EPIPE).
    // Same contract as `pipe_read`'s predicate: `buf` leaf lock + `readers` atomic only.
    let mut writable = || {
        x86_64::instructions::interrupts::without_interrupts(|| {
            pipe.buf.lock().len() < PIPE_CAPACITY || pipe.readers.load(Ordering::SeqCst) == 0
        })
    };
    let mut written = 0usize;
    while written < src.len() {
        if pipe.readers.load(Ordering::SeqCst) == 0 {
            return if written > 0 {
                written as u64
            } else {
                (-EPIPE) as u64
            };
        }
        let n = x86_64::instructions::interrupts::without_interrupts(|| {
            let mut b = pipe.buf.lock();
            let space = PIPE_CAPACITY.saturating_sub(b.len());
            let n = space.min(src.len() - written);
            b.extend(src[written..written + n].iter().copied());
            n
        });
        if n == 0 {
            // Buffer full and a reader remains: park until a reader frees space or the last reader
            // closes. The re-check inside `wait_on` closes the race with a reader that drains/closes
            // between the full write above and the park.
            PIPE_WAIT_TURNS.fetch_add(1, Ordering::Relaxed);
            wait_on(&[&pipe.wr], &mut writable, None);
            continue;
        }
        written += n;
        // Appended bytes (published above under the `buf` lock): wake any reader parked on empty.
        pipe.rd.wake();
    }
    written as u64
}

/// Close every `O_CLOEXEC` descriptor for `pid` — called from `execve`, whose new image must not
/// inherit fds marked close-on-exec (e.g. a shell's pipe ends it kept only for its own bookkeeping).
pub fn close_cloexec(pid: u64) {
    with_table(pid, |t| {
        t.map.retain(|_, e| !e.cloexec);
    });
}

// --- sockets -------------------------------------------------------------------------------------

// Socket constants (the AF_INET / SOCK_STREAM subset we support).
const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_CLOEXEC: u64 = 0o2000000;
const SOCK_NONBLOCK: u64 = 0o4000;
/// How long a blocking socket `read`/`accept` waits per call before giving up.
const SOCK_TIMEOUT_MS: u64 = 5000;

/// Parse a `sockaddr_in` (`family`, big-endian `port`, big-endian IPv4) from user memory.
fn parse_sockaddr(addr: u64, len: u64) -> Option<(crate::net::Ipv4Addr, u16)> {
    if len < 8 {
        return None;
    }
    let sa = user::user_bytes(addr, 8)?;
    let family = u16::from_le_bytes([sa[0], sa[1]]);
    if family as u64 != AF_INET {
        return None;
    }
    let port = u16::from_be_bytes([sa[2], sa[3]]);
    let ip = [sa[4], sa[5], sa[6], sa[7]];
    Some((ip, port))
}

/// `socket(domain, type, protocol)` — only `AF_INET`/`SOCK_STREAM` (TCP). Returns a new fd.
pub fn socket(pid: u64, domain: u64, ty: u64, _protocol: u64) -> u64 {
    if domain != AF_INET {
        return (-EAFNOSUPPORT) as u64;
    }
    let cloexec = ty & SOCK_CLOEXEC != 0;
    // SOCK_NONBLOCK is accepted but not honored (our socket ops block with a timeout).
    if ty & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != SOCK_STREAM {
        return (-EINVAL) as u64;
    }
    with_table(pid, |t| t.alloc(Obj::Socket(SockState::New), cloexec)) as u64
}

/// `connect(fd, addr, addrlen)` — open a TCP connection to `addr` (blocking three-way handshake).
pub fn connect(pid: u64, fd: u64, addr: u64, addrlen: u64) -> u64 {
    if !is_socket(pid, fd) {
        return (-EBADF) as u64;
    }
    let Some((ip, port)) = parse_sockaddr(addr, addrlen) else {
        return (-EINVAL) as u64;
    };
    // The handshake polls the NIC; do it without the table lock, then record the handle.
    match crate::net::socket::connect(ip, port) {
        Some(handle) => set_sock_state(pid, fd, SockState::Connected(handle)),
        None => (-ECONNREFUSED) as u64,
    }
}

/// `bind(fd, addr, addrlen)` — record a local port for a would-be server.
pub fn bind(pid: u64, fd: u64, addr: u64, addrlen: u64) -> u64 {
    if !is_socket(pid, fd) {
        return (-EBADF) as u64;
    }
    let Some((_ip, port)) = parse_sockaddr(addr, addrlen) else {
        return (-EINVAL) as u64;
    };
    set_sock_state(pid, fd, SockState::Bound(port))
}

/// `listen(fd, backlog)` — mark a bound socket as accepting connections.
pub fn listen(pid: u64, fd: u64, _backlog: u64) -> u64 {
    let port = with_table(pid, |t| match t.map.get(&(fd as i32)).map(|e| &e.obj) {
        Some(Obj::Socket(SockState::Bound(p))) => Some(*p),
        _ => None,
    });
    match port {
        Some(p) => set_sock_state(pid, fd, SockState::Listening(p)),
        None => (-EINVAL) as u64,
    }
}

/// `accept(fd, addr, addrlen)` — block for a connection on a listening socket; returns a new fd.
pub fn accept(pid: u64, fd: u64, _addr: u64, _addrlen: u64) -> u64 {
    let port = with_table(pid, |t| match t.map.get(&(fd as i32)).map(|e| &e.obj) {
        Some(Obj::Socket(SockState::Listening(p))) => Some(*p),
        _ => None,
    });
    let Some(port) = port else {
        return (-EINVAL) as u64;
    };
    match crate::net::socket::accept(port, SOCK_TIMEOUT_MS) {
        Some(handle) => with_table(pid, |t| {
            t.alloc(Obj::Socket(SockState::Connected(handle)), false)
        }) as u64,
        None => (-EINVAL) as u64,
    }
}

/// Whether `fd` is any socket for `pid`.
fn is_socket(pid: u64, fd: u64) -> bool {
    with_table(pid, |t| {
        matches!(
            t.map.get(&(fd as i32)).map(|e| &e.obj),
            Some(Obj::Socket(_))
        )
    })
}

/// The kernel connection handle for `fd`, if it is a connected socket.
fn sock_handle(pid: u64, fd: u64) -> Option<usize> {
    with_table(pid, |t| match t.map.get(&(fd as i32)).map(|e| &e.obj) {
        Some(Obj::Socket(SockState::Connected(h))) => Some(*h),
        _ => None,
    })
}

/// Replace `fd`'s socket state (fd must already be a socket).
fn set_sock_state(pid: u64, fd: u64, state: SockState) -> u64 {
    with_table(pid, |t| match t.map.get_mut(&(fd as i32)) {
        Some(e) if matches!(e.obj, Obj::Socket(_)) => {
            e.obj = Obj::Socket(state);
            0
        }
        _ => (-EBADF) as u64,
    })
}

/// Read from a connected socket (blocks up to a timeout for data; 0 on a closed connection).
fn socket_read(handle: usize, buf: u64, count: u64) -> u64 {
    let data = crate::net::socket::recv(handle, SOCK_TIMEOUT_MS);
    let Some(data) = data else {
        return (-ENOTCONN) as u64;
    };
    if data.is_empty() {
        return 0; // timeout / peer closed → EOF
    }
    let Some(dst) = user::user_bytes_mut(buf, count) else {
        return (-EFAULT) as u64;
    };
    let n = dst.len().min(data.len());
    dst[..n].copy_from_slice(&data[..n]);
    n as u64
}

/// Write to a connected socket.
fn socket_write(handle: usize, buf: u64, count: u64) -> u64 {
    let Some(src) = user::user_bytes(buf, count) else {
        return (-EFAULT) as u64;
    };
    match crate::net::socket::send(handle, src) {
        Some(n) => n as u64,
        None => (-ENOTCONN) as u64,
    }
}

/// `sendto`/`recvfrom` collapse to send/recv for connected TCP (the address is ignored).
pub fn sendto(pid: u64, fd: u64, buf: u64, count: u64) -> u64 {
    match sock_handle(pid, fd) {
        Some(h) => socket_write(h, buf, count),
        None if is_socket(pid, fd) => (-ENOTCONN) as u64,
        None => (-EBADF) as u64,
    }
}

pub fn recvfrom(pid: u64, fd: u64, buf: u64, count: u64) -> u64 {
    match sock_handle(pid, fd) {
        Some(h) => socket_read(h, buf, count),
        None if is_socket(pid, fd) => (-ENOTCONN) as u64,
        None => (-EBADF) as u64,
    }
}

/// `setsockopt`/`getsockopt` — accepted (no-op); `shutdown` — accepted. Enough for typical clients.
pub fn sockopt() -> u64 {
    0
}
