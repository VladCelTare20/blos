//! The BlOS user runtime (`rt`): the thin layer every userspace program links against —
//! syscall wrappers, program entry, formatted console I/O, and the panic handler.
//!
//! The syscall ABI matches the kernel (the `syscall` instruction; number in `rax`, arguments in
//! `rdi/rsi/rdx/r10`, result in `rax`). The kernel's entry stub preserves every register except
//! `rax`, so the inline-asm wrappers only need to name the ones they use. A program's `argc`/`argv`
//! arrive on its stack (SysV layout), captured by `_start` — see the [`entry`] macro and [`args`].
#![no_std]

use core::arch::asm;
use core::fmt::{self, Write};

// Syscall numbers (must match `blos::user`).
pub const SYS_EXIT: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_GETPID: u64 = 2;
pub const SYS_GETTIME: u64 = 3;
pub const SYS_READFILE: u64 = 4;
pub const SYS_WRITEFILE: u64 = 5;
pub const SYS_SPAWN: u64 = 6;
pub const SYS_GETCPU: u64 = 7;
pub const SYS_SPAWN_ASYNC: u64 = 8;
pub const SYS_WAIT: u64 = 9;
pub const SYS_READLINE: u64 = 10;
// 11 retired: arguments now arrive on the stack (SysV argc/argv), read via `args()`.
pub const SYS_LISTDIR: u64 = 12;
pub const SYS_PING: u64 = 13;
pub const SYS_DNS: u64 = 14;
pub const SYS_TCP_CONNECT: u64 = 15;
pub const SYS_TCP_SEND: u64 = 16;
pub const SYS_TCP_RECV: u64 = 17;
pub const SYS_TCP_CLOSE: u64 = 18;
pub const SYS_TCP_ACCEPT: u64 = 19;
pub const SYS_FORK: u64 = 20;
pub const SYS_OPEN: u64 = 21;
pub const SYS_CLOSE: u64 = 22;
pub const SYS_READ: u64 = 23;
pub const SYS_LSEEK: u64 = 24;
pub const SYS_DUP: u64 = 25;
pub const SYS_DUP2: u64 = 26;
pub const SYS_PIPE: u64 = 27;
pub const SYS_SYNC: u64 = 28;
pub const SYS_SHA256: u64 = 29;
pub const SYS_MKDIR: u64 = 30;
pub const SYS_UNLINK: u64 = 31;
pub const SYS_CHDIR: u64 = 32;
pub const SYS_GETCWD: u64 = 33;
pub const SYS_STAT: u64 = 34;
pub const SYS_RENAME: u64 = 35;
pub const SYS_GETENV: u64 = 36;
pub const SYS_SETENV: u64 = 37;
pub const SYS_ENVLIST: u64 = 38;
pub const SYS_READKEY: u64 = 39;
pub const SYS_SCREEN_BLIT: u64 = 40;
pub const SYS_SCREEN_CURSOR: u64 = 41;
pub const SYS_SCREEN_DIMS: u64 = 42;
pub const SYS_GETUID: u64 = 43;
pub const SYS_SETUID: u64 = 44;
pub const SYS_SECCOMP: u64 = 45;

/// Exit code the kernel records for a process it killed for calling a filtered-out syscall
/// (128 + SIGSYS). Matches `blos::user::SECCOMP_EXIT_CODE`.
pub const SECCOMP_EXIT_CODE: u64 = 159;

// Navigation-key codes returned by [`read_key`] (above the Unicode range, so they never collide
// with a typed character). Must match `blos::task::keyboard`.
pub const KEY_LEFT: u64 = 0x1100_0000 + 1;
pub const KEY_RIGHT: u64 = 0x1100_0000 + 2;
pub const KEY_UP: u64 = 0x1100_0000 + 3;
pub const KEY_DOWN: u64 = 0x1100_0000 + 4;
pub const KEY_HOME: u64 = 0x1100_0000 + 5;
pub const KEY_END: u64 = 0x1100_0000 + 6;
pub const KEY_DELETE: u64 = 0x1100_0000 + 7;
pub const KEY_PGUP: u64 = 0x1100_0000 + 8;
pub const KEY_PGDN: u64 = 0x1100_0000 + 9;
pub const KEY_ESC: u64 = 0x1100_0000 + 10;

// `open` flags.
pub const O_READ: u64 = 1;
pub const O_WRITE: u64 = 2;
pub const O_CREATE: u64 = 4;
pub const O_APPEND: u64 = 8;
pub const O_TRUNC: u64 = 16;
// `lseek` whence.
pub const SEEK_SET: u64 = 0;
pub const SEEK_CUR: u64 = 1;
pub const SEEK_END: u64 = 2;

#[inline]
fn syscall(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    let ret;
    // SAFETY: the `syscall` instruction traps to the kernel's LSTAR entry, which switches to a
    // kernel stack (the user stack, and its red zone, are untouched), preserves every register but
    // rax across the call, and returns via sysret. `syscall` itself clobbers rcx (return rip) and
    // r11 (rflags); the 4th argument goes in r10 (not rcx) for exactly that reason.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") n => ret,
            in("rdi") a,
            in("rsi") b,
            in("rdx") c,
            in("r10") d,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack, preserves_flags),
        );
    }
    ret
}

/// Issue a raw syscall with a caller-chosen number and four arguments, returning `rax`.
///
/// This is the unchecked ABI door — the pointer arguments are whatever the caller passes, valid or
/// not. It exists so tests (a syscall fuzzer) can hand the kernel deliberately garbage numbers and
/// pointers; ordinary programs use the typed wrappers below.
///
/// # Safety
/// The kernel must remain robust to any inputs, but a wrongly-typed call can still corrupt *this*
/// process's own state (e.g. a bogus `exit`), so callers must know what a given `n` will do.
#[inline]
pub unsafe fn raw_syscall(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    syscall(n, a, b, c, d)
}

/// Terminate the current process with `code`.
pub fn exit(code: u64) -> ! {
    syscall(SYS_EXIT, code, 0, 0, 0);
    // The kernel never returns from exit; satisfy the `!` type.
    loop {
        core::hint::spin_loop();
    }
}

/// Write bytes to a file descriptor (1 = console). Returns bytes written.
pub fn write(fd: u64, buf: &[u8]) -> u64 {
    syscall(SYS_WRITE, fd, buf.as_ptr() as u64, buf.len() as u64, 0)
}

/// Read up to `buf.len()` bytes from a file descriptor (0 = console line). Returns bytes read (0 =
/// EOF / no input).
pub fn read(fd: u64, buf: &mut [u8]) -> u64 {
    let r = syscall(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64, 0);
    if r == u64::MAX {
        0
    } else {
        r
    }
}

/// Read from `fd` into `buf` until end-of-input or `buf` is full; returns the number of bytes read.
/// The workhorse for filter programs that slurp their whole input (a file or a pipe) before acting.
pub fn read_all(fd: u64, buf: &mut [u8]) -> usize {
    let mut off = 0;
    while off < buf.len() {
        let n = read(fd, &mut buf[off..]) as usize;
        if n == 0 {
            break;
        }
        off += n;
    }
    off
}

/// A large scratch buffer in static (BSS) memory — for filter programs that slurp their whole
/// input without putting a big array on the small user stack. Single-use per program: the caller
/// holds the one outstanding borrow (this program is single-threaded and non-reentrant).
pub fn scratch() -> &'static mut [u8] {
    const CAP: usize = 128 * 1024;
    static mut SCRATCH: [u8; CAP] = [0; CAP];
    // SAFETY: single-threaded, non-reentrant userspace program; only one live borrow at a time.
    unsafe { &mut *core::ptr::addr_of_mut!(SCRATCH) }
}

/// Read a filter program's input into `buf`: the file at `path` if one was given, otherwise
/// standard input (a pipe or the console). Returns the number of bytes read. The common front end
/// for the text coreutils, which all work as `cmd [file]` or `… | cmd`.
pub fn input(path: Option<&str>, buf: &mut [u8]) -> usize {
    match path {
        Some(p) => match open(p, O_READ) {
            Some(fd) => {
                let n = read_all(fd, buf);
                close(fd);
                n
            }
            None => 0,
        },
        None => read_all(0, buf),
    }
}

/// Open `path` with `flags` (`O_*`); returns the new descriptor, or `None` on error.
pub fn open(path: &str, flags: u64) -> Option<u64> {
    let fd = syscall(SYS_OPEN, path.as_ptr() as u64, path.len() as u64, flags, 0);
    (fd != u64::MAX).then_some(fd)
}

/// Close a descriptor.
pub fn close(fd: u64) {
    syscall(SYS_CLOSE, fd, 0, 0, 0);
}

/// Reposition `fd`'s offset (`whence`: `SEEK_SET`/`SEEK_CUR`/`SEEK_END`); returns the new offset.
pub fn lseek(fd: u64, offset: i64, whence: u64) -> Option<u64> {
    let o = syscall(SYS_LSEEK, fd, offset as u64, whence, 0);
    (o != u64::MAX).then_some(o)
}

/// Duplicate `fd` onto the lowest free descriptor; returns it.
pub fn dup(fd: u64) -> Option<u64> {
    let n = syscall(SYS_DUP, fd, 0, 0, 0);
    (n != u64::MAX).then_some(n)
}

/// Make `newfd` refer to `oldfd`'s object (closing whatever `newfd` was); returns `newfd`.
pub fn dup2(oldfd: u64, newfd: u64) -> Option<u64> {
    let n = syscall(SYS_DUP2, oldfd, newfd, 0, 0);
    (n != u64::MAX).then_some(n)
}

/// Create a pipe; returns `(read_fd, write_fd)`. Bytes written to the write end are read in order
/// from the read end, which sees EOF once every write end is closed.
pub fn pipe() -> Option<(u64, u64)> {
    let mut fds = [0u64; 2];
    let r = syscall(SYS_PIPE, fds.as_mut_ptr() as u64, 0, 0, 0);
    (r != u64::MAX).then_some((fds[0], fds[1]))
}

/// Print a string to the console.
pub fn print(s: &str) {
    write(1, s.as_bytes());
}

/// Flush the filesystem's persistent overlay to disk so files created this session survive a
/// reboot; returns the number of bytes written, or `None` if there is no disk (nothing persisted).
pub fn sync() -> Option<u64> {
    let n = syscall(SYS_SYNC, 0, 0, 0, 0);
    (n != u64::MAX).then_some(n)
}

/// The SHA-256 digest of `data`, computed by the kernel's known-answer-tested implementation.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    syscall(
        SYS_SHA256,
        data.as_ptr() as u64,
        data.len() as u64,
        out.as_mut_ptr() as u64,
        0,
    );
    out
}

/// Create the directory at `path`, including any missing parents (`mkdir -p`); returns whether it
/// now exists.
pub fn mkdir(path: &str) -> bool {
    syscall(SYS_MKDIR, path.as_ptr() as u64, path.len() as u64, 0, 0) != u64::MAX
}

/// Remove the file or empty directory at `path`; returns whether it was removed.
pub fn unlink(path: &str) -> bool {
    syscall(SYS_UNLINK, path.as_ptr() as u64, path.len() as u64, 0, 0) != u64::MAX
}

/// Change the working directory to `path` (relative paths resolve against the current one); returns
/// whether it succeeded (it fails if `path` is not an existing directory).
pub fn chdir(path: &str) -> bool {
    syscall(SYS_CHDIR, path.as_ptr() as u64, path.len() as u64, 0, 0) != u64::MAX
}

/// Write the absolute working directory into `buf`; returns its length (0 if it doesn't fit).
pub fn getcwd(buf: &mut [u8]) -> usize {
    syscall(SYS_GETCWD, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0) as usize
}

/// Metadata for a filesystem object, from [`stat`].
pub struct Stat {
    /// Whether the object is a directory (else a file).
    pub is_dir: bool,
    /// Size in bytes (files) or number of entries (directories).
    pub size: u64,
    /// Last-modification time (Unix seconds).
    pub mtime: u64,
}

/// Metadata for `path`, or `None` if it doesn't exist.
pub fn stat(path: &str) -> Option<Stat> {
    let mut buf = [0u8; 24];
    let r = syscall(
        SYS_STAT,
        path.as_ptr() as u64,
        path.len() as u64,
        buf.as_mut_ptr() as u64,
        0,
    );
    if r == u64::MAX {
        return None;
    }
    Some(Stat {
        is_dir: buf[0] != 0,
        size: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
        mtime: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
    })
}

/// Rename or move `from` to `to`; returns whether it succeeded.
pub fn rename(from: &str, to: &str) -> bool {
    syscall(
        SYS_RENAME,
        from.as_ptr() as u64,
        from.len() as u64,
        to.as_ptr() as u64,
        to.len() as u64,
    ) != u64::MAX
}

/// Read the value of environment variable `name` into `buf`; returns its length, or `None` if the
/// variable is unset (or its value doesn't fit).
pub fn getenv(name: &str, buf: &mut [u8]) -> Option<usize> {
    let n = syscall(
        SYS_GETENV,
        name.as_ptr() as u64,
        name.len() as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    );
    (n != u64::MAX).then_some(n as usize)
}

/// Set environment variable `name` to `value` (inherited by programs this process launches).
pub fn setenv(name: &str, value: &str) {
    syscall(
        SYS_SETENV,
        name.as_ptr() as u64,
        name.len() as u64,
        value.as_ptr() as u64,
        value.len() as u64,
    );
}

/// Write all environment variables as `NAME=value\n` lines into `buf`; returns the bytes written.
pub fn envlist(buf: &mut [u8]) -> usize {
    syscall(SYS_ENVLIST, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0) as usize
}

/// Join a directory and a single name into `"<dir>/<name>"`, written into `buf` — a no-alloc path
/// builder for programs that hold paths in fixed buffers. `None` if it would not fit.
pub fn join<'a>(buf: &'a mut [u8], dir: &str, name: &str) -> Option<&'a str> {
    let need = dir.len() + 1 + name.len();
    if need > buf.len() {
        return None;
    }
    buf[..dir.len()].copy_from_slice(dir.as_bytes());
    buf[dir.len()] = b'/';
    buf[dir.len() + 1..need].copy_from_slice(name.as_bytes());
    core::str::from_utf8(&buf[..need]).ok()
}

/// This process's id.
pub fn getpid() -> u64 {
    syscall(SYS_GETPID, 0, 0, 0, 0)
}

/// The core (APIC id) this process is currently running on.
pub fn getcpu() -> u64 {
    syscall(SYS_GETCPU, 0, 0, 0, 0)
}

/// Kernel wall-clock time (seconds since the Unix epoch).
pub fn gettime() -> u64 {
    syscall(SYS_GETTIME, 0, 0, 0, 0)
}

/// Read a file at `path` into `buf`; returns the number of bytes read, or `u64::MAX` on error.
pub fn read_file(path: &str, buf: &mut [u8]) -> u64 {
    syscall(
        SYS_READFILE,
        path.as_ptr() as u64,
        path.len() as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    )
}

/// Write `data` to the file at `path`; returns bytes written, or `u64::MAX` on error.
pub fn write_file(path: &str, data: &[u8]) -> u64 {
    syscall(
        SYS_WRITEFILE,
        path.as_ptr() as u64,
        path.len() as u64,
        data.as_ptr() as u64,
        data.len() as u64,
    )
}

/// Launch the program at `path` concurrently (argv defaults to `[path]`); returns its pid (0 on
/// error).
pub fn spawn(path: &str) -> u64 {
    syscall(
        SYS_SPAWN_ASYNC,
        path.as_ptr() as u64,
        path.len() as u64,
        0,
        0,
    )
}

/// Launch the program at `path` concurrently with the argument line `args` (whitespace-separated,
/// `argv[0]` first); returns its pid (0 on error).
pub fn spawn_args(path: &str, args: &str) -> u64 {
    syscall(
        SYS_SPAWN_ASYNC,
        path.as_ptr() as u64,
        path.len() as u64,
        args.as_ptr() as u64,
        args.len() as u64,
    )
}

// The process's argument vector, captured by `_start` from the SysV stack the kernel set up (see
// the `entry!` macro). Stored as raw pointers because they point into our own stack, live for the
// whole program.
static ARGC: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static ARGV: core::sync::atomic::AtomicPtr<*const u8> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Record this process's `argc`/`argv`. Called once by `_start`; not for general use.
#[doc(hidden)]
pub fn __set_args(argc: usize, argv: *const *const u8) {
    ARGC.store(argc, core::sync::atomic::Ordering::Relaxed);
    ARGV.store(argv as *mut _, core::sync::atomic::Ordering::Relaxed);
}

/// The number of command-line arguments (`argv.len()`); `argv[0]` is the program name.
pub fn argc() -> usize {
    ARGC.load(core::sync::atomic::Ordering::Relaxed)
}

/// The `i`-th command-line argument as a string, or `None` if out of range.
pub fn arg(i: usize) -> Option<&'static str> {
    if i >= argc() {
        return None;
    }
    let argv = ARGV.load(core::sync::atomic::Ordering::Relaxed) as *const *const u8;
    if argv.is_null() {
        return None;
    }
    // SAFETY: argv[i] is a NUL-terminated string the kernel placed on our stack; it stays valid
    // and readable for the whole program.
    unsafe {
        let p = *argv.add(i);
        if p.is_null() {
            return None;
        }
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        core::str::from_utf8(core::slice::from_raw_parts(p, len)).ok()
    }
}

/// This process's arguments (`argv`) as an iterator of strings; `argv[0]` is the program name.
pub fn args() -> impl Iterator<Item = &'static str> {
    (0..argc()).filter_map(arg)
}

/// List directory `path` into `buf` as newline-separated entry names (a trailing `/` marks
/// subdirectories); returns bytes written, or `u64::MAX` if `path` is not a directory.
pub fn list_dir(path: &str, buf: &mut [u8]) -> u64 {
    syscall(
        SYS_LISTDIR,
        path.as_ptr() as u64,
        path.len() as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    )
}

/// Block until the child `pid` exits; returns its exit code.
pub fn wait(pid: u64) -> u64 {
    syscall(SYS_WAIT, pid, 0, 0, 0)
}

/// Duplicate this process. Returns the new child's pid in the parent and `0` in the child; both
/// continue from here. The child gets a copy-on-write clone of this process's memory — pages are
/// shared until either side writes, then privately copied — so the two run in isolation.
pub fn fork() -> u64 {
    syscall(SYS_FORK, 0, 0, 0, 0)
}

/// Block until one keypress and return it: a Unicode scalar for a printable/control key (Enter =
/// `\n`, Tab = `\t`, Backspace = `0x08`), or a `KEY_*` code for a navigation key. The primitive
/// for line editing and full-screen programs.
pub fn read_key() -> u64 {
    syscall(SYS_READKEY, 0, 0, 0, 0)
}

/// Paint the whole text screen from `cells` (row-major ASCII, `rows*cols` bytes). For full-screen
/// programs that own the screen (the text editor).
pub fn screen_blit(cells: &[u8]) {
    syscall(
        SYS_SCREEN_BLIT,
        cells.as_ptr() as u64,
        cells.len() as u64,
        0,
        0,
    );
}

/// Move the hardware text cursor to `(row, col)`.
pub fn screen_cursor(row: usize, col: usize) {
    syscall(SYS_SCREEN_CURSOR, row as u64, col as u64, 0, 0);
}

/// The text screen size as `(rows, cols)`.
pub fn screen_dims() -> (usize, usize) {
    let d = syscall(SYS_SCREEN_DIMS, 0, 0, 0, 0);
    ((d >> 32) as usize, (d & 0xFFFF_FFFF) as usize)
}

/// This process's user id (0 = root).
pub fn getuid() -> u32 {
    syscall(SYS_GETUID, 0, 0, 0, 0) as u32
}

/// Change this process's user id; returns whether it was permitted (only root may change it).
pub fn setuid(uid: u32) -> bool {
    syscall(SYS_SETUID, uid as u64, 0, 0, 0) != u64::MAX
}

/// Irreversibly restrict this process (and any child it later forks) to the syscalls whose bit is
/// set in `mask` — bit *n* permits syscall number *n*. `exit` is always permitted. After this call,
/// invoking any other syscall makes the kernel terminate the process ([`SECCOMP_EXIT_CODE`]). Build
/// the mask from the `SYS_*` constants, e.g. `(1 << SYS_WRITE) | (1 << SYS_EXIT)`. Returns whether
/// the filter was installed (it fails if one was already installed — filters only narrow).
pub fn seccomp(mask: u64) -> bool {
    syscall(SYS_SECCOMP, mask, 0, 0, 0) != u64::MAX
}

/// Read a line of console input into `buf` (without the trailing newline); returns its length.
pub fn read_line(buf: &mut [u8]) -> u64 {
    syscall(
        SYS_READLINE,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        0,
        0,
    )
}

/// Pack an IPv4 address into the low 32 bits of a u64 (octet 0 in the low byte).
fn ip_to_u32(ip: [u8; 4]) -> u64 {
    ip[0] as u64 | (ip[1] as u64) << 8 | (ip[2] as u64) << 16 | (ip[3] as u64) << 24
}

/// Parse a dotted-quad IPv4 address (e.g. "10.0.2.2"), or `None` if malformed.
pub fn parse_ip(s: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut parts = s.split('.');
    for octet in octets.iter_mut() {
        *octet = parts.next()?.parse().ok()?;
    }
    parts.next().is_none().then_some(octets)
}

/// Resolve `target` to an IPv4 address: parse it as a dotted quad, else resolve it via DNS.
pub fn lookup(target: &str) -> Option<[u8; 4]> {
    parse_ip(target).or_else(|| resolve(target))
}

/// Ping an IPv4 address; returns whether it answered an ICMP echo.
pub fn ping(ip: [u8; 4]) -> bool {
    syscall(SYS_PING, ip_to_u32(ip), 0, 0, 0) != 0
}

/// Resolve `host` to an IPv4 address via DNS, or `None` on failure.
pub fn resolve(host: &str) -> Option<[u8; 4]> {
    let v = syscall(SYS_DNS, host.as_ptr() as u64, host.len() as u64, 0, 0);
    (v != 0).then_some([v as u8, (v >> 8) as u8, (v >> 16) as u8, (v >> 24) as u8])
}

/// A TCP connection to a remote host, opened with [`TcpStream::connect`].
pub struct TcpStream {
    handle: u64,
}

impl TcpStream {
    /// Open a TCP connection to `ip:port`, or `None` if the handshake fails.
    pub fn connect(ip: [u8; 4], port: u16) -> Option<TcpStream> {
        let h = syscall(SYS_TCP_CONNECT, ip_to_u32(ip), port as u64, 0, 0);
        (h != u64::MAX).then_some(TcpStream { handle: h })
    }

    /// Send `data`; returns bytes accepted.
    pub fn send(&self, data: &[u8]) -> u64 {
        syscall(
            SYS_TCP_SEND,
            self.handle,
            data.as_ptr() as u64,
            data.len() as u64,
            0,
        )
    }

    /// Receive into `buf`, waiting up to `timeout_ms`; returns bytes read (0 = none / timeout).
    pub fn recv(&self, buf: &mut [u8], timeout_ms: u64) -> u64 {
        syscall(
            SYS_TCP_RECV,
            self.handle,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            timeout_ms,
        )
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        syscall(SYS_TCP_CLOSE, self.handle, 0, 0, 0);
    }
}

/// A TCP listener bound to a port. `accept` blocks for an incoming connection.
pub struct TcpListener {
    port: u16,
}

impl TcpListener {
    /// Bind a listener to `port` (a server accepts connections on it).
    pub fn bind(port: u16) -> TcpListener {
        TcpListener { port }
    }

    /// Accept the next incoming connection, waiting up to `timeout_ms`; `None` on timeout.
    pub fn accept(&self, timeout_ms: u64) -> Option<TcpStream> {
        let h = syscall(SYS_TCP_ACCEPT, self.port as u64, timeout_ms, 0, 0);
        (h != u64::MAX).then_some(TcpStream { handle: h })
    }
}

/// A `write!`-able handle to the console, for `print!`/`println!`.
pub struct Stdout;

impl Write for Stdout {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        print(s);
        Ok(())
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments) {
    let _ = Stdout.write_fmt(args);
}

/// Print formatted text to the console.
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::_print(format_args!($($arg)*)) };
}

/// Print formatted text to the console, followed by a newline.
#[macro_export]
macro_rules! println {
    () => { $crate::print("\n") };
    ($($arg:tt)*) => {{ $crate::_print(format_args!($($arg)*)); $crate::print("\n"); }};
}

/// Define a program's entry point. The kernel enters at `_start` with the SysV initial stack in
/// place — `[rsp]` = `argc`, `[rsp+8]` = `&argv[0]` — so `_start` is naked: it hands those to the
/// runtime (for [`args`]), then calls `main` and exits with its code (`()` → 0).
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[no_mangle]
        #[unsafe(naked)]
        pub extern "C" fn _start() -> ! {
            core::arch::naked_asm!(
                "mov rdi, [rsp]",     // argc
                "lea rsi, [rsp + 8]", // &argv[0]
                "and rsp, -16",       // 16-byte-align the stack for the call (SysV ABI)
                "call {shim}",
                "ud2",
                shim = sym __blos_start_shim,
            )
        }
        /// Trampoline off the naked `_start`: capture argv, run `main`, exit with its code.
        extern "C" fn __blos_start_shim(argc: usize, argv: *const *const u8) -> ! {
            $crate::__set_args(argc, argv);
            let code: u64 = $crate::Exit::into_code($main());
            $crate::exit(code)
        }
    };
}

/// What a program's `main` may return: `()` → exit 0, or a `u64` exit code.
pub trait Exit {
    fn into_code(self) -> u64;
}
impl Exit for () {
    fn into_code(self) -> u64 {
        0
    }
}
impl Exit for u64 {
    fn into_code(self) -> u64 {
        self
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    print("[user panic]\n");
    exit(255)
}
