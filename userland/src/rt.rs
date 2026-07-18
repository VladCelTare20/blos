//! The BlOS user runtime (`rt`): the thin layer every userspace program links against —
//! syscall wrappers, program entry, formatted console I/O, and the panic handler.
//!
//! The syscall ABI matches the kernel (`int 0x80`, number in `rax`, arguments in
//! `rdi/rsi/rdx/r10`, result in `rax`). The kernel's entry stub preserves every register except
//! `rax`, so the inline-asm wrappers only need to name the ones they use.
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
pub const SYS_ARGS: u64 = 11;
pub const SYS_LISTDIR: u64 = 12;

#[inline]
fn syscall(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    let ret;
    // SAFETY: `int 0x80` traps to the kernel, which preserves all registers but `rax`. The
    // interrupt frame is pushed on the kernel stack, so the user stack is untouched.
    unsafe {
        asm!(
            "int 0x80",
            inlateout("rax") n => ret,
            in("rdi") a,
            in("rsi") b,
            in("rdx") c,
            in("r10") d,
            options(nostack, preserves_flags),
        );
    }
    ret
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

/// Print a string to the console.
pub fn print(s: &str) {
    write(1, s.as_bytes());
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

/// Copy this process's raw argument line into `buf`; returns its length.
pub fn read_args(buf: &mut [u8]) -> usize {
    syscall(SYS_ARGS, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0) as usize
}

/// This process's arguments as whitespace-separated words (`argv`), read into the scratch `buf`.
/// `argv[0]` is the program name.
pub fn args(buf: &mut [u8]) -> core::str::SplitAsciiWhitespace<'_> {
    let n = read_args(buf);
    let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
    s.split_ascii_whitespace()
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

/// Define a program's entry point. `_start` calls `main`, then exits 0 (or with the code `main`
/// returns via `Into<u64>`).
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[no_mangle]
        pub extern "C" fn _start() -> ! {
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
