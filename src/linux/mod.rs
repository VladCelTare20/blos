//! **Linux x86-64 syscall ABI compatibility.**
//!
//! This is what lets BlOS run *unmodified statically-linked musl Linux binaries* — a real shell,
//! coreutils, and (eventually) Node.js for Claude Code. A process loaded from a Linux ELF runs in a
//! "Linux personality": its `syscall` instructions carry **Linux** call numbers and are routed here
//! ([`dispatch`]) instead of to BlOS's native ABI, and each Linux call is translated to the kernel's
//! own services (fd/fs/process/memory).
//!
//! We support **static-PIE** binaries only (no dynamic linker): the ELF loader ([`load`]) maps the
//! segments at a base, builds the real SysV initial stack with an **auxv** (musl needs `AT_PHDR` to
//! find its `PT_TLS` and set up the thread pointer), and jumps to `_start`. Static-PIE binaries
//! self-relocate in musl's `_dlstart` (they compute their base RIP-relative), so the kernel does not
//! apply relocations itself.
//!
//! Argument registers follow the Linux convention (which BlOS's trap frame already matches):
//! `rax` = number, `rdi, rsi, rdx, r10, r8, r9` = args 1–6, result in `rax` (negative = `-errno`).

use crate::user::{self, UserImage};
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;
use x86_64::structures::paging::{FrameAllocator, OffsetPageTable, PageTableFlags, Size4KiB};

// --- Linux x86-64 syscall numbers (the subset we implement). ---
const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_CLOSE: u64 = 3;
const SYS_MMAP: u64 = 9;
const SYS_MPROTECT: u64 = 10;
const SYS_MUNMAP: u64 = 11;
const SYS_BRK: u64 = 12;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_IOCTL: u64 = 16;
const SYS_WRITEV: u64 = 20;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_NANOSLEEP: u64 = 35;
const SYS_GETPID: u64 = 39;
const SYS_EXIT: u64 = 60;
const SYS_GETTID: u64 = 186;
const SYS_ARCH_PRCTL: u64 = 158;
const SYS_SET_TID_ADDRESS: u64 = 218;
const SYS_FUTEX: u64 = 202;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_GETRANDOM: u64 = 318;
const SYS_POLL: u64 = 7;
const SYS_GETUID: u64 = 102;
const SYS_GETEUID: u64 = 107;
const SYS_GETGID: u64 = 104;
const SYS_GETEGID: u64 = 108;
const SYS_SET_ROBUST_LIST: u64 = 273;
const SYS_PRLIMIT64: u64 = 302;
const SYS_RSEQ: u64 = 334;
const SYS_GETPPID: u64 = 110;
const SYS_UMASK: u64 = 95;
const SYS_SYSINFO: u64 = 99;
// File / VFS syscalls (handled in the `vfs` submodule).
const SYS_LSEEK: u64 = 8;
const SYS_FSTAT: u64 = 5;
const SYS_OPENAT: u64 = 257;
const SYS_NEWFSTATAT: u64 = 262;
const SYS_STATX: u64 = 332;
const SYS_GETDENTS64: u64 = 217;
const SYS_GETCWD: u64 = 79;
const SYS_CHDIR: u64 = 80;
const SYS_FCHDIR: u64 = 81;
const SYS_FCNTL: u64 = 72;
const SYS_DUP: u64 = 32;
const SYS_DUP3: u64 = 292;
const SYS_FACCESSAT: u64 = 269;
const SYS_MKDIRAT: u64 = 258;
const SYS_UNLINKAT: u64 = 263;
const SYS_READLINKAT: u64 = 267;
const SYS_PIPE2: u64 = 293;
// Legacy (non-`*at`) file syscalls some libcs/programs still use — mapped to the *at forms with
// AT_FDCWD.
const SYS_OPEN: u64 = 2;
const SYS_STAT: u64 = 4;
const SYS_LSTAT: u64 = 6;
const SYS_ACCESS: u64 = 21;
const SYS_MKDIR: u64 = 83;
const SYS_RMDIR: u64 = 84;
const SYS_UNLINK: u64 = 87;
const SYS_DUP2: u64 = 33;
const SYS_PIPE: u64 = 22;
const SYS_READLINK: u64 = 89;
// Signals that a self-aborting program raises (musl `abort` → tgkill(SIGABRT)).
const SYS_KILL: u64 = 62;
const SYS_TKILL: u64 = 200;
const SYS_TGKILL: u64 = 234;
// Process / thread / exec / wait.
const SYS_CLONE: u64 = 56;
const SYS_FORK: u64 = 57;
const SYS_VFORK: u64 = 58;
const SYS_EXECVE: u64 = 59;
const SYS_WAIT4: u64 = 61;
// Sockets (TCP over the kernel net stack).
const SYS_SOCKET: u64 = 41;
const SYS_CONNECT: u64 = 42;
const SYS_ACCEPT: u64 = 43;
const SYS_SENDTO: u64 = 44;
const SYS_RECVFROM: u64 = 45;
const SYS_SHUTDOWN: u64 = 48;
const SYS_BIND: u64 = 49;
const SYS_LISTEN: u64 = 50;
const SYS_GETSOCKNAME: u64 = 51;
const SYS_GETPEERNAME: u64 = 52;
const SYS_SETSOCKOPT: u64 = 54;
const SYS_GETSOCKOPT: u64 = 55;
const SYS_ACCEPT4: u64 = 288;
const AT_FDCWD_C: i64 = -100;

const ARCH_SET_FS: u64 = 0x1002;
const ARCH_SET_GS: u64 = 0x1001;

pub(crate) const EPERM: i64 = 1;
pub(crate) const ENOENT: i64 = 2;
pub(crate) const ECHILD: i64 = 10;
pub(crate) const EAGAIN: i64 = 11;
pub(crate) const ENOEXEC: i64 = 8;
pub(crate) const EFAULT: i64 = 14;
pub(crate) const ENOMEM: i64 = 12;
pub(crate) const ENOSYS: i64 = 38;
pub(crate) const EINVAL: i64 = 22;
pub(crate) const ENOTTY: i64 = 25;
pub(crate) const ETIMEDOUT: i64 = 110;

pub(crate) mod futex;
pub(crate) mod ready;
pub(crate) mod timer;
mod vfs;

/// Per-pid "this process runs the Linux ABI" flag, gated by a global atomic so the native syscall
/// hot path pays only one load when no Linux process exists.
static LINUX_PIDS: Mutex<BTreeMap<u64, ()>> = Mutex::new(BTreeMap::new());
static ANY_LINUX: AtomicBool = AtomicBool::new(false);

/// Whether any Linux-personality process exists (the cheap dispatch gate).
pub fn any() -> bool {
    ANY_LINUX.load(Ordering::Relaxed)
}

/// Whether process `pid` runs the Linux ABI.
pub fn is_linux(pid: u64) -> bool {
    x86_64::instructions::interrupts::without_interrupts(|| LINUX_PIDS.lock().contains_key(&pid))
}

/// Mark `pid` as a Linux-personality process (its brk starts at `brk`).
pub fn mark(pid: u64, brk: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| LINUX_PIDS.lock().insert(pid, ()));
    ANY_LINUX.store(true, Ordering::Relaxed);
    set_brk_base(pid, brk);
    vfs::init(pid);
}

/// Drop `pid`'s Linux state on exit.
pub fn exit_process(pid: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        LINUX_PIDS.lock().remove(&pid);
        BRK.lock().remove(&pid);
        MMAP_NEXT.lock().remove(&pid);
    });
    vfs::exit(pid);
}

/// Set up `child`'s Linux state as a `fork` of `parent`: it becomes a Linux process, inherits the
/// parent's program break and mmap high-water mark (its address space was COW-cloned, so the same
/// virtual layout is valid), and gets a duplicate of the parent's open-file table (fds survive
/// `fork`). The `%fs` thread pointer is carried over by the scheduler (see `set_pid_fsbase`).
pub fn fork_child(parent: u64, child: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        LINUX_PIDS.lock().insert(child, ());
        let (brk, mmap) = {
            let b = BRK.lock();
            let m = MMAP_NEXT.lock();
            (
                b.get(&parent).copied().unwrap_or(0),
                m.get(&parent).copied().unwrap_or(MMAP_BASE),
            )
        };
        BRK.lock().insert(child, brk);
        MMAP_NEXT.lock().insert(child, mmap);
    });
    ANY_LINUX.store(true, Ordering::Relaxed);
    vfs::fork(parent, child);
}

/// Reset `pid`'s memory bookkeeping for `execve`: the old image is gone and a brand-new address
/// space has been loaded, so the program break restarts at `brk` and the mmap region is empty
/// again. The process stays a Linux process; its open fds and cwd persist across `exec`.
pub fn reset_for_exec(pid: u64, brk: u64) {
    set_brk_base(pid, brk);
}

/// Close `pid`'s `O_CLOEXEC` descriptors — called by `execve` (see [`crate::user::linux_execve`]).
pub(crate) fn vfs_close_cloexec(pid: u64) {
    vfs::close_cloexec(pid);
}

// Per-process program break and the next mmap hint (both simple bump models for now).
static BRK: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());
static MMAP_NEXT: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());

/// Base of the anonymous-mmap region for Linux processes (inside L4[1], above the program image,
/// below the stack).
const MMAP_BASE: u64 = 0x0000_00B0_0000_0000;

fn set_brk_base(pid: u64, brk: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        BRK.lock().insert(pid, brk);
        MMAP_NEXT.lock().insert(pid, MMAP_BASE);
    });
}

/// Per-thread `clear_child_tid` addresses (set by `set_tid_address`, and by `CLONE_CHILD_CLEARTID`
/// at clone time — Cornerstone 2), keyed by **`tid`** (this is per-thread, not per-process). On the
/// thread's exit the kernel writes `0` to `*clear_child_tid` in user memory and (Cornerstone 4)
/// issues a `FUTEX_WAKE` there — this is exactly how musl's `pthread_join` observes a thread's death
/// (it futex-waits on the joinee's tid word).
static CLEAR_CHILD_TID: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());

/// Record `uaddr` as thread `tid`'s `clear_child_tid` (`set_tid_address` on the running thread).
pub fn set_thread_clear_child_tid(tid: u64, uaddr: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        CLEAR_CHILD_TID.lock().insert(tid, uaddr);
    });
}

/// Take (and remove) thread `tid`'s `clear_child_tid`, if one was set — consulted once, at the
/// thread's exit, by [`crate::user::terminate`].
pub fn take_clear_child_tid(tid: u64) -> Option<u64> {
    x86_64::instructions::interrupts::without_interrupts(|| CLEAR_CHILD_TID.lock().remove(&tid))
}

/// Dispatch one Linux syscall for the current process, reading its arguments from — and writing its
/// result (`rax`) into — the caller's saved register frame. Most syscalls only touch `rax`; the
/// process/exec/signal calls (`fork`/`clone`/`execve`/`rt_sigreturn`) need the whole frame, so they
/// take it directly and set the frame themselves. `a0..a5` are the argument registers
/// (`rdi, rsi, rdx, r10, r8, r9`).
pub(crate) fn dispatch(frame: &mut crate::user::TrapFrame) {
    // Process-scoped identity (`pid` == `tgid`): the fd table, cwd/env, `brk`/mmap, `LINUX_PIDS`,
    // `wait4` bookkeeping, sockets and TTY state all key by the thread *group*, so sibling threads
    // of one process share them. `gettid`/`set_tid_address` additionally use the per-thread `tid`.
    // For a single-threaded process `tgid == tid`, so this is behaviour-preserving.
    let pid = crate::sched::thread::current_tgid();
    let nr = frame.rax;
    let (a0, a1, a2, a3, a4, a5) = (
        frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
    );
    let ret = match nr {
        // --- process / thread / exec / wait: need the full frame ---
        SYS_FORK | SYS_VFORK => crate::user::linux_fork(frame),
        SYS_CLONE => crate::user::linux_clone(frame, a0, a1, a2, a3, a4),
        SYS_EXECVE => {
            // execve replaces the image and returns *into the new program* on success, or sets
            // `rax = -errno` on failure — either way it owns the frame from here.
            crate::user::linux_execve(frame, a0, a1, a2);
            return;
        }
        SYS_WAIT4 => crate::user::linux_wait4(pid, a0, a1, a2),
        // --- sockets (TCP over the kernel net stack) ---
        SYS_SOCKET => vfs::socket(pid, a0, a1, a2),
        SYS_CONNECT => vfs::connect(pid, a0, a1, a2),
        SYS_BIND => vfs::bind(pid, a0, a1, a2),
        SYS_LISTEN => vfs::listen(pid, a0, a1),
        SYS_ACCEPT => vfs::accept(pid, a0, a1, a2),
        SYS_ACCEPT4 => vfs::accept(pid, a0, a1, a2),
        SYS_SENDTO => vfs::sendto(pid, a0, a1, a2),
        SYS_RECVFROM => vfs::recvfrom(pid, a0, a1, a2),
        SYS_SETSOCKOPT | SYS_GETSOCKOPT | SYS_SHUTDOWN | SYS_GETSOCKNAME | SYS_GETPEERNAME => {
            vfs::sockopt()
        }
        // --- files / VFS (see the `vfs` submodule) ---
        SYS_WRITE => vfs::write(pid, a0, a1, a2),
        SYS_WRITEV => vfs::writev(pid, a0, a1, a2),
        SYS_READ => vfs::read(pid, a0, a1, a2),
        SYS_CLOSE => vfs::close(pid, a0),
        SYS_LSEEK => vfs::lseek(pid, a0, a1 as i64, a2),
        SYS_OPENAT => vfs::openat(pid, a0 as i64, a1, a2 as u32, a3 as u32),
        SYS_FSTAT => vfs::fstat(pid, a0, a1),
        SYS_NEWFSTATAT => vfs::newfstatat(pid, a0 as i64, a1, a2, a3 as u32),
        SYS_STATX => vfs::statx(pid, a0 as i64, a1, a3),
        SYS_GETDENTS64 => vfs::getdents64(pid, a0, a1, a2),
        SYS_GETCWD => vfs::getcwd(pid, a0, a1),
        SYS_CHDIR => vfs::chdir(pid, a0),
        SYS_FCHDIR => vfs::fchdir(pid, a0),
        SYS_FCNTL => vfs::fcntl(pid, a0, a1, a2),
        SYS_DUP => vfs::dup(pid, a0),
        SYS_DUP3 => vfs::dup3(pid, a0, a1, a2 as u32),
        SYS_FACCESSAT => vfs::faccessat(pid, a0 as i64, a1),
        SYS_MKDIRAT => vfs::mkdirat(pid, a0 as i64, a1),
        SYS_UNLINKAT => vfs::unlinkat(pid, a0 as i64, a1, a2 as u32),
        SYS_READLINKAT => vfs::readlinkat(pid, a0 as i64, a1, a2, a3),
        SYS_PIPE2 => vfs::pipe2(pid, a0, a1 as u32),
        // legacy non-`*at` file syscalls → the *at forms with AT_FDCWD
        SYS_OPEN => vfs::openat(pid, AT_FDCWD_C, a0, a1 as u32, a2 as u32),
        SYS_STAT | SYS_LSTAT => vfs::newfstatat(pid, AT_FDCWD_C, a0, a1, 0),
        SYS_ACCESS => vfs::faccessat(pid, AT_FDCWD_C, a0),
        SYS_MKDIR => vfs::mkdirat(pid, AT_FDCWD_C, a0),
        SYS_RMDIR => vfs::unlinkat(pid, AT_FDCWD_C, a0, 0x200), // AT_REMOVEDIR
        SYS_UNLINK => vfs::unlinkat(pid, AT_FDCWD_C, a0, 0),
        SYS_DUP2 => vfs::dup3(pid, a0, a1, 0),
        SYS_PIPE => vfs::pipe2(pid, a0, 0),
        SYS_READLINK => vfs::readlinkat(pid, AT_FDCWD_C, a0, a1, a2),
        // a program killing itself (e.g. abort → tgkill SIGABRT) terminates it (128 + signo).
        SYS_KILL | SYS_TKILL => user::terminate(128 + (a1 & 0x7f)),
        SYS_TGKILL => user::terminate(128 + (a2 & 0x7f)),
        // --- memory ---
        SYS_MMAP => sys_mmap(pid, a0, a1, a3),
        // munmap/mprotect are no-ops that touch NO page tables yet (the address space is reclaimed at
        // process exit; segments already carry W^X), so they need no mm lock. When they gain real
        // behaviour (Node Stage 3) they must run under `process::with_active_mm_lock`, like mmap/brk.
        SYS_MUNMAP => 0,
        SYS_MPROTECT => 0,
        SYS_BRK => sys_brk(pid, a0),
        // --- process / thread / signals ---
        SYS_ARCH_PRCTL => sys_arch_prctl(a0, a1),
        // Record `tidptr` as this thread's `clear_child_tid` (musl passes it so `pthread_join` can
        // futex-wait on the joinee's tid word), and return the caller's own tid — per the ABI.
        SYS_SET_TID_ADDRESS => {
            let tid = crate::sched::thread::current_tid();
            set_thread_clear_child_tid(tid, a0);
            tid
        }
        SYS_SET_ROBUST_LIST => 0,
        // `futex` — the kernel wait-queue that backs musl's mutex/condvar/`pthread_join`. `a0`=uaddr,
        // `a1`=op(+flags), `a2`=val/count, `a3`=`timespec*` (WAIT forms), `a5`=bitset (BITSET forms).
        SYS_FUTEX => futex::futex_op(a0, a1, a2, a3, a5),
        SYS_RSEQ => (-ENOSYS) as u64,
        SYS_RT_SIGACTION | SYS_RT_SIGPROCMASK | SYS_SIGALTSTACK => 0, // no signals yet (P3)
        SYS_IOCTL => sys_ioctl(pid, a0, a1, a2),
        SYS_POLL => 0, // no fds ready
        SYS_SCHED_YIELD => {
            crate::sched::thread::yield_now();
            0
        }
        SYS_NANOSLEEP => sys_nanosleep(a0, a1),
        SYS_GETPID => pid, // the process id == this thread group's `tgid`
        SYS_GETTID => crate::sched::thread::current_tid(), // this thread's own id
        SYS_GETPPID => 1,
        SYS_GETUID | SYS_GETEUID => crate::env::get_uid(pid) as u64,
        SYS_GETGID | SYS_GETEGID => 0,
        SYS_UMASK => 0o022,
        SYS_SYSINFO => 0,
        SYS_CLOCK_GETTIME => sys_clock_gettime(pid, a0, a1),
        SYS_GETRANDOM => sys_getrandom(pid, a0, a1),
        SYS_PRLIMIT64 => 0,
        // `exit` ends only THIS thread (teardown-if-last); `exit_group` ends the whole thread group
        // (kill siblings, last one out does the process teardown) — musl's process exit.
        SYS_EXIT => user::terminate(a0 & 0xFF),
        SYS_EXIT_GROUP => user::terminate_group(a0 & 0xFF),
        other => {
            crate::serial_println!("linux: unimplemented syscall {other} (pid {pid})");
            (-ENOSYS) as u64
        }
    };
    frame.rax = ret;
}

/// Read a NUL-terminated C string from user memory at `ptr` (page by page, validated), up to a
/// sane cap. Used by every path-taking Linux syscall.
pub(crate) fn read_cstr(ptr: u64) -> Option<alloc::string::String> {
    let mut out = alloc::vec::Vec::new();
    let mut p = ptr;
    for _ in 0..16 {
        // at most 16 pages
        let page_end = (p | 0xFFF) + 1;
        let chunk = user::user_bytes(p, page_end - p)?;
        for &b in chunk {
            if b == 0 {
                return alloc::string::String::from_utf8(out).ok();
            }
            out.push(b);
            if out.len() > 4096 {
                return None;
            }
        }
        p = page_end;
    }
    None
}

/// Append `data` to the opt-in Linux stdout tap (for tests / debugging).
pub(super) fn tap_push(data: &[u8]) {
    if TAP_ON.load(Ordering::Relaxed) {
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut t = STDOUT_TAP.lock();
            if t.len() < 64 * 1024 {
                t.extend_from_slice(data);
            }
        });
    }
}

/// An opt-in tap on Linux stdout/stderr, so a test (or a debug session) can observe what a Linux
/// program printed without depending on the console/serial. Off by default — zero cost in
/// production. Bounded so a long-running program can't grow it without limit.
static TAP_ON: AtomicBool = AtomicBool::new(false);
static STDOUT_TAP: Mutex<alloc::vec::Vec<u8>> = Mutex::new(alloc::vec::Vec::new());

/// Start capturing Linux stdout/stderr into the tap.
pub fn enable_tap() {
    TAP_ON.store(true, Ordering::Relaxed);
}

/// A snapshot of what Linux programs have written to stdout/stderr since [`enable_tap`].
pub fn tap() -> alloc::vec::Vec<u8> {
    x86_64::instructions::interrupts::without_interrupts(|| STDOUT_TAP.lock().clone())
}

/// Total wait-loop turns taken by blocking pipe reads/writes across all pipes (observability /
/// regression guard). A busy-yield implementation spins this millions of times while a reader waits
/// on an empty pipe; the `wait_on`-based park takes only a couple of turns per blocking op. Used by
/// `tests/linux_pipe_wake.rs` to prove the reader PARKS rather than busy-spinning.
pub fn pipe_wait_turns() -> u64 {
    vfs::pipe_wait_turns()
}

/// `mmap(addr, len, prot, flags, ...)` — anonymous private memory only (what a static binary's
/// allocator + thread stacks need). Bump-allocates from a per-process region.
///
/// The whole reserve → map → flush sequence runs under the address space's `mm` lock (Cornerstone 3),
/// so a sibling thread's concurrent `mmap`/`brk`/fault on another core serializes instead of racing
/// the shared `MMAP_NEXT` bookkeeping + page tables. The lock is ABOVE the MEMORY lock taken by
/// `with_active_mapper` inside it (mm > MEMORY ordering; never the reverse).
fn sys_mmap(pid: u64, _addr: u64, len: u64, prot: u64) -> u64 {
    let len = (len + 0xFFF) & !0xFFF;
    if len == 0 || len > (1 << 32) {
        return (-EINVAL) as u64;
    }
    let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    if prot & 0x2 != 0 {
        flags |= PageTableFlags::WRITABLE; // PROT_WRITE
    }
    if prot & 0x4 == 0 {
        flags |= PageTableFlags::NO_EXECUTE; // not PROT_EXEC
    }
    crate::process::with_active_mm_lock(|| {
        // Reserve this thread's region (tgid-keyed `MMAP_NEXT`) and map it, atomically w.r.t. siblings.
        let start = {
            let mut m = MMAP_NEXT.lock();
            let cur = *m.entry(pid).or_insert(MMAP_BASE);
            m.insert(pid, cur + len);
            cur
        };
        // Map into the *running process's* (active CR3) address space.
        let ok = crate::memory::with_active_mapper(|mapper, fa, phys_offset| {
            user::map_user_range(mapper, fa, phys_offset, start, len / 0x1000, flags);
            true
        })
        .unwrap_or(false);
        x86_64::instructions::tlb::flush_all();
        if ok {
            start
        } else {
            (-EINVAL) as u64
        }
    })
}

/// `brk(addr)` — grow/query the program break; maps new pages on growth.
///
/// The whole read-`cur` → map → write-`cur` sequence runs under the address space's `mm` lock
/// (Cornerstone 3): without it two sibling threads growing the shared break on different cores can
/// read the same `cur`, each map from it, and lost-update the stored break. Holding the lock across
/// the trio makes each `brk` atomic w.r.t. siblings. The lock is ABOVE the MEMORY lock taken by
/// `with_active_mapper` inside it (mm > MEMORY ordering; never the reverse).
fn sys_brk(pid: u64, addr: u64) -> u64 {
    crate::process::with_active_mm_lock(|| {
        let cur = *BRK.lock().get(&pid).unwrap_or(&0);
        // A query (addr == 0), a shrink/no-op (addr <= cur), or an out-of-range target all report the
        // current break unchanged — Linux `brk` returns the old break on failure. Bounding `addr` below
        // `USER_ADDR_END` keeps `map_user_range`/`VirtAddr::new` from ever seeing a non-canonical page
        // (a crafted non-canonical `addr` would otherwise panic the kernel — DoS).
        if addr == 0 || addr <= cur || addr >= user::USER_ADDR_END {
            return cur;
        }
        let old_page = (cur + 0xFFF) & !0xFFF;
        let new_page = (addr + 0xFFF) & !0xFFF;
        if new_page > old_page {
            let pages = (new_page - old_page) / 0x1000;
            let flags = PageTableFlags::PRESENT
                | PageTableFlags::WRITABLE
                | PageTableFlags::USER_ACCESSIBLE
                | PageTableFlags::NO_EXECUTE;
            crate::memory::with_active_mapper(|mapper, fa, phys_offset| {
                user::map_user_range(mapper, fa, phys_offset, old_page, pages, flags);
            });
            x86_64::instructions::tlb::flush_all();
        }
        BRK.lock().insert(pid, addr);
        addr
    })
}

/// `arch_prctl(code, addr)` — set the FS/GS base (musl uses FS for its thread pointer / TLS).
fn sys_arch_prctl(code: u64, addr: u64) -> u64 {
    match code {
        ARCH_SET_FS => {
            // Record it per-thread *and* apply it to the live MSR, so the scheduler restores this
            // thread's TLS pointer after any preemption (two Linux threads share the MSR per core).
            crate::sched::thread::set_current_fsbase(addr);
            0
        }
        ARCH_SET_GS => {
            // The kernel owns GS (per-CPU); refuse so a Linux program can't clobber it.
            (-EPERM) as u64
        }
        _ => (-EINVAL) as u64,
    }
}

/// `ioctl(fd, request, arg)` — the terminal subset a shell/REPL needs. On a console fd it answers
/// the TTY queries (so `isatty` is true and programs can size the terminal and set line modes); on
/// any other fd it returns `-ENOTTY`.
fn sys_ioctl(pid: u64, fd: u64, request: u64, arg: u64) -> u64 {
    const TCGETS: u64 = 0x5401;
    const TCSETS: u64 = 0x5402;
    const TCSETSW: u64 = 0x5403;
    const TCSETSF: u64 = 0x5404;
    const TIOCGWINSZ: u64 = 0x5413;
    const TIOCSWINSZ: u64 = 0x5414;
    const TIOCGPGRP: u64 = 0x540F;
    const TIOCSPGRP: u64 = 0x5410;

    if !vfs::is_tty(pid, fd) {
        return (-ENOTTY) as u64;
    }
    match request {
        // `tcgetattr` — hand back a sane canonical-mode `struct termios` (36 bytes). Its mere
        // success is what makes `isatty(fd)` report true.
        TCGETS => {
            let mut t = [0u8; 36];
            t[0..4].copy_from_slice(&0x0500u32.to_le_bytes()); // c_iflag: ICRNL|IXON
            t[4..8].copy_from_slice(&0x0005u32.to_le_bytes()); // c_oflag: OPOST|ONLCR
            t[8..12].copy_from_slice(&0x00BFu32.to_le_bytes()); // c_cflag: B38400|CS8|CREAD
            t[12..16].copy_from_slice(&0x8A3Bu32.to_le_bytes()); // c_lflag: ISIG|ICANON|ECHO|ECHOE|ECHOK|IEXTEN
                                                                 // c_cc[]: VINTR=^C, VQUIT=^\, VERASE=DEL, VKILL=^U, VEOF=^D, VMIN=1
            let cc = [3u8, 0x1C, 0x7F, 0x15, 4, 0, 1];
            t[17..17 + cc.len()].copy_from_slice(&cc);
            if user::write_user(arg, &t) {
                0
            } else {
                (-EFAULT) as u64
            }
        }
        // `tcsetattr` variants — accept the requested modes (we always run cooked/echo for now).
        TCSETS | TCSETSW | TCSETSF => 0,
        // Terminal size: 80x24, no pixel geometry.
        TIOCGWINSZ => {
            let mut ws = [0u8; 8];
            ws[0..2].copy_from_slice(&24u16.to_le_bytes()); // ws_row
            ws[2..4].copy_from_slice(&80u16.to_le_bytes()); // ws_col
            if user::write_user(arg, &ws) {
                0
            } else {
                (-EFAULT) as u64
            }
        }
        // Foreground process group = the process itself (single session, no job control yet).
        TIOCGPGRP => {
            if user::write_user(arg, &(pid as u32).to_le_bytes()) {
                0
            } else {
                (-EFAULT) as u64
            }
        }
        TIOCSPGRP | TIOCSWINSZ => 0,
        _ => (-ENOSYS) as u64,
    }
}

/// `nanosleep(const timespec* req, timespec* rem)` — park the caller for the requested duration via
/// the timer wheel. `req` is a relative `struct timespec { u64 tv_sec; u64 tv_nsec; }` (16 bytes),
/// read through the bounds-checked user path (a wild pointer can never fault the kernel). A NULL
/// `req` is `-EINVAL`, an unmapped/kernel `req` is `-EFAULT`. On full completion the remaining time
/// is zero, so — if `rem` is non-NULL — a zeroed timespec is written back (best-effort). We never
/// return early (no signals yet), so the return is always `0` after the sleep.
fn sys_nanosleep(req: u64, rem: u64) -> u64 {
    if req == 0 {
        return (-EINVAL) as u64;
    }
    let Some(bytes) = user::user_bytes(req, 16) else {
        return (-EFAULT) as u64;
    };
    let sec = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let nsec = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let ns = sec.saturating_mul(1_000_000_000).saturating_add(nsec);
    timer::sleep_ns(ns);
    if rem != 0 {
        // Slept the whole interval → zero remaining. Best-effort; a bad `rem` is not fatal.
        let _ = user::write_user(rem, &[0u8; 16]);
    }
    0
}

/// `clock_gettime(clkid, timespec*)` — fill seconds/nanoseconds from the kernel clock.
fn sys_clock_gettime(_pid: u64, _clkid: u64, ts: u64) -> u64 {
    let secs = crate::time::now_unix();
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&secs.to_le_bytes());
    buf[8..16].copy_from_slice(&0u64.to_le_bytes());
    if user::write_user(ts, &buf) {
        0
    } else {
        (-EINVAL) as u64
    }
}

/// `getrandom(buf, len, flags)` — fill with pseudo-random bytes (RDTSC-mixed for now).
fn sys_getrandom(_pid: u64, buf: u64, len: u64) -> u64 {
    let n = len.min(1 << 20) as usize;
    let Some(dst) = user::user_bytes_mut(buf, n as u64) else {
        return (-EINVAL) as u64;
    };
    // SAFETY: RDTSC is side-effect-free.
    let mut x = unsafe { core::arch::x86_64::_rdtsc() } ^ 0x9E37_79B9_7F4A_7C15;
    for b in dst.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    n as u64
}

/// Load a static-PIE Linux ELF into a fresh address space and build its SysV+auxv initial stack.
/// Returns the `UserImage` (entry + rsp) and the program break to seed. `argv`/`envp` are the
/// process arguments/environment; `path` is used for `AT_EXECFN`.
pub fn load(
    elf: &[u8],
    mapper: &mut OffsetPageTable,
    fa: &mut impl FrameAllocator<Size4KiB>,
    phys_offset: u64,
    argv: &[&str],
    envp: &[&str],
    path: &str,
) -> Option<(UserImage, u64)> {
    if elf.len() < 64 || &elf[0..4] != b"\x7FELF" || elf[4] != 2 {
        return None;
    }
    let e_type = user::rd_u16(elf, 16);
    if (e_type != 2 && e_type != 3) || user::rd_u16(elf, 18) != 0x3E {
        return None; // ET_EXEC (non-PIE) or ET_DYN (static-PIE), x86-64 only
    }
    let e_entry = user::rd_u64(elf, 24);
    let e_phoff = user::rd_u64(elf, 32);
    let e_phentsize = user::rd_u16(elf, 54) as u64;
    let e_phnum = user::rd_u16(elf, 56) as u64;

    // Non-PIE ET_EXEC loads at its baked-in link address (0x400000, literal); ET_DYN relocates to
    // a base inside L4[1], above native programs, below the stack.
    let base: u64 = if e_type == 2 {
        0
    } else {
        0x0000_0088_0000_0000
    };

    // SECURITY: bound the entry point to the low canonical half. A non-canonical entry would `#GP`
    // the later `iretq` in `enter_ring3` *in ring 0* → kernel panic (DoS); a kernel-half entry would
    // hand ring 3 a kernel address. The checked add also refuses a wrapping `base + e_entry`.
    let entry = base.checked_add(e_entry)?;
    if !(0x1000..user::USER_ADDR_END).contains(&entry) {
        return None; // entry point escapes the low canonical half
    }

    let mut brk_end = base;
    for i in 0..e_phnum {
        let ph = (e_phoff + i * e_phentsize) as usize;
        if ph + 56 > elf.len() || user::rd_u32(elf, ph) != 1 {
            continue; // PT_LOAD only
        }
        let pflags = user::rd_u32(elf, ph + 4);
        let offset = user::rd_u64(elf, ph + 8) as usize;
        let vaddr = base.checked_add(user::rd_u64(elf, ph + 16))?; // no wrap of base + p_vaddr
        let filesz = user::rd_u64(elf, ph + 32) as usize;
        let memsz = user::rd_u64(elf, ph + 40);

        // SECURITY: bound every PT_LOAD to the low canonical half. This loader is reachable from
        // unprivileged userspace (`linux_execve` runs an *arbitrary* on-disk ELF, checking only the
        // 4-byte magic), so without this a crafted `p_vaddr` in the kernel high half would make
        // `copy_to_user` write attacker bytes *through the physical map* into live kernel `.text`/
        // `.data`, bypassing the page's RO/NX flags → ring-0 code execution. The checked adds also
        // refuse a wrapping `base + p_vaddr` or `vaddr + memsz`, and staying below `USER_ADDR_END`
        // guarantees `VirtAddr::new` downstream never sees a non-canonical address (no DoS panic).
        let seg_end = vaddr.checked_add(memsz)?; // no overflow of vaddr + memsz
        if vaddr < 0x1000 || seg_end > user::USER_ADDR_END {
            return None; // segment escapes the low canonical half — reject the whole load
        }

        let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        if pflags & 0x2 != 0 {
            flags |= PageTableFlags::WRITABLE;
        }
        if pflags & 0x1 == 0 {
            flags |= PageTableFlags::NO_EXECUTE;
        }
        let page_base = vaddr & !0xFFF;
        let pages = (vaddr + memsz).div_ceil(0x1000) - page_base / 0x1000;
        user::map_user_range(mapper, fa, phys_offset, page_base, pages, flags);
        let src = elf.get(offset..offset + filesz)?;
        user::copy_to_user(mapper, phys_offset, vaddr, src);
        brk_end = brk_end.max(vaddr + memsz);
    }

    // Build the initial stack: strings + auxv-data at the top, then the pointer arrays, argc at rsp.
    let stack_top = user::user_stack_top();
    user::map_user_stack(mapper, fa, phys_offset);
    let auxv: [(u64, u64); 9] = [
        (3, base.checked_add(e_phoff)?), // AT_PHDR — checked, consistent with entry/vaddr above
        (4, e_phentsize),                // AT_PHENT
        (5, e_phnum),                    // AT_PHNUM
        (6, 0x1000),                     // AT_PAGESZ
        (7, 0),                          // AT_BASE (no interpreter)
        (9, entry),                      // AT_ENTRY
        (11, 0),                         // AT_UID
        (12, 0),                         // AT_EUID
        (16, 0),                         // AT_HWCAP
    ];
    let rsp = user::build_linux_stack(mapper, phys_offset, stack_top, argv, envp, &auxv, path)?;

    Some((
        UserImage {
            entry,
            stack_top: rsp,
        },
        brk_end,
    ))
}
