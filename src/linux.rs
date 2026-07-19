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

const ARCH_SET_FS: u64 = 0x1002;
const ARCH_SET_GS: u64 = 0x1001;

const EPERM: i64 = 1;
const ENOSYS: i64 = 38;
const EINVAL: i64 = 22;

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
}

/// Drop `pid`'s Linux state on exit.
pub fn exit_process(pid: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        LINUX_PIDS.lock().remove(&pid);
        BRK.lock().remove(&pid);
        MMAP_NEXT.lock().remove(&pid);
    });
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

/// Dispatch one Linux syscall for the current process; returns the value to place in `rax`. `nr` is
/// the Linux call number and `a0..a5` are the argument registers (`rdi, rsi, rdx, r10, r8, r9`).
pub fn dispatch(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, _a4: u64, _a5: u64) -> u64 {
    let pid = crate::sched::thread::current_user_pid();
    match nr {
        SYS_WRITE => sys_write(pid, a0, a1, a2),
        SYS_WRITEV => sys_writev(pid, a0, a1, a2),
        SYS_READ => sys_read(pid, a0, a1, a2),
        SYS_MMAP => sys_mmap(pid, a0, a1, a3),
        SYS_MUNMAP => 0, // leak for now — the address space is reclaimed at process exit
        SYS_MPROTECT => 0, // segments already carry W^X; JIT toggling comes later (P7)
        SYS_BRK => sys_brk(pid, a0),
        SYS_ARCH_PRCTL => sys_arch_prctl(a0, a1),
        SYS_SET_TID_ADDRESS => pid,
        SYS_SET_ROBUST_LIST => 0,
        SYS_RSEQ => (-ENOSYS) as u64,
        SYS_RT_SIGACTION | SYS_RT_SIGPROCMASK | SYS_SIGALTSTACK => 0, // no signals yet (P3)
        SYS_IOCTL => sys_ioctl(a0, a1),
        SYS_POLL => 0, // no fds ready
        SYS_SCHED_YIELD => {
            crate::sched::thread::yield_now();
            0
        }
        SYS_NANOSLEEP => 0,
        SYS_GETPID | SYS_GETTID => pid,
        SYS_GETUID | SYS_GETEUID => crate::env::get_uid(pid) as u64,
        SYS_GETGID | SYS_GETEGID => 0,
        SYS_CLOCK_GETTIME => sys_clock_gettime(pid, a0, a1),
        SYS_GETRANDOM => sys_getrandom(pid, a0, a1),
        SYS_PRLIMIT64 => 0,
        SYS_CLOSE => {
            if crate::fd::close(pid, a0 as usize) {
                0
            } else {
                (-EPERM) as u64
            }
        }
        SYS_EXIT | SYS_EXIT_GROUP => user::terminate(a0 & 0xFF),
        other => {
            crate::serial_println!("linux: unimplemented syscall {other} (pid {pid})");
            (-ENOSYS) as u64
        }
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

/// Write `data` to `fd` through the kernel fd layer, tapping stdout/stderr if enabled.
fn tap_write(pid: u64, fd: u64, data: &[u8]) -> Option<usize> {
    if TAP_ON.load(Ordering::Relaxed) && (fd == 1 || fd == 2) {
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut t = STDOUT_TAP.lock();
            if t.len() < 64 * 1024 {
                t.extend_from_slice(data);
            }
        });
    }
    crate::fd::write(pid, fd as usize, data)
}

/// `write(fd, buf, count)` — route through the kernel fd layer (fd 1/2 reach the console).
fn sys_write(pid: u64, fd: u64, buf: u64, count: u64) -> u64 {
    let Some(data) = user::user_bytes(buf, count) else {
        return (-EINVAL) as u64;
    };
    tap_write(pid, fd, data).map_or((-EPERM) as u64, |n| n as u64)
}

/// `writev(fd, iov, iovcnt)` — gather each `iovec { base, len }` and write it.
fn sys_writev(pid: u64, fd: u64, iov: u64, iovcnt: u64) -> u64 {
    let mut total = 0u64;
    for i in 0..iovcnt.min(1024) {
        let e = iov + i * 16;
        let Some(hdr) = user::user_bytes(e, 16) else {
            break;
        };
        let base = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        if len == 0 {
            continue;
        }
        let Some(data) = user::user_bytes(base, len) else {
            break;
        };
        match tap_write(pid, fd, data) {
            Some(n) => total += n as u64,
            None => return (-EPERM) as u64,
        }
    }
    total
}

/// `read(fd, buf, count)` — through the fd layer.
fn sys_read(pid: u64, fd: u64, buf: u64, count: u64) -> u64 {
    let Some(dst) = user::user_bytes_mut(buf, count) else {
        return (-EINVAL) as u64;
    };
    crate::fd::read(pid, fd as usize, dst).map_or((-EPERM) as u64, |n| n as u64)
}

/// `mmap(addr, len, prot, flags, ...)` — anonymous private memory only (what a static binary's
/// allocator + thread stacks need). Bump-allocates from a per-process region.
fn sys_mmap(pid: u64, _addr: u64, len: u64, prot: u64) -> u64 {
    let len = (len + 0xFFF) & !0xFFF;
    if len == 0 || len > (1 << 32) {
        return (-EINVAL) as u64;
    }
    let start = x86_64::instructions::interrupts::without_interrupts(|| {
        let mut m = MMAP_NEXT.lock();
        let cur = *m.entry(pid).or_insert(MMAP_BASE);
        m.insert(pid, cur + len);
        cur
    });
    let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    if prot & 0x2 != 0 {
        flags |= PageTableFlags::WRITABLE; // PROT_WRITE
    }
    if prot & 0x4 == 0 {
        flags |= PageTableFlags::NO_EXECUTE; // not PROT_EXEC
    }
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
}

/// `brk(addr)` — grow/query the program break; maps new pages on growth.
fn sys_brk(pid: u64, addr: u64) -> u64 {
    let cur = x86_64::instructions::interrupts::without_interrupts(|| {
        *BRK.lock().get(&pid).unwrap_or(&0)
    });
    if addr == 0 || addr <= cur {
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
    x86_64::instructions::interrupts::without_interrupts(|| BRK.lock().insert(pid, addr));
    addr
}

/// `arch_prctl(code, addr)` — set the FS/GS base (musl uses FS for its thread pointer / TLS).
fn sys_arch_prctl(code: u64, addr: u64) -> u64 {
    match code {
        ARCH_SET_FS => {
            // SAFETY: writing the FS_BASE MSR sets this thread's %fs base for TLS.
            unsafe { x86_64::registers::model_specific::Msr::new(0xC000_0100).write(addr) };
            0
        }
        ARCH_SET_GS => {
            // The kernel owns GS (per-CPU); refuse so a Linux program can't clobber it.
            (-EPERM) as u64
        }
        _ => (-EINVAL) as u64,
    }
}

/// `ioctl(fd, request, ...)` — enough for isatty()/terminal probing to behave.
fn sys_ioctl(_fd: u64, _request: u64) -> u64 {
    // No real TTY yet (P4): report "not a tty" so line-buffered stdio still works.
    (-ENOSYS) as u64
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
    if user::rd_u16(elf, 16) != 3 || user::rd_u16(elf, 18) != 0x3E {
        return None; // must be ET_DYN (static-PIE) x86-64
    }
    let e_entry = user::rd_u64(elf, 24);
    let e_phoff = user::rd_u64(elf, 32);
    let e_phentsize = user::rd_u16(elf, 54) as u64;
    let e_phnum = user::rd_u16(elf, 56) as u64;

    // Load base inside L4[1], above native programs, below the stack.
    const BASE: u64 = 0x0000_0088_0000_0000;

    let mut brk_end = BASE;
    for i in 0..e_phnum {
        let ph = (e_phoff + i * e_phentsize) as usize;
        if ph + 56 > elf.len() || user::rd_u32(elf, ph) != 1 {
            continue; // PT_LOAD only
        }
        let pflags = user::rd_u32(elf, ph + 4);
        let offset = user::rd_u64(elf, ph + 8) as usize;
        let vaddr = BASE + user::rd_u64(elf, ph + 16);
        let filesz = user::rd_u64(elf, ph + 32) as usize;
        let memsz = user::rd_u64(elf, ph + 40);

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
        (3, BASE + e_phoff), // AT_PHDR
        (4, e_phentsize),    // AT_PHENT
        (5, e_phnum),        // AT_PHNUM
        (6, 0x1000),         // AT_PAGESZ
        (7, 0),              // AT_BASE (no interpreter)
        (9, BASE + e_entry), // AT_ENTRY
        (11, 0),             // AT_UID
        (12, 0),             // AT_EUID
        (16, 0),             // AT_HWCAP
    ];
    let rsp = user::build_linux_stack(mapper, phys_offset, stack_top, argv, envp, &auxv, path)?;

    Some((
        UserImage {
            entry: BASE + e_entry,
            stack_top: rsp,
        },
        brk_end,
    ))
}
