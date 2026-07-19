//! `/bin/fuzz` — a syscall fuzzer and kernel-robustness self-test.
//!
//! It throws deliberately malformed inputs at the kernel's syscall interface and proves the kernel
//! shrugs every one off instead of crashing:
//!
//!   1. **Bad pointers** — every buffer-taking syscall is called with pointers into *unmapped*
//!      user memory, pointers *outside* the user window, and absurd lengths. A syscall runs in the
//!      kernel (CPL 0), so a naive dereference of such a pointer would fault with the page-fault
//!      `USER_MODE` bit clear and panic the *kernel*, not the process. Every call here must instead
//!      return an error.
//!   2. **Garbage handles** — scalar syscalls (`close`/`lseek`/`dup`/`dup2`/`tcp_close`) are hit
//!      with random fd/handle values, exercising the fd- and socket-table bounds checks.
//!   3. **Unknown numbers** — syscall numbers above the implemented range must return `ENOSYS`.
//!
//! Reaching the end *is* the proof: if the kernel mishandled any input it would have panicked long
//! before. As a final check that the process is still correctly served, it calls a real syscall
//! (`getpid`) and writes an `ok:<pid>` marker the test harness polls for.
#![no_std]
#![no_main]

use rt::{
    entry, getpid, raw_syscall, write_file, SYS_CHDIR, SYS_CLOSE, SYS_DUP, SYS_DUP2, SYS_ENVLIST,
    SYS_GETCWD, SYS_GETENV, SYS_LISTDIR, SYS_LSEEK, SYS_MKDIR, SYS_OPEN, SYS_READFILE, SYS_RENAME,
    SYS_SETENV, SYS_SHA256, SYS_STAT, SYS_TCP_CLOSE, SYS_UNLINK, SYS_WRITE, SYS_WRITEFILE,
};

/// Emit a progress note on stderr (fd 2 → console/serial), so a hang is locatable in the log.
fn note(s: &str) {
    // SAFETY: `s` is a &str literal in mapped read-only memory; a plain write to fd 2.
    unsafe {
        raw_syscall(SYS_WRITE, 2, s.as_ptr() as u64, s.len() as u64, 0);
    }
}

/// A cheap deterministic PRNG (xorshift64) — reproducible, so a failure is reproducible.
fn xorshift(mut x: u64) -> u64 {
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x
}

fn main() -> u64 {
    // Pointer values the kernel must never dereference. Each is either unmapped inside the user
    // window or entirely outside it — and none collide with this program's own code or stack
    // (~0x80_1000_0000 and ~0xF0_0000_0000), so a syscall can never accidentally touch our memory.
    const POISON: [u64; 6] = [
        0x0000_00C0_0000_0000, // inside the user window but unmapped
        0x0000_0000_0000_1000, // below the user window (kernel-low)
        0x0000_0200_0000_0000, // above the user window
        0,                     // null
        0x0000_DEAD_BEEF_0000, // wild, out of range
        u64::MAX,              // saturated (would overflow ptr+len)
    ];
    const LENS: [u64; 4] = [16, 4096, 1 << 20, 1 << 30];

    // --- Part 1: every buffer-taking syscall must reject a bad pointer, not fault ring 0. ---
    for &p in &POISON {
        for &len in &LENS {
            // SAFETY: this is the point — hand the kernel pointers it must refuse to dereference.
            // Whatever it does, it must not crash; we discard every result.
            unsafe {
                raw_syscall(SYS_WRITE, 1, p, len, 0); // write(stdout, bad buffer)
                raw_syscall(SYS_WRITEFILE, p, len, p, len); // bad path and data
                raw_syscall(SYS_READFILE, p, len, p, len); // fills a bad buffer
                raw_syscall(SYS_OPEN, p, len, 0, 0);
                raw_syscall(SYS_MKDIR, p, len, 0, 0);
                raw_syscall(SYS_UNLINK, p, len, 0, 0);
                raw_syscall(SYS_CHDIR, p, len, 0, 0);
                raw_syscall(SYS_STAT, p, len, p, 0); // bad path, then bad stat buffer
                raw_syscall(SYS_RENAME, p, len, p, len);
                raw_syscall(SYS_SHA256, p, len, p, 0); // bad input, then bad digest buffer
                raw_syscall(SYS_SETENV, p, len, p, len);
                raw_syscall(SYS_GETENV, p, len, p, len);
                raw_syscall(SYS_LISTDIR, p, len, p, len);
                raw_syscall(SYS_GETCWD, p, len, 0, 0); // fills a bad buffer
                raw_syscall(SYS_ENVLIST, p, len, 0, 0); // fills a bad buffer
            }
        }
    }

    note("fuzz: part 1 done\n");
    // --- Part 2: scalar syscalls with garbage fd/handle values must return errors, not corrupt
    // the fd/socket tables. These are non-blocking table lookups. ---
    let mut rng = 0x1234_5678_9abc_def0u64;
    for _ in 0..1000 {
        rng = xorshift(rng);
        let g = rng;
        // SAFETY: pure scalar arguments; a bad fd/handle is a lookup miss, never a crash.
        unsafe {
            raw_syscall(SYS_CLOSE, g, 0, 0, 0);
            raw_syscall(SYS_LSEEK, g, g >> 3, g & 3, 0);
            raw_syscall(SYS_DUP, g, 0, 0, 0);
            raw_syscall(SYS_DUP2, g, g >> 5, 0, 0);
            raw_syscall(SYS_TCP_CLOSE, g, 0, 0, 0);
        }
    }

    note("fuzz: part 2 done\n");
    // --- Part 3: unimplemented syscall numbers must return ENOSYS, never crash. Start *above* the
    // highest implemented syscall (SYS_SECCOMP = 45); never fuzz seccomp itself — installing a
    // random, irreversible filter would sandbox (and then kill) this very process. ---
    for _ in 0..1000 {
        rng = xorshift(rng);
        let nr = 46 + (rng % 300);
        // SAFETY: an unknown number hits the dispatch's default arm; arguments are ignored.
        unsafe {
            raw_syscall(nr, rng, rng >> 11, rng >> 23, rng >> 37);
        }
    }
    note("fuzz: part 3 done\n");

    // --- Part 4: still alive and correctly served? Prove it, then drop a marker for the harness. ---
    let pid = getpid();
    if pid == 0 {
        return 1; // a real syscall no longer returns a sane value
    }
    let mut buf = [0u8; 24];
    let mut n = 0;
    for &b in b"ok:" {
        buf[n] = b;
        n += 1;
    }
    n += write_dec(pid, &mut buf[n..]);
    if write_file("/tmp/fuzz_ok", &buf[..n]) == u64::MAX {
        return 2; // could not write the survival marker
    }
    0
}

/// Write `v` as decimal into `out`, returning the byte count.
fn write_dec(v: u64, out: &mut [u8]) -> usize {
    if v == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 20];
    let mut i = 0;
    let mut x = v;
    while x > 0 {
        tmp[i] = b'0' + (x % 10) as u8;
        x /= 10;
        i += 1;
    }
    for j in 0..i {
        out[j] = tmp[i - 1 - j];
    }
    i
}

entry!(main);
