//! `/bin/sectest` — exercises the syscall filter (`seccomp`).
//!
//! Two scenarios prove both halves of the guarantee:
//!
//!   1. **Denial kills.** A forked child locks itself down to `{exit, write}` and then calls a
//!      forbidden syscall (`getpid`). The kernel must terminate it — the child never reaches its own
//!      `exit`, so the parent's `wait` sees the kernel's `SECCOMP_EXIT_CODE`, not the child's code.
//!   2. **Allowed syscalls still work, and a filter is immutable.** The parent restricts itself to a
//!      set that includes `writefile`/`getpid`/`seccomp`, then: a *second* `seccomp` is refused (a
//!      filter can only be installed once, never widened), and `getpid` + `writefile` still succeed.
//!
//! The outcome code is written to `/tmp/sec_result` (`0` = every check passed) for the harness. The
//! marker write itself is a `writefile` — permitted by scenario 2's mask — so it lands even while
//! this process is sandboxed.
#![no_std]
#![no_main]

use rt::{
    entry, fork, getpid, seccomp, wait, write_file, SECCOMP_EXIT_CODE, SYS_EXIT, SYS_GETPID,
    SYS_SECCOMP, SYS_WRITE, SYS_WRITEFILE,
};

/// Do the two scenarios; return 0 on full success or a small nonzero code identifying the failure.
fn run() -> u64 {
    // --- Scenario 1: a forbidden syscall must kill the caller. ---
    let child = fork();
    if child == 0 {
        // Restrict to exit + write only, then deliberately call a now-forbidden syscall.
        if !seccomp((1 << SYS_EXIT) | (1 << SYS_WRITE)) {
            rt::exit(200); // filter install failed
        }
        let _ = getpid(); // forbidden ⇒ the kernel terminates us here
        rt::exit(201); // reached only if the filter failed to block getpid
    }
    let code = wait(child);
    if code != SECCOMP_EXIT_CODE {
        return 1; // denial not enforced, or the wrong kill code was recorded
    }

    // --- Scenario 2: allowed syscalls keep working; the filter cannot be re-installed. ---
    let allow = (1 << SYS_EXIT)
        | (1 << SYS_WRITE)
        | (1 << SYS_WRITEFILE)
        | (1 << SYS_GETPID)
        | (1 << SYS_SECCOMP);
    if !seccomp(allow) {
        return 2; // first install should succeed
    }
    // SYS_SECCOMP is permitted, so this call runs — but installing a second filter must be refused.
    if seccomp(u64::MAX) {
        return 3; // a filter must be immutable once installed
    }
    if getpid() == 0 {
        return 4; // a permitted syscall must still return a sane value
    }
    0
}

fn main() -> u64 {
    let r = run();
    // Record the outcome. `writefile` is permitted in every path that installed a filter, so this
    // marker always lands; the harness reads it and asserts "0".
    let mut buf = [0u8; 8];
    let n = fmt_u64(r, &mut buf);
    let _ = write_file("/tmp/sec_result", &buf[..n]);
    r
}

/// Format `v` as decimal into `out`, returning the byte count.
fn fmt_u64(v: u64, out: &mut [u8]) -> usize {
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
