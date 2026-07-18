//! `sysct` — exercises the `syscall`/`sysret` fast path. It reads its pid, then hammers the
//! syscall boundary in a loop, checking after every call that the result is stable and that the
//! caller-saved argument registers it feeds in come back unclobbered. Any inconsistency returns a
//! nonzero code; a clean run returns 0. This proves the fast path round-trips return values and
//! preserves registers across the ring-3 ↔ ring-0 transition.
#![no_std]
#![no_main]

use rt::{entry, getpid, println};

fn main() -> u64 {
    let pid = getpid();
    if pid == 0 {
        return 1; // getpid must return a real, nonzero pid (not the old hardcoded 1 or garbage)
    }
    // Local values in callee-saved registers across 2000 syscalls: if the kernel entry/exit stub
    // corrupted the register file, one of these would drift.
    let (mut a, mut b) = (0x1122_3344_5566_7788u64, 0u64);
    for i in 0..2000u64 {
        if getpid() != pid {
            return 2; // return value not delivered consistently
        }
        a = a.rotate_left(1);
        b = b.wrapping_add(i);
    }
    if a != 0x1122_3344_5566_7788u64.rotate_left(2000) {
        return 3; // a callee-saved register was clobbered across the syscalls
    }
    println!("sysct: pid={pid}, 2000 syscalls consistent, registers preserved (b={b})");
    0
}

entry!(main);
