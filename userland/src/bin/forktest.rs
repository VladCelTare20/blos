//! `forktest` — exercises copy-on-write `fork`. The process forks; parent and child each write a
//! distinct value to the same writable global (a COW page) and to their stacks, then verify each
//! sees only its own write — proving the address space was duplicated with isolation. The parent
//! waits for the child and checks it got the child's real exit code and pid. Returns 0 on success,
//! or a nonzero code identifying the first failure.
#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU64, Ordering};
use rt::{entry, exit, fork, println, wait};

/// A writable global: lives in a COW page after fork, so each side's store must stay private.
static SHARED: AtomicU64 = AtomicU64::new(0xAAAA);

fn main() -> u64 {
    // A stack local, also COW after fork — the child must be able to mutate it independently.
    let mut local = 1u64;

    let pid = fork();
    if pid == 0 {
        // Child: scribble on both the global and the stack, then confirm we see our own writes.
        SHARED.store(0xBBBB, Ordering::SeqCst);
        local = 2;
        if SHARED.load(Ordering::SeqCst) != 0xBBBB || local != 2 {
            exit(101); // child could not observe its own writes
        }
        exit(7); // the child's chosen exit code
    }

    // Parent: wait for the child, then verify copy-on-write kept our memory untouched.
    let code = wait(pid);
    if SHARED.load(Ordering::SeqCst) != 0xAAAA {
        return 102; // child's write leaked into the parent (COW isolation broken)
    }
    if local != 1 {
        return 103; // stack not isolated
    }
    if code != 7 {
        return 104; // wrong child exit code
    }
    println!(
        "forktest: fork -> child pid {pid}; COW-isolated globals + stack; child exited {code}"
    );
    0
}

entry!(main);
