//! `forktest` — exercises copy-on-write `fork` from every angle.
//!
//! 1. Isolation: after a fork, child and parent each write a distinct value to the *same* writable
//!    global and to their stacks; each must see only its own write (the address space was
//!    duplicated). This covers **both** sides of COW — the child writes, and the parent writes a
//!    *different* global, so the parent's own pages copy-on-write too.
//! 2. Result plumbing: the parent `wait`s and gets the child's real exit code.
//! 3. Refcount stress: fork/write/exit/wait in a loop, so pages are shared and released many times
//!    over — a leak or double-free in the refcount table would surface as a wrong value or a crash.
//!
//! Returns 0 on success, or a nonzero code identifying the first failure.
#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU64, Ordering};
use rt::{entry, exit, fork, println, wait};

/// Writable globals — COW pages after fork. The child writes CHILD_G; the parent writes PARENT_G.
static CHILD_G: AtomicU64 = AtomicU64::new(0xAAAA);
static PARENT_G: AtomicU64 = AtomicU64::new(0xCCCC);
static ROUND: AtomicU64 = AtomicU64::new(0);

fn main() -> u64 {
    // --- Scenario 1: one fork, both sides write, verify isolation both ways. ---
    let mut local = 1u64;
    let pid = fork();
    if pid == 0 {
        // Child: write the child global + a stack local, and confirm we see our own writes and
        // *not* any parent write to PARENT_G (still its fork-time value).
        CHILD_G.store(0xBBBB, Ordering::SeqCst);
        local = 2;
        if CHILD_G.load(Ordering::SeqCst) != 0xBBBB || local != 2 {
            exit(101); // child could not observe its own writes
        }
        if PARENT_G.load(Ordering::SeqCst) != 0xCCCC {
            exit(105); // parent's page state leaked into the child
        }
        exit(7); // the child's chosen exit code
    }
    // Parent: write our *own* global (this page must copy-on-write for us too), then collect.
    PARENT_G.store(0xDDDD, Ordering::SeqCst);
    let code = wait(pid);
    if CHILD_G.load(Ordering::SeqCst) != 0xAAAA {
        return 102; // child's write leaked into the parent (COW isolation broken)
    }
    if PARENT_G.load(Ordering::SeqCst) != 0xDDDD {
        return 106; // parent's own write did not take (parent-side COW broken)
    }
    if local != 1 {
        return 103; // stack not isolated
    }
    if code != 7 {
        return 104; // wrong child exit code
    }

    // --- Scenario 2: repeated fork/write/exit/wait, stressing the frame refcounts. ---
    for r in 1..=8u64 {
        let p = fork();
        if p == 0 {
            // Each child stamps the shared global with its round number and exits with it (mod 200).
            ROUND.store(r, Ordering::SeqCst);
            if ROUND.load(Ordering::SeqCst) != r {
                exit(200);
            }
            exit(r);
        }
        let c = wait(p);
        if c != r {
            return 110 + r; // wrong child exit code in round r
        }
        // The child's store to ROUND must not have leaked back to us.
        if ROUND.load(Ordering::SeqCst) != 0 {
            return 130 + r; // COW isolation broke under repetition
        }
    }

    println!("forktest: COW-isolated globals + stack both ways, 8 fork rounds, all exit codes ok");
    0
}

entry!(main);
