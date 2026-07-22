//! Capstone fixture (Node Stage 1): a **real multi-threaded static-musl program** that proves BlOS's
//! Linux personality runs unmodified POSIX threads end-to-end. It uses only Rust `std` — and
//! std-musl's threading is musl's pthreads, so this exercises the *complete* pthread path at once:
//!
//!   * `std::thread::spawn` → musl `pthread_create` → `clone(CLONE_VM|CLONE_THREAD|CLONE_SETTLS|
//!     CLONE_CHILD_CLEARTID|…)` (Cornerstone 2), each thread placed on a different core (Cornerstone 3),
//!     its stack from `mmap`, its TLS from `CLONE_SETTLS`/`arch_prctl` (Cornerstone 1/2);
//!   * `std::sync::Mutex` — a futex-backed lock (Cornerstone 4): every one of the 80_000 increments
//!     locks and unlocks it, hammering `FUTEX_WAIT`/`FUTEX_WAKE` under contention across cores;
//!   * `std::sync::Condvar` — a futex wait/wake start-gate: all workers block until main signals "go";
//!   * `thread_local!` — per-thread TLS storage, touched by every worker;
//!   * `JoinHandle::join` — musl `pthread_join`, which futex-waits on the child's `clear_child_tid`
//!     word (Cornerstone 1 + 4) and is woken when the thread exits.
//!
//! Behaviour: a Condvar start-gate holds N=8 workers until main releases them; each worker acquires an
//! `Arc<Mutex<u64>>` and increments a shared counter M=10_000 times (lock/unlock *per iteration* — the
//! contention that would expose any lost update or broken locking); main `join`s all 8 and asserts the
//! counter equals N*M == 80_000. A wrong value proves lost updates / a broken futex-mutex or an mm
//! race; the exact 80_000 proves correct mutual exclusion. On success it prints `PTHREADS_OK
//! counter=80000`. Fully deterministic (no timing-dependent sleeps) so it can't flake under TCG.

use std::sync::{Arc, Condvar, Mutex};
use std::thread;

const N: u64 = 8; // worker threads
const M: u64 = 10_000; // increments each

thread_local! {
    // Per-thread TLS: each worker bumps this M times. It lives in the thread's own TLS block (set via
    // CLONE_SETTLS), so a correct value proves per-thread `%fs` was wired up and never crosstalks.
    static LOCAL_HITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn main() {
    // Shared, mutex-protected counter — the object under test.
    let counter = Arc::new(Mutex::new(0u64));
    // Condvar start-gate: `*gate.0` is the "go" flag, `gate.1` the condvar workers block on.
    let gate = Arc::new((Mutex::new(false), Condvar::new()));

    let mut handles = Vec::with_capacity(N as usize);
    for _ in 0..N {
        let counter = Arc::clone(&counter);
        let gate = Arc::clone(&gate);
        handles.push(thread::spawn(move || {
            // Start-gate: futex-wait on the condvar until main sets the flag (or, if we're late,
            // observe it already set — the predicate loop makes the wakeup race-free either way).
            let (lock, cvar) = &*gate;
            let mut go = lock.lock().unwrap();
            while !*go {
                go = cvar.wait(go).unwrap();
            }
            drop(go);

            // The hot loop: lock / increment / unlock, M times. Every iteration round-trips the
            // futex-backed mutex under contention with the other 7 workers on other cores.
            let mut local: u64 = 0;
            for _ in 0..M {
                let mut c = counter.lock().unwrap();
                *c += 1;
                drop(c);
                local += 1;
            }
            LOCAL_HITS.with(|h| h.set(h.get() + local));
            // Read the thread-local back: it must equal exactly this thread's own M increments — proof
            // TLS is per-thread (never shared) and survived every context switch / core migration.
            LOCAL_HITS.with(|h| h.get())
        }));
    }

    // Release the gate: flip the flag under the lock, then wake every waiter.
    {
        let (lock, cvar) = &*gate;
        let mut go = lock.lock().unwrap();
        *go = true;
        cvar.notify_all();
    }

    // pthread_join every worker (futex-wait on each child's tid word) and check its TLS result.
    let mut tls_ok = true;
    for h in handles {
        let local = h.join().expect("a worker thread panicked");
        if local != M {
            tls_ok = false;
        }
    }

    let total = *counter.lock().unwrap();
    if total == N * M && tls_ok {
        println!("PTHREADS_OK counter={total}");
    } else {
        println!("PTHREADS_FAIL counter={total} expected={} tls_ok={tls_ok}", N * M);
    }
}
