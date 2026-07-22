//! Cornerstone 6 fixture (Node Stage 1): a **real multi-threaded static-musl program** that proves
//! each thread's FPU/SSE state (XMM registers + MXCSR) survives preemption and context switches.
//!
//! T5 turned userspace SSE on across every core, but the context switch saved only GP registers +
//! RFLAGS — never XMM/MXCSR. With SSE live and threads time-slicing a core, a thread holding a live
//! floating-point value in an XMM register across a timer preemption had it silently clobbered by the
//! sibling that ran next (the soft-float kernel and the `x86-interrupt` timer handler save no XMM).
//! This fixture forces exactly that window and detects the corruption.
//!
//! Each of `K = 8` worker threads (deliberately more than QEMU's 4 cores, so several workers share a
//! core and preempt one another) seeds four `f64` accumulators to DISTINCT per-thread values and then
//! runs a long loop that keeps all four live in XMM registers while summing an exact per-thread
//! increment into each. The increments are small positive integers, so every partial sum is an exact
//! `f64` integer (< 2^53) and the final result is deterministic and comparable for **exact equality**.
//! The loop trip count comes through `black_box` (so the compiler cannot fold the sum to a closed
//! form and must actually iterate with the accumulators resident in XMM), and an opaque `black_box(())`
//! barrier per iteration keeps the loop running the full count. If a sibling thread clobbers any of
//! the four live XMM values across a preemption, that accumulator diverges and `got != want`.
//!
//! Prints `FPU_OK` when every worker's result matches its known-correct value, or
//! `FPU_FAIL <thread> <got> <want>` on the first mismatch (a clobbered XMM across a switch). Fully
//! deterministic — no timing-dependent sleeps — so it can't flake under TCG.

use std::hint::black_box;
use std::thread;

const K: u64 = 8; // worker threads (> 4 QEMU cores ⇒ oversubscription: siblings share a core)
const ITERS: u64 = 20_000_000; // long FP loop ⇒ many preemption windows with values live in XMM

/// The per-thread integer increments (small exact positive integers, distinct per seed). Kept as a
/// pure-integer function so the known-correct reference [`want`] never depends on the floating-point
/// path under test.
fn incs(seed: u64) -> (u64, u64, u64, u64) {
    (seed + 1, seed + 1 + K, seed + 1 + 2 * K, seed + 1 + 3 * K)
}

/// The known-correct result for `seed`, computed in **pure integer arithmetic** (no XMM): summing an
/// exact increment `inc` into an accumulator `n` times yields `n * inc`, so the four accumulators sum
/// to `n * (inc_a + inc_b + inc_c + inc_d)`. Corruption-independent — the reference to check `got`.
fn want(seed: u64) -> u64 {
    let (ia, ib, ic, id) = incs(seed);
    ITERS * (ia + ib + ic + id)
}

/// One worker: keep four distinct `f64` accumulators live in XMM across a long loop and return the
/// summed result `got`. It equals [`want`]`(seed)` iff no XMM value was clobbered across any switch.
fn worker(seed: u64) -> u64 {
    // Runtime trip count: routing it through `black_box` denies the optimizer the closed form
    // `a = n * inc`, so the loop genuinely runs with the accumulators resident in registers.
    let n = black_box(ITERS);
    let (ia, ib, ic, id) = incs(seed);
    // Distinct per-thread increments (small exact integers) so each thread uses its OWN XMM values
    // and a sibling's clobber is a detectable, gross mismatch. `black_box` keeps them opaque runtime
    // values (register-resident, not constant-folded into the accumulation).
    let inc_a = black_box(ia as f64);
    let inc_b = black_box(ib as f64);
    let inc_c = black_box(ic as f64);
    let inc_d = black_box(id as f64);
    let (mut a, mut b, mut c, mut d) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    for _ in 0..n {
        a += inc_a;
        b += inc_b;
        c += inc_c;
        d += inc_d;
        // Opaque barrier: forces the loop to run all `n` iterations (no strength-reduction) while
        // a/b/c/d stay in XMM — it does NOT round-trip them through memory (that would "launder" a
        // clobbered register back to a safe stack copy and hide the very bug under test).
        black_box(());
    }
    // Every partial sum is an exact f64 integer < 2^53, so the cast back to u64 is exact.
    (a + b + c + d) as u64
}

fn main() {
    let mut handles = Vec::with_capacity(K as usize);
    for seed in 0..K {
        handles.push(thread::spawn(move || worker(seed)));
    }
    for (seed, h) in handles.into_iter().enumerate() {
        let got = h.join().expect("a worker thread panicked");
        let want = want(seed as u64);
        if got != want {
            // A clobbered XMM value across a context switch — the exact corruption this test hunts.
            println!("FPU_FAIL {seed} {got} {want}");
            return;
        }
    }
    println!("FPU_OK");
}
