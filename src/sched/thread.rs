//! Preemptible kernel threads.
//!
//! A [`Thread`] owns a stack and a saved `rsp`. [`switch`] swaps callee-saved registers +
//! `rsp` between two contexts — the classic cooperative context switch. [`yield_now`]
//! round-robins between the initial context and all spawned threads; Stage 4.2 drives the
//! same switch from the LAPIC timer to preempt non-yielding threads.

use crate::apic;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

const THREAD_STACK_SIZE: usize = 32 * 1024;

/// A kernel thread: its own stack plus the saved stack pointer to resume at.
pub struct Thread {
    _stack: Box<[u8]>,
    rsp: u64,
}

impl Thread {
    /// Create a thread whose first run enters `entry` on a fresh stack, with interrupts
    /// enabled (so it is itself preemptible).
    pub fn new(entry: extern "C" fn() -> !) -> Thread {
        const RFLAGS_IF: u64 = 0x202; // reserved bit 1 + IF (bit 9)
        let stack = vec![0u8; THREAD_STACK_SIZE].into_boxed_slice();
        let top = (stack.as_ptr() as u64 + THREAD_STACK_SIZE as u64) & !0xF;
        // Initial frame consumed by the first `switch` into this thread (pop order):
        // 6 zeroed callee-saved slots, then RFLAGS (popfq), then `entry` (the `ret` target).
        // SAFETY: both writes land within the freshly allocated, aligned stack.
        unsafe {
            ((top - 8) as *mut u64).write(entry as *const () as u64);
            ((top - 16) as *mut u64).write(RFLAGS_IF);
        }
        Thread {
            _stack: stack,
            rsp: top - 16 - 6 * 8,
        }
    }
}

core::arch::global_asm!(
    ".global blos_context_switch",
    "blos_context_switch:", // rdi = *mut u64 (save prev rsp), rsi = next rsp
    "  pushfq",             // save RFLAGS (incl. the interrupt-enable flag) with the context
    "  push rbx",
    "  push rbp",
    "  push r12",
    "  push r13",
    "  push r14",
    "  push r15",
    "  mov [rdi], rsp",
    "  mov rsp, rsi",
    "  pop r15",
    "  pop r14",
    "  pop r13",
    "  pop r12",
    "  pop rbp",
    "  pop rbx",
    "  popfq", // restore the resumed context's RFLAGS (so its IF travels with it)
    "  ret",
);

extern "C" {
    fn blos_context_switch(save_prev_rsp: *mut u64, next_rsp: u64);
}

/// Save the current context's `rsp` into `*prev` and resume `next`.
///
/// # Safety
/// `prev` must point at a live save slot and `next` must be a valid saved `rsp` produced
/// by a prior switch or [`Thread::new`].
pub unsafe fn switch(prev: *mut u64, next: u64) {
    blos_context_switch(prev, next);
}

struct Contexts {
    /// Saved `rsp` per context; index 0 is the bootstrap/initial context.
    rsps: Vec<u64>,
    current: usize,
}

const MAX_APIC: usize = 256;

/// Per-core thread scheduler state, indexed by APIC ID — each core mutates only its own
/// entry, so timer-driven preemption is sound even across cores (no shared `current`/stacks).
static CONTEXTS: [Mutex<Option<Contexts>>; MAX_APIC] = [const { Mutex::new(None) }; MAX_APIC];

/// This core's thread scheduler slot.
fn this_ctx() -> &'static Mutex<Option<Contexts>> {
    &CONTEXTS[apic::local::id() as usize]
}

/// Install a cooperative round-robin over the initial context plus `entries`, for the
/// calling core.
pub fn init(entries: &[extern "C" fn() -> !]) {
    let mut rsps = vec![0u64]; // slot 0: the initial context (filled on first switch)
    for &entry in entries {
        let thread = Thread::new(entry);
        rsps.push(thread.rsp);
        core::mem::forget(thread); // leak the stack so it outlives the thread scheduler
    }
    *this_ctx().lock() = Some(Contexts { rsps, current: 0 });
}

/// Whether timer-driven preemption is active on this core.
static PREEMPT_ENABLED: AtomicBool = AtomicBool::new(false);

/// Turn on timer-driven preemption (after [`init`]).
pub fn enable_preemption() {
    PREEMPT_ENABLED.store(true, Ordering::SeqCst);
}

/// Called from the LAPIC timer handler: if preemption is on, reschedule.
pub fn on_timer_tick() {
    if PREEMPT_ENABLED.load(Ordering::Relaxed) {
        yield_now();
    }
}

/// Yield to the next context in the round-robin. Interrupt-safe: the CONTEXTS access and
/// the switch run with interrupts disabled, and the switch itself carries each context's
/// interrupt-enable flag (via `pushfq`/`popfq`), so the resumed context runs with its own
/// IF — a freshly created thread starts preemptible.
pub fn yield_now() {
    use x86_64::instructions::interrupts;

    let was_enabled = interrupts::are_enabled();
    interrupts::disable();

    let choice = {
        let mut guard = this_ctx().lock();
        match guard.as_mut() {
            Some(ctx) if ctx.rsps.len() >= 2 => {
                let cur = ctx.current;
                let nxt = (cur + 1) % ctx.rsps.len();
                ctx.current = nxt;
                Some((&mut ctx.rsps[cur] as *mut u64, ctx.rsps[nxt]))
            }
            _ => None,
        }
    };

    if let Some((prev, next)) = choice {
        // SAFETY: single switcher per core; `prev` points into the static Contexts (stable
        // after init) and `next` is a valid saved rsp. The switch restores `next`'s RFLAGS.
        unsafe { switch(prev, next) };
    }

    if was_enabled {
        interrupts::enable();
    }
}

#[cfg(test)]
mod tests {
    use super::{init, yield_now};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static A_RUNS: AtomicUsize = AtomicUsize::new(0);
    static B_RUNS: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn thread_a() -> ! {
        loop {
            A_RUNS.fetch_add(1, Ordering::SeqCst);
            yield_now();
        }
    }
    extern "C" fn thread_b() -> ! {
        loop {
            B_RUNS.fetch_add(1, Ordering::SeqCst);
            yield_now();
        }
    }

    #[test_case]
    fn two_threads_context_switch_cooperatively() {
        init(&[thread_a, thread_b]);
        // Each yield rotates initial -> A -> B -> initial, so both threads must advance.
        for _ in 0..1000 {
            yield_now();
        }
        let a = A_RUNS.load(Ordering::SeqCst);
        let b = B_RUNS.load(Ordering::SeqCst);
        assert!(a > 100, "thread A ran only {a} times");
        assert!(b > 100, "thread B ran only {b} times");
    }
}
