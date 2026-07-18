//! Preemptible kernel threads, one scheduler per core.
//!
//! Each core round-robins a set of threads, preempted by the LAPIC timer. The async
//! work-stealing executor runs as thread 0 (the boot context); [`spawn`] adds CPU-bound
//! threads that the timer time-slices against it — so a compute thread that never yields
//! is still fairly scheduled while the async runtime keeps making progress.
//!
//! The context switch saves/restores callee-saved registers **and RFLAGS**, so each
//! thread's interrupt-enable flag travels with it (a preempted thread resumes with
//! interrupts on; a fresh thread starts preemptible). Scheduler state is per-APIC-ID, so
//! cores never touch each other's threads.

use crate::apic;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

const THREAD_STACK_SIZE: usize = 64 * 1024;
const MAX_APIC: usize = 256;
const RFLAGS_IF: u64 = 0x202; // reserved bit 1 + IF (bit 9)

core::arch::global_asm!(
    ".global blos_context_switch",
    "blos_context_switch:", // rdi = *mut u64 (save prev rsp), rsi = next rsp
    "  pushfq",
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
    "  popfq",
    "  ret",
);

extern "C" {
    fn blos_context_switch(save_prev_rsp: *mut u64, next_rsp: u64);
}

/// Save the current context's `rsp` into `*prev` and resume `next`.
///
/// # Safety
/// `prev` must point at a live save slot and `next` a valid saved `rsp`.
unsafe fn switch(prev: *mut u64, next: u64) {
    blos_context_switch(prev, next);
}

/// Build a fresh thread stack that enters `entry` (interrupts enabled). Returns the initial
/// `rsp` and the owning stack allocation.
fn new_stack(entry: extern "C" fn() -> !) -> (u64, Box<[u8]>) {
    let stack = vec![0u8; THREAD_STACK_SIZE].into_boxed_slice();
    let top = (stack.as_ptr() as u64 + THREAD_STACK_SIZE as u64) & !0xF;
    // Frame the first switch pops (in order): 6 zeroed callee-saved, RFLAGS, then `entry`.
    // SAFETY: both writes land inside the freshly allocated, aligned stack.
    unsafe {
        ((top - 8) as *mut u64).write(entry as *const () as u64);
        ((top - 16) as *mut u64).write(RFLAGS_IF);
    }
    (top - 16 - 6 * 8, stack)
}

/// One schedulable context. Slot 0 is the boot context (no owned stack).
struct Slot {
    rsp: u64,
    _stack: Option<Box<[u8]>>,
    finished: bool,
}

struct Scheduler {
    /// Push-only (finished slots become tombstones) so indices — and `current` — stay stable.
    slots: Vec<Slot>,
    current: usize,
}

static SCHED: [Mutex<Option<Scheduler>>; MAX_APIC] = [const { Mutex::new(None) }; MAX_APIC];
static PREEMPT_ENABLED: AtomicBool = AtomicBool::new(false);

fn this_sched() -> &'static Mutex<Option<Scheduler>> {
    &SCHED[apic::local::id() as usize]
}

/// Register the calling context as this core's thread 0 (the async executor). Call once
/// per core before spawning threads or enabling preemption.
pub fn init_current() {
    *this_sched().lock() = Some(Scheduler {
        slots: vec![Slot {
            rsp: 0,
            _stack: None,
            finished: false,
        }],
        current: 0,
    });
}

/// Turn on timer-driven preemption (global; cores with no scheduler yet are unaffected).
pub fn enable_preemption() {
    PREEMPT_ENABLED.store(true, Ordering::SeqCst);
}

/// Spawn a preemptible thread on the calling core.
pub fn spawn(entry: extern "C" fn() -> !) {
    let (rsp, stack) = new_stack(entry);
    let mut guard = this_sched().lock();
    if let Some(s) = guard.as_mut() {
        s.slots.push(Slot {
            rsp,
            _stack: Some(stack),
            finished: false,
        });
    }
}

/// Spawn a preemptible thread on the core with APIC ID `apic_id` (to spread compute work
/// across cores). The target core picks it up on its next timer tick / idle check.
pub fn spawn_on(apic_id: u8, entry: extern "C" fn() -> !) {
    let (rsp, stack) = new_stack(entry);
    let mut guard = SCHED[apic_id as usize].lock();
    if let Some(s) = guard.as_mut() {
        s.slots.push(Slot {
            rsp,
            _stack: Some(stack),
            finished: false,
        });
    }
}

/// Whether this core has a runnable thread other than the current one — the async idle
/// loop uses this to decide whether to yield to a compute thread or park.
pub fn has_other_ready() -> bool {
    let guard = this_sched().lock();
    guard.as_ref().is_some_and(|s| {
        s.slots
            .iter()
            .enumerate()
            .any(|(i, slot)| i != s.current && !slot.finished)
    })
}

/// Called from the LAPIC timer handler: if preemption is on, reschedule.
pub fn on_timer_tick() {
    if PREEMPT_ENABLED.load(Ordering::Relaxed) {
        yield_now();
    }
}

/// Switch to the next runnable thread on this core (round-robin), if any. Interrupt-safe;
/// the switch carries each context's IF.
pub fn yield_now() {
    use x86_64::instructions::interrupts;

    let was_enabled = interrupts::are_enabled();
    interrupts::disable();

    let choice = {
        let mut guard = this_sched().lock();
        match guard.as_mut() {
            Some(s) => {
                let n = s.slots.len();
                let cur = s.current;
                let mut nxt = (cur + 1) % n;
                while nxt != cur && s.slots[nxt].finished {
                    nxt = (nxt + 1) % n;
                }
                // Reclaim finished threads' stacks (never the current or next one).
                for i in 0..n {
                    if i != cur && i != nxt && s.slots[i].finished {
                        s.slots[i]._stack = None;
                    }
                }
                if nxt == cur {
                    None
                } else {
                    s.current = nxt;
                    Some((&mut s.slots[cur].rsp as *mut u64, s.slots[nxt].rsp))
                }
            }
            None => None,
        }
    };

    if let Some((prev, next)) = choice {
        // SAFETY: `prev` is written before we run `next` (so before any realloc from a
        // spawn on the resumed thread); slots are push-only so `cur`/`next` stay valid.
        unsafe { switch(prev, next) };
    }

    if was_enabled {
        interrupts::enable();
    }
}

/// Terminate the current thread. Never returns.
pub fn exit() -> ! {
    {
        let mut guard = this_sched().lock();
        if let Some(s) = guard.as_mut() {
            s.slots[s.current].finished = true;
        }
    }
    yield_now(); // switch to another runnable thread (thread 0 is never finished)
    crate::hlt_loop(); // fallback: nothing else to run
}

#[cfg(test)]
mod tests {
    use super::{has_other_ready, init_current, spawn, yield_now};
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
    fn threads_switch_cooperatively() {
        init_current();
        assert!(!has_other_ready());
        spawn(thread_a);
        spawn(thread_b);
        assert!(has_other_ready());
        // Each yield rotates boot -> A -> B -> boot, so both threads must advance.
        for _ in 0..1000 {
            yield_now();
        }
        assert!(A_RUNS.load(Ordering::SeqCst) > 100);
        assert!(B_RUNS.load(Ordering::SeqCst) > 100);
    }
}
