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
//!
//! **Locking invariant:** a core's `SCHED` mutex is taken from both thread context and the
//! timer IRQ (`on_timer_tick` → `yield_now`). Because it is a non-reentrant spinlock, every
//! non-IRQ acquisition of the *calling core's* SCHED must hold interrupts off for the whole
//! critical section — otherwise a tick landing mid-section re-enters `yield_now` and
//! self-deadlocks the core. `yield_now` disables interrupts itself; the others use
//! `without_interrupts`.

use crate::apic;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts;

const THREAD_STACK_SIZE: usize = 64 * 1024;
const MAX_APIC: usize = 256;
const RFLAGS_IF: u64 = 0x202; // reserved bit 1 + IF (bit 9)

/// Per-core preemption-disable depth (nestable). While non-zero the timer keeps ticking but
/// does not context-switch this core — the basis for non-preemptible RCU read sections and
/// other short critical regions that must run to completion on one core.
static PREEMPT_DEPTH: [AtomicU32; MAX_APIC] = [const { AtomicU32::new(0) }; MAX_APIC];

/// Disable preemption on the calling core (nestable). Pair with [`preempt_enable`].
pub fn preempt_disable() {
    PREEMPT_DEPTH[apic::local::id() as usize].fetch_add(1, Ordering::SeqCst);
}

/// Re-enable preemption on the calling core (undo one [`preempt_disable`]).
pub fn preempt_enable() {
    PREEMPT_DEPTH[apic::local::id() as usize].fetch_sub(1, Ordering::SeqCst);
}

/// Whether preemption is currently disabled on the calling core.
fn preempt_disabled() -> bool {
    PREEMPT_DEPTH[apic::local::id() as usize].load(Ordering::Relaxed) > 0
}

/// Default scheduling weight (priority). Higher weight → larger CPU share.
pub const DEFAULT_WEIGHT: u32 = 100;

fn rdtsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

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
    /// Weighted accumulated runtime; the scheduler always runs the lowest (fair share).
    vruntime: u64,
    /// Scheduling weight (priority): higher → smaller vruntime charge → more CPU.
    weight: u32,
}

struct Scheduler {
    /// Push-only (finished slots become tombstones) so indices — and `current` — stay stable.
    slots: Vec<Slot>,
    current: usize,
    /// TSC at the moment the current thread was scheduled — for real-runtime accounting.
    last_tsc: u64,
}

impl Scheduler {
    /// Lowest vruntime among runnable (non-finished) threads — the fair-share baseline for
    /// a newly spawned thread so it neither starves others nor is starved.
    fn min_vruntime(&self) -> u64 {
        self.slots
            .iter()
            .filter(|s| !s.finished)
            .map(|s| s.vruntime)
            .min()
            .unwrap_or(0)
    }
}

static SCHED: [Mutex<Option<Scheduler>>; MAX_APIC] = [const { Mutex::new(None) }; MAX_APIC];
static PREEMPT_ENABLED: AtomicBool = AtomicBool::new(false);

fn this_sched() -> &'static Mutex<Option<Scheduler>> {
    &SCHED[apic::local::id() as usize]
}

/// Register the calling context as this core's thread 0 (the async executor). Call once
/// per core before spawning threads or enabling preemption.
pub fn init_current() {
    // Interrupts off around the lock: the timer IRQ also locks this core's SCHED (via
    // `on_timer_tick` → `yield_now`), and preemption may already be enabled by another core.
    interrupts::without_interrupts(|| {
        *this_sched().lock() = Some(Scheduler {
            slots: vec![Slot {
                rsp: 0,
                _stack: None,
                finished: false,
                vruntime: 0,
                weight: DEFAULT_WEIGHT,
            }],
            current: 0,
            last_tsc: rdtsc(),
        });
    });
}

/// Append a thread to a scheduler with the given weight, placing its vruntime at the
/// runnable minimum so it starts fair.
fn add_thread(s: &mut Scheduler, entry: extern "C" fn() -> !, weight: u32) {
    let (rsp, stack) = new_stack(entry);
    let vruntime = s.min_vruntime();
    s.slots.push(Slot {
        rsp,
        _stack: Some(stack),
        finished: false,
        vruntime,
        weight: weight.max(1),
    });
}

/// Turn on timer-driven preemption (global; cores with no scheduler yet are unaffected).
pub fn enable_preemption() {
    PREEMPT_ENABLED.store(true, Ordering::SeqCst);
}

/// Spawn a preemptible thread on the calling core with default priority.
pub fn spawn(entry: extern "C" fn() -> !) {
    spawn_prio(entry, DEFAULT_WEIGHT);
}

/// Spawn a preemptible thread on the calling core with an explicit weight (priority):
/// higher weight ⇒ larger CPU share.
pub fn spawn_prio(entry: extern "C" fn() -> !, weight: u32) {
    // Interrupts off: the timer IRQ locks this same SCHED, so a tick landing mid-critical-
    // section would re-enter `yield_now` and self-deadlock the non-reentrant mutex.
    interrupts::without_interrupts(|| {
        let mut guard = this_sched().lock();
        if let Some(s) = guard.as_mut() {
            add_thread(s, entry, weight);
        }
    });
    // This core may have gone tickless while idle; re-arm so the new thread is preempted.
    crate::apic::timer_rearm();
}

/// Spawn a preemptible thread on the core with APIC ID `apic_id` (to spread compute work
/// across cores). The target core picks it up on its next timer tick / idle check.
pub fn spawn_on(apic_id: u8, entry: extern "C" fn() -> !) {
    // Interrupts off so that if `apic_id` is the calling core, its own timer IRQ can't
    // re-enter `yield_now` while we hold the lock (harmless for a remote core).
    interrupts::without_interrupts(|| {
        let mut guard = SCHED[apic_id as usize].lock();
        if let Some(s) = guard.as_mut() {
            add_thread(s, entry, DEFAULT_WEIGHT);
        }
    });
    // The target may be parked with its timer disarmed (tickless). Poke it so it wakes, runs
    // the new thread, and re-arms its own tick (only that core can arm its own deadline).
    if apic_id as u32 != apic::local::id() {
        apic::local::send_fixed_ipi(apic_id, crate::interrupts::WAKE_VECTOR);
    }
}

/// Whether this core has a runnable thread other than the current one — the async idle
/// loop uses this to decide whether to yield to a compute thread or park.
pub fn has_other_ready() -> bool {
    // Interrupts off: this runs in the idle loop with interrupts enabled, and the timer IRQ
    // locks the same SCHED — without this guard a tick in the lock window self-deadlocks.
    interrupts::without_interrupts(|| {
        let guard = this_sched().lock();
        guard.as_ref().is_some_and(|s| {
            s.slots
                .iter()
                .enumerate()
                .any(|(i, slot)| i != s.current && !slot.finished)
        })
    })
}

/// Called from the LAPIC timer handler. Decides the fate of the one-shot TSC-deadline timer
/// and preempts:
/// * Preemption not yet enabled (early boot / single core): keep a steady tick for liveness.
/// * A compute thread is runnable: re-arm the next deadline **before** switching, then yield
///   — so the thread switched to is still preempted on schedule.
/// * Only the executor is runnable: don't re-arm. The timer stops and the core goes tickless
///   until a spawn (which re-arms, see [`spawn_prio`]/[`spawn_on`]) or a wake gives it work.
pub fn on_timer_tick() {
    if !PREEMPT_ENABLED.load(Ordering::Relaxed) {
        crate::apic::timer_rearm();
        return;
    }
    // Preemption disabled (e.g. inside an RCU read section): keep the tick alive so the core
    // is preempted the moment the critical section ends, but don't switch away now.
    if preempt_disabled() {
        crate::apic::timer_rearm();
        return;
    }
    if has_other_ready() {
        crate::apic::timer_rearm();
        yield_now();
    }
}

/// Switch to the next runnable thread on this core (round-robin), if any. Interrupt-safe;
/// the switch carries each context's IF.
pub fn yield_now() {
    let was_enabled = interrupts::are_enabled();
    interrupts::disable();

    let choice = {
        let mut guard = this_sched().lock();
        match guard.as_mut() {
            Some(s) => {
                let n = s.slots.len();
                let cur = s.current;
                // Charge the outgoing thread by the REAL time (TSC cycles) it just ran,
                // scaled by 1/weight so higher priority accrues vruntime slower. Charging
                // real time (not per-call) means a tight idle-yield loop costs ~nothing.
                let now = rdtsc();
                let delta = now.wrapping_sub(s.last_tsc);
                s.last_tsc = now;
                let charge =
                    delta.saturating_mul(DEFAULT_WEIGHT as u64) / s.slots[cur].weight as u64;
                s.slots[cur].vruntime = s.slots[cur].vruntime.wrapping_add(charge);
                // Run the runnable thread with the lowest vruntime (weighted fair share).
                let mut nxt = None;
                let mut best = u64::MAX;
                for i in 0..n {
                    if !s.slots[i].finished && (nxt.is_none() || s.slots[i].vruntime < best) {
                        best = s.slots[i].vruntime;
                        nxt = Some(i);
                    }
                }
                match nxt {
                    Some(nxt) if nxt != cur => {
                        // Reclaim finished threads' stacks (never the current or next one).
                        for i in 0..n {
                            if i != cur && i != nxt && s.slots[i].finished {
                                s.slots[i]._stack = None;
                            }
                        }
                        s.current = nxt;
                        Some((&mut s.slots[cur].rsp as *mut u64, s.slots[nxt].rsp))
                    }
                    // `cur` is still the lowest-vruntime runnable thread — keep running it.
                    _ => None,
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
    // Interrupts off around the lock (see `has_other_ready`); `yield_now` then re-checks.
    interrupts::without_interrupts(|| {
        let mut guard = this_sched().lock();
        if let Some(s) = guard.as_mut() {
            s.slots[s.current].finished = true;
        }
    });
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
        // Fair scheduling gives both threads roughly equal turns, so both must advance.
        for _ in 0..1000 {
            yield_now();
        }
        assert!(A_RUNS.load(Ordering::SeqCst) > 100);
        assert!(B_RUNS.load(Ordering::SeqCst) > 100);
    }

    static HI_RUNS: AtomicUsize = AtomicUsize::new(0);
    static LO_RUNS: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn hi_thread() -> ! {
        loop {
            for _ in 0..2000 {
                core::hint::spin_loop();
            }
            HI_RUNS.fetch_add(1, Ordering::SeqCst);
            super::yield_now();
        }
    }
    extern "C" fn lo_thread() -> ! {
        loop {
            for _ in 0..2000 {
                core::hint::spin_loop();
            }
            LO_RUNS.fetch_add(1, Ordering::SeqCst);
            super::yield_now();
        }
    }

    #[test_case]
    fn higher_weight_thread_gets_more_cpu() {
        init_current();
        super::spawn_prio(hi_thread, 300);
        super::spawn_prio(lo_thread, 100);
        // Drive the scheduler doing the SAME per-turn work as the workers. A driver that
        // yields for free would accrue ~no vruntime and monopolize the CPU (correct fair
        // share for a no-CPU thread, but it would starve the workers under test), so it
        // must be an equal participant for the weight ratio to be observable.
        for _ in 0..6000 {
            for _ in 0..2000 {
                core::hint::spin_loop();
            }
            yield_now();
        }
        let hi = HI_RUNS.load(Ordering::SeqCst);
        let lo = LO_RUNS.load(Ordering::SeqCst);
        assert!(
            hi > lo,
            "higher-weight thread ({hi}) should run more than lower ({lo})"
        );
        assert!(lo > 50, "lower-weight thread should still get CPU ({lo})");
    }
}
