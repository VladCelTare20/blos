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
use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::registers::control::{Cr3, Cr3Flags};
use x86_64::structures::paging::PhysFrame;
use x86_64::{PhysAddr, VirtAddr};

const THREAD_STACK_SIZE: usize = 64 * 1024;
const MAX_APIC: usize = 256;
const RFLAGS_RESERVED: u64 = 0x2; // reserved bit 1 only (interrupts masked)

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

/// The physical address of the currently active top-level page table (CR3).
fn current_cr3() -> u64 {
    Cr3::read().0.start_address().as_u64()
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
    // Entry point of a freshly created thread: `new_stack` leaves the real entry in r15 and
    // makes the first switch `ret` here with interrupts still masked. Clear this core's
    // "releasing" marker (the predecessor's context is now fully saved — the same thing a
    // resumed thread does after `switch`), enable interrupts, then jump into the real entry.
    ".global blos_thread_trampoline",
    "blos_thread_trampoline:",
    "  call blos_thread_bootstrap", // preserves r15 (callee-saved)
    "  sti",
    "  jmp r15",
);

extern "C" {
    fn blos_context_switch(save_prev_rsp: *mut u64, next_rsp: u64);
    fn blos_thread_trampoline();
}

/// Sentinel for [`RELEASING`]: no thread is mid-save on this core.
const NO_SLOT: usize = usize::MAX;

/// Per-core index of the slot whose context is currently being saved by an in-flight
/// `switch` (or [`NO_SLOT`]). A migrator must not touch this slot — its `rsp` is in flux —
/// until the thread being switched *to* (or a fresh thread's trampoline) clears it, which
/// only happens once the save has completed. This closes the migrate-vs-context-switch race.
static RELEASING: [core::sync::atomic::AtomicUsize; MAX_APIC] =
    [const { core::sync::atomic::AtomicUsize::new(NO_SLOT) }; MAX_APIC];

/// Called at the start of every freshly created thread (from the entry trampoline): clear the
/// releasing marker for this core, mirroring what a resumed thread does after `switch`.
#[no_mangle]
extern "C" fn blos_thread_bootstrap() {
    RELEASING[apic::local::id() as usize].store(NO_SLOT, Ordering::Release);
}

/// Save the current context's `rsp` into `*prev` and resume `next`.
///
/// # Safety
/// `prev` must point at a live save slot and `next` a valid saved `rsp`.
unsafe fn switch(prev: *mut u64, next: u64) {
    blos_context_switch(prev, next);
}

/// A per-thread FPU/SSE save area for `FXSAVE`/`FXRSTOR`: exactly 512 bytes and **16-byte aligned**
/// (both instructions #GP on a misaligned pointer). Each thread owns one via a `Box<FxArea>`, whose
/// heap allocation is 16-aligned (the global allocator honours the type's alignment) and has a stable
/// address that outlives any reallocation of the per-core `slots` Vec — so a raw pointer to it,
/// captured under the scheduler lock, stays valid across the unlocked switch.
#[repr(C, align(16))]
struct FxArea([u8; 512]);

/// A clean default FPU/SSE state captured ONCE at boot: `FNINIT` (x87 to its reset state) + `MXCSR =
/// 0x1F80` (all SIMD FP exceptions masked, round-to-nearest) then `FXSAVE`. Every new thread's
/// [`FxArea`] is initialised from this, so a fresh thread starts with a well-defined FPU control/tag
/// word and MXCSR rather than a zeroed area (a zeroed MXCSR would unmask every FP exception and select
/// an invalid rounding mode). Read-only after the one-time capture; the [`spin::Once`] makes it
/// idempotent even though [`capture_fpu_template`] is reached on every core.
static FPU_TEMPLATE: spin::Once<FxArea> = spin::Once::new();

/// Capture the clean default FPU/SSE state into [`FPU_TEMPLATE`] (idempotent — only the first core to
/// arrive does the work). Must run after [`crate::enable_sse`] (which sets `CR4.OSFXSR` and clears
/// `CR0.EM`/`CR0.TS`, so `FXSAVE`/`FNINIT` execute rather than fault) and before any thread is
/// created; [`init_current`] calls it as its first act, and on every core `enable_sse` precedes
/// `init_current` (BSP via `blos::init`, APs via `smp::ap_entry`).
pub fn capture_fpu_template() {
    FPU_TEMPLATE.call_once(|| {
        let mut area = FxArea([0u8; 512]);
        let mxcsr: u32 = 0x1F80;
        // SAFETY: SSE is enabled on this core (CR4.OSFXSR set, CR0.EM/TS clear), so FNINIT/LDMXCSR/
        // FXSAVE run. `area` is a local `FxArea`, hence 16-aligned (FXSAVE can't #GP); `&mxcsr` is a
        // valid, 4-aligned dword. The kernel is soft-float, so no live x87/XMM value is clobbered.
        unsafe {
            core::arch::asm!("fninit", options(nostack, nomem));
            core::arch::asm!("ldmxcsr [{}]", in(reg) &mxcsr, options(nostack, readonly));
            core::arch::asm!("fxsave [{}]", in(reg) area.0.as_mut_ptr(), options(nostack));
        }
        area
    });
}

/// `FXSAVE` the live x87/SSE state (x87 regs, MXCSR, XMM0–15 — 512 bytes) into `area`, which MUST be
/// 16-byte aligned. The kernel is soft-float and never uses XMM, so this only ever saves a *user*
/// thread's registers at the switch site (see [`yield_now`]).
///
/// # Safety
/// `area` must point at ≥512 bytes of 16-aligned writable memory, and SSE must be enabled.
#[inline]
unsafe fn fxsave(area: *mut u8) {
    core::arch::asm!("fxsave [{}]", in(reg) area, options(nostack, preserves_flags));
}

/// `FXRSTOR` the x87/SSE state from `area` (which MUST be 16-byte aligned) into the live registers.
///
/// # Safety
/// `area` must point at a 512-byte 16-aligned FXSAVE image (one written by [`fxsave`] or the default
/// template), and SSE must be enabled.
#[inline]
unsafe fn fxrstor(area: *const u8) {
    core::arch::asm!("fxrstor [{}]", in(reg) area, options(nostack, readonly, preserves_flags));
}

impl FxArea {
    /// A freshly boxed FPU save area initialised to the clean default [`FPU_TEMPLATE`] (or a zeroed
    /// area if, impossibly, a thread is created before the boot-time capture — every core runs
    /// `enable_sse` → `init_current`, which captures, before spawning threads). The `Box` allocation
    /// is 16-aligned, satisfying `FXSAVE`/`FXRSTOR`.
    fn boxed_default() -> Box<FxArea> {
        let mut area = Box::new(FxArea([0u8; 512]));
        if let Some(t) = FPU_TEMPLATE.get() {
            area.0.copy_from_slice(&t.0);
        }
        area
    }
}

/// Build a fresh thread stack whose first `switch` lands in the entry trampoline, which then
/// jumps to `entry`. The real entry is planted in the `r15` save slot (the trampoline reads it
/// from there), and RFLAGS starts with interrupts masked — the trampoline enables them after
/// clearing the releasing marker. Returns the initial `rsp` and the owning stack allocation.
fn new_stack(entry: extern "C" fn() -> !) -> (u64, Box<[u8]>) {
    let stack = vec![0u8; THREAD_STACK_SIZE].into_boxed_slice();
    let top = (stack.as_ptr() as u64 + THREAD_STACK_SIZE as u64) & !0xF;
    let rsp = top - 16 - 6 * 8; // r15 slot is at rsp; the first switch pops it into r15
                                // Frame the first switch pops (bottom→top): r15=entry, 5 zeroed callee-saved, RFLAGS
                                // (interrupts masked), then the trampoline as the `ret` target.
                                // SAFETY: all writes land inside the freshly allocated, aligned stack.
    unsafe {
        ((top - 8) as *mut u64).write(blos_thread_trampoline as *const () as u64);
        ((top - 16) as *mut u64).write(RFLAGS_RESERVED);
        (rsp as *mut u64).write(entry as *const () as u64);
    }
    (rsp, stack)
}

/// Scheduling class, in strict descending precedence: a runnable thread of a higher class
/// always runs before any thread of a lower one.
#[derive(Clone, Copy)]
pub enum SchedClass {
    /// Earliest-deadline-first: run the runnable thread with the nearest absolute TSC deadline.
    Deadline(u64),
    /// Fixed-priority real-time: run the highest priority; equal priorities round-robin.
    RealTime(u32),
    /// Weighted fair share (vruntime) — the default for ordinary threads.
    Fair,
}

impl SchedClass {
    /// Class precedence rank (0 = highest). Deadline > RealTime > Fair.
    fn rank(&self) -> u8 {
        match self {
            SchedClass::Deadline(_) => 0,
            SchedClass::RealTime(_) => 1,
            SchedClass::Fair => 2,
        }
    }

    /// Within-class ordering metric (smaller runs first): nearest deadline, then highest
    /// priority (inverted), then 0 for fair (which orders purely by vruntime).
    fn metric(&self) -> u64 {
        match *self {
            SchedClass::Deadline(d) => d,
            SchedClass::RealTime(p) => (u32::MAX - p) as u64,
            SchedClass::Fair => 0,
        }
    }
}

/// One schedulable context. Slot 0 is the boot context (no owned stack).
struct Slot {
    rsp: u64,
    _stack: Option<Box<[u8]>>,
    finished: bool,
    /// Blocked (descheduled) until [`unblock`]: the scheduler skips it when picking, so a thread
    /// waiting on an event (e.g. `wait` on a child) yields the CPU entirely instead of spinning.
    blocked: bool,
    /// Weighted accumulated runtime; among fair threads the scheduler runs the lowest, and it
    /// breaks ties within the real-time/deadline classes so equal-rank threads share fairly.
    vruntime: u64,
    /// Scheduling weight (priority): higher → smaller vruntime charge → more CPU.
    weight: u32,
    /// Scheduling class (precedence over vruntime).
    class: SchedClass,
    /// CR3 (top-level page table) to load when scheduling this thread — the kernel table for
    /// kernel threads, a process's private table for a userspace thread.
    cr3: u64,
    /// Privilege stack (RSP0) to install for this thread, or 0. Nonzero only for userspace
    /// threads: it is the kernel stack a ring-3 → ring-0 trap (syscall or timer) lands on.
    kstack_top: u64,
    /// For a userspace thread, its `(ring-3 entry, user stack)`; `None` for kernel threads. The
    /// generic userspace trampoline reads this to know which program to drop into ring 3.
    user: Option<(u64, u64)>,
    /// Thread id, for userspace threads (0 for kernel threads). Unique per schedulable thread — the
    /// scheduler keys everything per-thread (block/unblock, reclaim, `FORK_FRAMES`/`resume_fork`,
    /// orphan reclamation) by this. For a single-threaded process it equals its [`tgid`](Self::tgid).
    tid: u64,
    /// Thread-group id (the process id), for userspace threads (0 for kernel threads). Every thread
    /// created by `CLONE_THREAD` shares its creator's `tgid`; a fresh process (load / `fork` / spawn)
    /// is its own group, so `tgid == tid`. Linux-personality per-*process* state (fd table, cwd/env,
    /// `brk`/mmap, `LINUX_PIDS`, `wait4` bookkeeping, seccomp) keys by this, so all threads of a group
    /// share it. `getpid` returns `tgid`; `gettid` returns `tid`.
    tgid: u64,
    /// The `FS` segment base (thread pointer) to restore when scheduling this thread. Linux/musl
    /// stores its TLS block — including `errno` — off `%fs`, set via `arch_prctl(ARCH_SET_FS)`.
    /// Because the base is a per-CPU MSR the hardware does *not* save across a context switch, two
    /// concurrent Linux threads on one core would otherwise clobber each other's thread pointer; we
    /// restore it here on every switch. 0 for kernel threads and programs that never set it.
    fsbase: u64,
    /// This thread's saved FPU/SSE state (x87, MXCSR, XMM0–15) for `FXSAVE`/`FXRSTOR`. The context
    /// switch saves only GP registers + RFLAGS, and neither the soft-float kernel nor the
    /// `x86-interrupt` trap entry touches XMM — so without this a *user* thread's live XMM/MXCSR would
    /// be clobbered by whichever sibling ran next on its core across a preemption. Saved when this
    /// thread is switched away and restored when it is switched back (user threads only — the kernel
    /// uses no XMM); see [`yield_now`]. Initialised to the clean default [`FPU_TEMPLATE`] for a fresh
    /// thread. Boxed so its 512-byte, 16-aligned image has a stable address across `slots` reallocation.
    fpu: Box<FxArea>,
}

/// Monotonic process-id source for userspace threads (0 is reserved for kernel threads).
static NEXT_PID: AtomicU64 = AtomicU64::new(1);

impl Slot {
    /// Lexicographic scheduling key; the runnable slot with the smallest key runs next.
    fn key(&self) -> (u8, u64, u64) {
        (self.class.rank(), self.class.metric(), self.vruntime)
    }
}

struct Scheduler {
    /// Push-only (finished slots become tombstones) so indices — and `current` — stay stable.
    slots: Vec<Slot>,
    current: usize,
    /// TSC at the moment the current thread was scheduled — for real-runtime accounting.
    last_tsc: u64,
}

impl Scheduler {
    /// Lowest vruntime among runnable (non-finished, non-blocked) threads — the fair-share baseline
    /// for a newly spawned thread so it neither starves others nor is starved.
    fn min_vruntime(&self) -> u64 {
        self.slots
            .iter()
            .filter(|s| !s.finished && !s.blocked)
            .map(|s| s.vruntime)
            .min()
            .unwrap_or(0)
    }
}

static SCHED: [Mutex<Option<Scheduler>>; MAX_APIC] = [const { Mutex::new(None) }; MAX_APIC];
static PREEMPT_ENABLED: AtomicBool = AtomicBool::new(false);

/// Per-core observability: total context switches and how many of those were timer-forced
/// preemptions (vs. cooperative yields). Indexed by APIC id.
static SWITCHES: [core::sync::atomic::AtomicU64; MAX_APIC] =
    [const { core::sync::atomic::AtomicU64::new(0) }; MAX_APIC];
static PREEMPTIONS: [core::sync::atomic::AtomicU64; MAX_APIC] =
    [const { core::sync::atomic::AtomicU64::new(0) }; MAX_APIC];

/// Per-core (APIC id) `tgid` of the most recent USERSPACE thread scheduled on that core, recorded at
/// each thread's first run in [`user_thread_entry`] (0 = none yet / kernel-only). The multi-core
/// analogue of `SYS_GETCPU`: since userspace threads never migrate, a group whose clone-threads were
/// placed across cores leaves its `tgid` stamped on each of those cores. [`cores_that_ran_tgid`] reads
/// it so a test can prove real parallelism (a process's threads on DIFFERENT physical cores).
static USER_TGID_BY_CORE: [core::sync::atomic::AtomicU64; MAX_APIC] =
    [const { core::sync::atomic::AtomicU64::new(0) }; MAX_APIC];

/// Thread-group ids (`tgid`s) of "orphan" userspace processes — launched to run on their own
/// (`SYS_SPAWN_ASYNC` or [`crate::user::spawn_orphan`]) with no launcher that will free their address
/// space. Membership means "free this group's shared address space once its LAST thread has exited."
/// The last thread out — uniquely, the one that drives the address-space live-thread count to 0 in
/// [`crate::user::terminate`] — atomically *claims* the group here ([`claim_last_thread_reaper`]) and
/// registers its OWN `tid` in [`REAPER_TIDS`]; the shared cr3 is then queued for reclaim only from that
/// thread's own off-CPU finished-slot reclaim (see [`queue_if_reaper`]). Tracking orphan-ness per
/// `tgid` (not the leader `tid`) makes the reclaim correct **regardless of exit order** — whichever
/// thread exits LAST frees the space, exactly once, so a group whose leader exits *before* a
/// still-running sibling is still reclaimed. Keying the actual queue to the last thread's own tid
/// (rather than "any reclaim once the count hits 0") keeps it correct **by construction under
/// multi-core execution**: an earlier sibling's finished-slot reclaim can never queue the shared cr3
/// while the last thread still runs teardown on it (§Cornerstone 3). Processes from
/// `run_program`/`sys_spawn` are freed explicitly by their launcher and are deliberately absent here,
/// so they are never queued (and never double-freed).
static ORPHAN_TGIDS: Mutex<BTreeSet<u64>> = Mutex::new(BTreeSet::new());

/// Exited orphan processes as `(cr3, pid)` awaiting reclamation. The scheduler pushes here when it
/// reclaims a finished orphan thread (which has fully switched off the CPU); [`crate::user::reap_dead`]
/// drains this outside any scheduler lock, freeing each address space and dropping the pid from the
/// process table.
static DEAD_CR3S: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// The `tid`s whose OWN finished-slot reclaim must queue their (orphan) shared address space for
/// reclaim — the single-queue authority that ties the free to the LAST thread's own off-CPU reclaim.
/// Populated by [`claim_last_thread_reaper`]: only the thread that drove its orphan group's live-thread
/// count to 0 (the uniquely-determined LAST thread, in [`crate::user::terminate`], **before** it
/// switches off the shared cr3) registers its tid here. The finished-slot reclaim ([`queue_if_reaper`])
/// then queues the cr3 only when it reclaims THAT tid's slot — and because a thread's own final `yield`
/// never reclaims its own slot, that reclaim is always run by a *later* thread on its core, i.e. after
/// the last thread has already switched off cr3. So an earlier sibling's reclaim (which under
/// multi-core execution may observe the live count reach 0 while the last thread still runs teardown on
/// the shared cr3) can NEVER queue it: the sibling's tid is not a reaper. `tid`s come from the
/// monotonic [`NEXT_PID`] and are never reused, so a stale reaper tid can never alias a live thread.
static REAPER_TIDS: Mutex<BTreeSet<u64>> = Mutex::new(BTreeSet::new());

/// Register a process as an orphan by its thread-group id (`tgid` — for a freshly loaded/forked/spawned
/// process this equals the leader's pid, since `tgid == tid` until it `clone`s a thread): the reaper
/// reclaims the group's shared address space once its **last** thread exits, regardless of whether the
/// leader or a sibling is the last one out. The last thread claims this and hands the free to its own
/// off-CPU reclaim — see [`claim_last_thread_reaper`].
pub fn mark_orphan(tgid: u64) {
    ORPHAN_TGIDS.lock().insert(tgid);
}

/// Called by the LAST thread of a group as it exits (from [`crate::user::terminate`], right after it
/// drives the address-space live-thread count to 0 and **before** it switches off the shared cr3). If
/// the group is an orphan (no launcher will free its address space), atomically claim it and register
/// THIS thread's `tid` as the reaper, so the shared cr3 is queued for reclaim only from this thread's
/// own off-CPU finished-slot reclaim — never from an earlier sibling's reclaim that merely observed the
/// count reach 0. The atomic `ORPHAN_TGIDS` remove is the single authority (the last thread is uniquely
/// determined, so this runs at most once per group). A no-op for non-orphan groups (freed synchronously
/// by their launcher) and for kernel threads (tid 0).
pub fn claim_last_thread_reaper(tgid: u64, tid: u64) {
    if tgid != 0 && tid != 0 && ORPHAN_TGIDS.lock().remove(&tgid) {
        REAPER_TIDS.lock().insert(tid);
    }
}

/// Take the accumulated exited orphan processes as `(cr3, pid)` pairs awaiting reclamation.
pub fn take_dead_cr3s() -> Vec<(u64, u64)> {
    core::mem::take(&mut DEAD_CR3S.lock())
}

/// Put a `(cr3, pid)` the reaper could not free yet — a live sibling is still on the address space —
/// back on the reclaim queue, so a later reap frees it once the last thread exits. Defensive: the
/// scheduler enqueues a cr3 only from the LAST thread's own off-CPU reclaim ([`queue_if_reaper`]), by
/// which point the live-thread count is already 0, so [`crate::user::reap_dead`] always frees on the
/// first pass and this path is unreachable under the design. Re-queueing (rather than dropping) means
/// that even a hypothetical premature enqueue self-heals into a correct last-thread free instead of
/// leaking the whole address space.
pub fn requeue_dead_cr3(cr3: u64, pid: u64) {
    DEAD_CR3S.lock().push((cr3, pid));
}

/// This core's `(context_switches, preemptions)` counters — backs the `sched` shell command.
pub fn thread_stats(apic_id: u8) -> (u64, u64) {
    (
        SWITCHES[apic_id as usize].load(Ordering::Relaxed),
        PREEMPTIONS[apic_id as usize].load(Ordering::Relaxed),
    )
}

fn this_sched() -> &'static Mutex<Option<Scheduler>> {
    &SCHED[apic::local::id() as usize]
}

/// Register the calling context as this core's thread 0 (the async executor). Call once
/// per core before spawning threads or enabling preemption.
pub fn init_current() {
    // Capture the clean default FPU/SSE state once, before any thread's save area is initialised.
    // SSE is already enabled on this core (BSP via `blos::init`, APs via `smp::ap_entry`), so FXSAVE
    // won't fault; the `Once` inside makes this idempotent across cores.
    capture_fpu_template();
    // Interrupts off around the lock: the timer IRQ also locks this core's SCHED (via
    // `on_timer_tick` → `yield_now`), and preemption may already be enabled by another core.
    interrupts::without_interrupts(|| {
        *this_sched().lock() = Some(Scheduler {
            slots: vec![Slot {
                rsp: 0,
                _stack: None,
                finished: false,
                blocked: false,
                vruntime: 0,
                weight: DEFAULT_WEIGHT,
                class: SchedClass::Fair,
                cr3: current_cr3(),
                kstack_top: 0,
                user: None,
                tid: 0,
                tgid: 0,
                fsbase: 0,
                fpu: FxArea::boxed_default(),
            }],
            current: 0,
            last_tsc: rdtsc(),
        });
    });
}

/// If a just-reclaimed finished slot belongs to the thread that registered itself the last-out reaper
/// of its orphan address space ([`claim_last_thread_reaper`]), queue that group's shared `cr3` for
/// reclaim ([`crate::user::reap_dead`]) — exactly once. Only the group's LAST thread registers itself
/// (uniquely, in [`crate::user::terminate`], after driving the live-thread count to 0), and this fires
/// from THAT thread's own finished-slot reclaim, which runs only after it has switched off cr3 (a
/// thread's own final `yield` skips its own slot, so a *later* reclaim on its core picks it up). So the
/// shared cr3 is queued strictly after its last user is provably off-CPU — never from an earlier
/// sibling's reclaim that merely observed the live count reach 0 (the bug this closes once Cornerstone 3
/// runs a group's threads on several cores at once). The atomic `remove` is the single-queue authority
/// (a still-finished reaper slot may be visited by several reclaims before it is recycled, so only the
/// first queues); non-reaper slots — siblings, launcher-freed processes, kernel threads (tid 0) — are
/// skipped for the price of a set lookup.
fn queue_if_reaper(tid: u64, cr3: u64, tgid: u64) {
    if tid != 0 && REAPER_TIDS.lock().remove(&tid) {
        DEAD_CR3S.lock().push((cr3, tgid));
    }
}

/// Whether any orphan-group last-thread reaper is registered but not yet reclaimed — i.e. a last
/// thread has claimed its group's teardown ([`claim_last_thread_reaper`]) but its finished slot has
/// not yet been swept ([`queue_if_reaper`]). Because a reaper is registered at the very end of
/// [`crate::user::terminate`], right before `exit()`, a pending reaper is always a thread about to go
/// off-CPU; [`crate::user::reap_dead`] briefly waits on this so a reaper exiting on a remote core is
/// reclaimed on the current reap rather than lagging past the next process's allocation.
pub fn reapers_pending() -> bool {
    !REAPER_TIDS.lock().is_empty()
}

/// Reclaim the off-CPU finished slots of scheduler `s` (whose core's mid-save marker is `releasing`):
/// free each one's kernel stack and, if it was its orphan group's last-out reaper, queue the shared
/// cr3 for reclaim ([`queue_if_reaper`]). Skips the current slot and any slot mid-context-save
/// ([`RELEASING`]); a finished slot is otherwise provably off-CPU (its final switch completed) and safe
/// to reclaim — the same invariant [`move_thread`] relies on. Idempotent (a reclaimed stack is `None`,
/// a reaper is dequeued atomically). The caller holds `s`'s lock.
fn reclaim_finished_in(s: &mut Scheduler, releasing: usize) {
    let cur = s.current;
    for i in 0..s.slots.len() {
        if i != cur && i != releasing && s.slots[i].finished {
            s.slots[i]._stack = None;
            queue_if_reaper(s.slots[i].tid, s.slots[i].cr3, s.slots[i].tgid);
        }
    }
}

/// Reclaim this core's finished (off-CPU) thread slots without a context switch. [`schedule`] already
/// does this on every yield, but a core with nothing else to run never yields — so a thread that
/// finishes there (e.g. a clone-thread placed on this core by Cornerstone 3, exiting as its group's
/// LAST thread) would otherwise linger un-reclaimed, and its orphan cr3 unqueued, until the core is
/// next used. The idle executor calls this before parking so cross-core reclaim keeps pace.
pub fn reclaim_finished() {
    interrupts::without_interrupts(|| {
        let core = apic::local::id() as usize;
        if let Some(s) = this_sched().lock().as_mut() {
            // Read the mid-save marker UNDER the SCHED lock (same lock the switch publishes it under)
            // so `(s.current, RELEASING)` is one atomic snapshot; matches `move_thread`'s idiom.
            let releasing = RELEASING[core].load(Ordering::Acquire);
            reclaim_finished_in(s, releasing);
        }
    });
}

/// Reclaim off-CPU finished slots on EVERY core, not just the caller's. [`crate::user::reap_dead`]
/// calls this so cross-core reclaim does not depend on the core where a group's LAST thread exited
/// being scheduled again: a clone-thread (Cornerstone 3) that exits as its group's last on a remote
/// core which then parks is reclaimed — and its orphan cr3 queued — on the next `reap_dead`, instead
/// of lingering until that core is next used. Each scheduler is locked one at a time (a single global
/// order, so no ABBA); a slot that is a core's current thread or mid-context-save is skipped and
/// reclaimed later, once provably off-CPU.
pub fn reclaim_finished_all() {
    interrupts::without_interrupts(|| {
        for (core, sched_lock) in SCHED.iter().enumerate() {
            if let Some(s) = sched_lock.lock().as_mut() {
                // Read the mid-save marker UNDER this core's SCHED lock (the same lock the switch
                // publishes it under) so `(s.current, RELEASING)` is one atomic snapshot — a
                // cross-core reclaimer never sees the outgoing slot as a finished, non-current gap
                // with a stale `NO_SLOT` marker. Same idiom as `move_thread`.
                let releasing = RELEASING[core].load(Ordering::Acquire);
                reclaim_finished_in(s, releasing);
            }
        }
    });
}

/// Append a thread to a scheduler with the given weight and class, placing its vruntime at
/// the runnable minimum so it starts fair.
/// Install `slot`, recycling a finished slot's place if one is free so a core's slot vector stays
/// bounded by its live-thread count rather than growing with every process ever spawned. Before
/// overwriting a recycled slot we salvage any un-reaped orphan address space it held (the same
/// hand-off the yield-time reclaim does), so a slot recycled before the scheduler got to reclaim
/// it never leaks its CR3.
///
/// A recyclable slot must be finished AND provably off-CPU: never the current thread, and never the
/// slot mid-context-save on this core (`releasing`, the target core's [`RELEASING`] marker). The
/// context switch publishes that marker *under the SCHED lock*, at the same commit point as
/// `s.current = nxt`, then drops the lock and runs FXSAVE/CR3/`switch()`; so a finished-but-still-
/// releasing slot's kernel stack is still executing that switch — recycling it (this is a
/// **cross-core** call: [`spawn_user_on`]/[`spawn_on`]/[`spawn_thread_on`]) would drop that live
/// stack `Box` out from under the running switch (use-after-free). Correctness holds because BOTH
/// sides touch the marker under the *same per-core SCHED lock*: the switch STORES it under the lock,
/// and every consumer (this call's `s.current`/`releasing`, and [`reclaim_finished_in`]) LOADS it
/// under the lock, in the same critical section that reads `s.current`. So `(s.current, RELEASING)`
/// is one atomic snapshot: a consumer that observes `s.current == nxt` necessarily also observes
/// `RELEASING == cur` (both written under the lock it now holds) — the outgoing slot is always seen
/// as `current` OR `releasing`, never a finished, non-current gap with a stale `NO_SLOT` marker.
/// This is the same off-CPU invariant [`reclaim_finished_in`]/[`move_thread`] enforce; we skip
/// identically.
fn install_slot(s: &mut Scheduler, slot: Slot, releasing: usize) {
    let cur = s.current;
    for i in 0..s.slots.len() {
        if i != cur && i != releasing && s.slots[i].finished {
            queue_if_reaper(s.slots[i].tid, s.slots[i].cr3, s.slots[i].tgid);
            s.slots[i] = slot;
            return;
        }
    }
    s.slots.push(slot);
}

fn add_thread(
    s: &mut Scheduler,
    entry: extern "C" fn() -> !,
    weight: u32,
    class: SchedClass,
    releasing: usize,
) {
    let (rsp, stack) = new_stack(entry);
    let vruntime = s.min_vruntime();
    install_slot(
        s,
        Slot {
            rsp,
            _stack: Some(stack),
            finished: false,
            blocked: false,
            vruntime,
            weight: weight.max(1),
            class,
            // Kernel threads run in the kernel address space and never trap from ring 3.
            cr3: current_cr3(),
            kstack_top: 0,
            user: None,
            tid: 0,
            tgid: 0,
            fsbase: 0,
            fpu: FxArea::boxed_default(),
        },
        releasing,
    );
}

/// The generic entry point for a userspace thread. It runs once, at the thread's first
/// scheduling: the scheduler has already installed this thread's CR3 and privilege (RSP0) stack,
/// so all that's left is to read the program's entry/stack from our slot and drop into ring 3
/// **preemptibly**. From then on the timer can switch us out and back; `SYS_EXIT` ends the thread.
extern "C" fn user_thread_entry() -> ! {
    // Record that this physical core is running a userspace thread of this thread group — the
    // multi-core analogue of `SYS_GETCPU`. A user thread never migrates (its RSP0 lives in this
    // core's TSS), so the core it first runs on is the core it runs on for life; a test reads
    // [`cores_that_ran_tgid`] to prove a process's clone-threads landed on DIFFERENT cores.
    USER_TGID_BY_CORE[apic::local::id() as usize].store(current_tgid(), Ordering::SeqCst);
    // A `fork`ed child resumes at its parent's saved trap frame (rax = 0), not a fresh program
    // entry. The scheduler has already installed its (copy-on-write) CR3 and RSP0.
    if let Some(frame) = crate::user::take_fork_frame(current_tid()) {
        crate::user::resume_fork(frame);
    }
    let info = interrupts::without_interrupts(|| {
        this_sched()
            .lock()
            .as_ref()
            .and_then(|s| s.slots[s.current].user)
    });
    match info {
        // SAFETY: entry/stack were validated when the process was loaded, and belong to the
        // address space whose CR3 the scheduler installed for this thread.
        Some((entry, user_stack)) => unsafe {
            crate::user::enter_user_preemptible(entry, user_stack)
        },
        None => exit(),
    }
}

/// Append a userspace thread: a kernel thread whose entry drops into ring 3 running the program
/// at `entry`/`user_stack` under the address space rooted at `cr3`. Its own kernel stack is its
/// privilege (RSP0) stack for syscalls and preemption. Returns the new thread's id (`tid`).
///
/// This spawns the **group-leading** thread of a *new* process: it gets a fresh `tid` and, since a
/// new process is its own thread group, `tgid == tid`. (A `CLONE_THREAD` child that joins an
/// existing group — Cornerstone 2 — will spawn with a distinct `tgid`; that path is added there.)
fn add_user_thread(
    s: &mut Scheduler,
    cr3: u64,
    entry: u64,
    user_stack: u64,
    releasing: usize,
) -> u64 {
    let (rsp, stack) = new_stack(user_thread_entry);
    let kstack_top = (stack.as_ptr() as u64 + THREAD_STACK_SIZE as u64) & !0xF;
    let vruntime = s.min_vruntime();
    let tid = NEXT_PID.fetch_add(1, Ordering::Relaxed);
    install_slot(
        s,
        Slot {
            rsp,
            _stack: Some(stack),
            finished: false,
            blocked: false,
            vruntime,
            weight: DEFAULT_WEIGHT,
            class: SchedClass::Fair,
            cr3,
            kstack_top,
            user: Some((entry, user_stack)),
            tid,
            tgid: tid,
            fsbase: 0,
            fpu: FxArea::boxed_default(),
        },
        releasing,
    );
    tid
}

/// Build (but do NOT install) a clone-thread [`Slot`] for the *existing* address space `cr3`, joining
/// thread-group `tgid`: a fresh `tid` (distinct from `tgid`), its own kernel stack/RSP0, the given
/// `fsbase` (the `CLONE_SETTLS` thread pointer), and `vruntime` (the target core's fair baseline).
/// It **shares** `cr3` (the address space is NOT cloned) and its `user` is `None`: a clone thread
/// always resumes through a `FORK_FRAMES` entry (returns-twice, like `fork`). The caller must stash
/// that frame keyed by the returned `tid` **before** installing the slot into any scheduler, so the
/// target core can never schedule it with no frame to resume — then install it exactly once. This is
/// the `CLONE_VM|CLONE_THREAD` counterpart to [`add_user_thread`] (which spawns a new group's leader
/// with its own address space); it must NOT COW-clone anything.
fn make_thread_slot(cr3: u64, tgid: u64, fsbase: u64, vruntime: u64) -> (Slot, u64) {
    let (rsp, stack) = new_stack(user_thread_entry);
    let kstack_top = (stack.as_ptr() as u64 + THREAD_STACK_SIZE as u64) & !0xF;
    let tid = NEXT_PID.fetch_add(1, Ordering::Relaxed);
    (
        Slot {
            rsp,
            _stack: Some(stack),
            finished: false,
            blocked: false,
            vruntime,
            weight: DEFAULT_WEIGHT,
            class: SchedClass::Fair,
            cr3, // SHARED with the group — never cloned
            kstack_top,
            user: None, // resumes via its FORK_FRAMES entry, not a fresh program entry
            tid,
            tgid, // joins the creator's thread group
            fsbase,
            fpu: FxArea::boxed_default(),
        },
        tid,
    )
}

/// Spawn a preemptible **clone-thread** on the core with APIC id `apic_id` — chosen by
/// [`crate::sched::runtime::pick_clone_core`] to be a DIFFERENT physical core than the leader's, so a
/// process's threads run in genuine parallel (Node's requirement) — into the existing address space
/// `cr3`, joining thread-group `tgid` with a fresh `tid` and the `CLONE_SETTLS` `fsbase`.
///
/// `stash(tid)` is invoked with the new `tid` **after the slot is built but BEFORE it is installed
/// into the target scheduler** — the caller uses it to insert the child's returns-twice resume frame
/// into `FORK_FRAMES`. This ordering is load-bearing under multi-core: once the slot is installed the
/// target core may schedule it on its very next timer tick (no IPI required), so the frame must
/// already be present or [`user_thread_entry`] would find none and exit the thread prematurely. The
/// single-core predecessor got this for free by masking the *local* timer across spawn+stash; a
/// remote core's timer is not masked by our local `without_interrupts`, so we order the stash first.
///
/// Userspace threads never migrate (their RSP0 lives in one core's TSS), so placement is fixed here
/// at spawn, exactly like [`spawn_user_on`]; do NOT add migration. Falls back to the calling core if
/// `apic_id`'s scheduler is not ready (e.g. a single-core boot — the caller's own core always is).
/// Returns the new `tid`.
pub fn spawn_thread_on(
    apic_id: u8,
    cr3: u64,
    tgid: u64,
    fsbase: u64,
    stash: impl FnOnce(u64),
) -> u64 {
    // Interrupts off: the timer IRQ locks this same SCHED (see `spawn_classed`), and — critically —
    // keeps the local core from switching away between building, stashing, and installing the slot.
    let (target, tid) = interrupts::without_interrupts(|| {
        // Build the slot against the chosen core's fair baseline WITHOUT installing it. A core with
        // no scheduler yet falls back to the calling core (always ready — it is running this code).
        let mut target = apic_id;
        let built = SCHED[target as usize]
            .lock()
            .as_mut()
            .map(|s| make_thread_slot(cr3, tgid, fsbase, s.min_vruntime()));
        let (slot, tid) = match built {
            Some(v) => v,
            None => {
                target = apic::local::id() as u8;
                let vr = this_sched().lock().as_ref().map_or(0, |s| s.min_vruntime());
                make_thread_slot(cr3, tgid, fsbase, vr)
            }
        };
        // Stash the returns-twice resume frame BEFORE the slot becomes runnable (see the doc above).
        // Runs outside the SCHED lock (FORK_FRAMES is a distinct lock), still interrupts-off.
        stash(tid);
        if let Some(s) = SCHED[target as usize].lock().as_mut() {
            // Read the target core's mid-context-save marker UNDER its SCHED lock — the same lock the
            // switch publishes it under, at the same commit point as `s.current` — so `(s.current,
            // RELEASING)` is one atomic snapshot and we never recycle a slot whose kernel stack is
            // still executing `switch()` (the cross-core UAF this exclusion closes); same idiom as
            // `move_thread`/`reclaim_finished_in`.
            let releasing = RELEASING[target as usize].load(Ordering::Acquire);
            install_slot(s, slot, releasing);
        }
        (target, tid)
    });
    // Wake the target so it runs the new thread promptly (it may be parked / tickless) and re-arms
    // its own timer; also nudge an idle peer for load-balancing (mirrors `spawn_user_on`).
    if target as u32 != apic::local::id() {
        apic::local::send_fixed_ipi(target, crate::interrupts::WAKE_VECTOR);
    }
    crate::sched::runtime::wake_one_idle();
    crate::apic::timer_rearm();
    tid
}

/// Mark every **sibling** thread of group `tgid` (every userspace Slot with a matching `tgid`,
/// except the caller) as finished, across all cores, returning their `tid`s. Used by `exit_group`
/// to bring the whole thread group down: the caller then drops each returned thread's address-space
/// refcount and clears its `clear_child_tid`, then exits itself as the last thread. A sibling
/// currently *running* on another core is skipped (it can't be synchronously reaped without a
/// cross-core kill — full signal/kill delivery is a later stage); it will exit on its own and, being
/// the true last thread then, run the group teardown. A blocked or not-yet-started sibling is
/// tombstoned here and its kernel stack reclaimed by its core's scheduler.
pub fn kill_group_siblings(tgid: u64) -> alloc::vec::Vec<u64> {
    let mut killed = alloc::vec::Vec::new();
    interrupts::without_interrupts(|| {
        let me = current_tid();
        for sched_lock in SCHED.iter() {
            if let Some(s) = sched_lock.lock().as_mut() {
                let cur = s.current;
                for i in 0..s.slots.len() {
                    let sl = &s.slots[i];
                    if i != cur && !sl.finished && sl.tid != 0 && sl.tid != me && sl.tgid == tgid {
                        killed.push(sl.tid);
                        s.slots[i].finished = true;
                    }
                }
            }
        }
    });
    killed
}

/// The **thread id** (`tid`) of the userspace thread currently running on this core (0 if the
/// current thread is a kernel thread). This is the scheduler's own per-thread id — everything
/// thread-scoped (block/reclaim, `FORK_FRAMES`/`resume_fork` keying, `gettid`) uses it. For a
/// single-threaded process it equals [`current_tgid`].
pub fn current_tid() -> u64 {
    interrupts::without_interrupts(|| {
        this_sched()
            .lock()
            .as_ref()
            .map_or(0, |s| s.slots[s.current].tid)
    })
}

/// The **thread-group id** (`tgid`, i.e. the process id) of the userspace thread currently running
/// on this core (0 if it is a kernel thread). Everything process-scoped — the fd table, cwd/env,
/// `brk`/mmap, `LINUX_PIDS`, `wait4` bookkeeping, seccomp, socket/TLS ownership, `getpid` — keys by
/// this, so every thread of a group shares one process identity. For a single-threaded process it
/// equals [`current_tid`].
pub fn current_tgid() -> u64 {
    interrupts::without_interrupts(|| {
        this_sched()
            .lock()
            .as_ref()
            .map_or(0, |s| s.slots[s.current].tgid)
    })
}

/// Legacy alias for [`current_tid`], kept for out-of-tree callers during the tid/tgid transition
/// (in-tree code uses `current_tid`/`current_tgid` explicitly per its process-vs-thread scope).
pub fn current_user_pid() -> u64 {
    current_tid()
}

/// Record the current thread's `%fs` thread-pointer base (from `arch_prctl(ARCH_SET_FS)`) so the
/// scheduler restores it on every switch back to this thread, and apply it to the live MSR now.
pub fn set_current_fsbase(base: u64) {
    interrupts::without_interrupts(|| {
        if let Some(s) = this_sched().lock().as_mut() {
            s.slots[s.current].fsbase = base;
        }
    });
    x86_64::registers::model_specific::FsBase::write(VirtAddr::new(base));
}

/// The current thread's saved `%fs` base (0 if it never set one). Used by `fork` to hand the child
/// its parent's thread pointer.
pub fn current_fsbase() -> u64 {
    interrupts::without_interrupts(|| {
        this_sched()
            .lock()
            .as_ref()
            .map_or(0, |s| s.slots[s.current].fsbase)
    })
}

/// Set thread `pid`'s saved `%fs` base on this core (used by `fork` to seed the child before it
/// first runs). A no-op if no local slot has that pid.
pub fn set_pid_fsbase(pid: u64, base: u64) {
    interrupts::without_interrupts(|| {
        if let Some(s) = this_sched().lock().as_mut() {
            if let Some(sl) = s.slots.iter_mut().find(|sl| sl.tid == pid && !sl.finished) {
                sl.fsbase = base;
            }
        }
    });
}

/// Replace the current thread's address space (CR3) — for `execve`, which loads a new program
/// image into a fresh address space and must make the scheduler reload *that* on the next switch.
/// The caller is responsible for the live `Cr3::write`; this only updates the saved value.
pub fn set_current_cr3(cr3: u64) {
    interrupts::without_interrupts(|| {
        if let Some(s) = this_sched().lock().as_mut() {
            s.slots[s.current].cr3 = cr3;
        }
    });
}

/// Block the calling thread: the scheduler will not pick it again until [`unblock`] is called with
/// the `(core, slot)` handle this returns. The caller must `yield_now` immediately after — to
/// switch off the CPU — and, on resuming, re-check its wait condition (a spurious wake is always
/// possible). This is how a thread `wait`s for an event without spinning.
pub fn block_current() -> (u8, usize) {
    interrupts::without_interrupts(|| {
        let apic = apic::local::id() as u8;
        let slot = this_sched().lock().as_mut().map_or(0, |s| {
            s.slots[s.current].blocked = true;
            s.current
        });
        (apic, slot)
    })
}

/// The scheduling handle `(core, slot)` of the calling thread **without** blocking it — for a waiter
/// that must stay runnable yet still be wakeable by [`unblock`]. Unlike [`block_current`] it does not
/// set the blocked flag, so the scheduler keeps picking the thread (it can poll its own condition,
/// e.g. a *timed* futex wait re-checking its deadline). A userspace thread never migrates, so the
/// handle stays valid for as long as the thread runs.
pub fn current_handle() -> (u8, usize) {
    interrupts::without_interrupts(|| {
        let apic = apic::local::id() as u8;
        let slot = this_sched().lock().as_ref().map_or(0, |s| s.current);
        (apic, slot)
    })
}

/// Wake a thread blocked via [`block_current`], by the handle it returned: clear its blocked flag
/// and poke its core so the now-runnable thread is scheduled. Safe to call even if the thread has
/// already woken — a spurious wake just makes it re-check its condition. (A blocked thread never
/// migrates, so its handle stays valid until it wakes.)
pub fn unblock((apic_id, slot): (u8, usize)) {
    interrupts::without_interrupts(|| {
        if let Some(s) = SCHED[apic_id as usize].lock().as_mut() {
            if let Some(sl) = s.slots.get_mut(slot) {
                sl.blocked = false;
            }
        }
    });
    // The core may be running something else, tickless-parked, or idling in the executor — poke it
    // so it picks up the freshly runnable thread.
    if apic_id as u32 != apic::local::id() {
        apic::local::send_fixed_ipi(apic_id, crate::interrupts::WAKE_VECTOR);
    }
    crate::sched::runtime::wake_one_idle();
}

/// Spawn a preemptible **userspace** thread on the calling core: it runs the program at
/// `entry`/`user_stack` in ring 3 under the page table rooted at `cr3`, time-sliced against every
/// other thread. Userspace threads stay on the core they were spawned on (their RSP0 lives in
/// that core's TSS). Returns the new process's id. Prefer [`crate::process::Process::spawn`].
pub fn spawn_user(cr3: u64, entry: u64, user_stack: u64) -> u64 {
    // Interrupts off: the timer IRQ locks this same SCHED (see `spawn_classed`).
    let pid = interrupts::without_interrupts(|| {
        let core = apic::local::id() as usize;
        this_sched().lock().as_mut().map_or(0, |s| {
            // Read the mid-save marker UNDER the SCHED lock so `(s.current, RELEASING)` is one
            // atomic snapshot; matches `move_thread`'s idiom.
            let releasing = RELEASING[core].load(Ordering::Acquire);
            add_user_thread(s, cr3, entry, user_stack, releasing)
        })
    });
    crate::apic::timer_rearm();
    pid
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
/// higher weight ⇒ larger CPU share within the fair class.
pub fn spawn_prio(entry: extern "C" fn() -> !, weight: u32) {
    spawn_classed(entry, weight, SchedClass::Fair);
}

/// Spawn a real-time thread on the calling core: it runs ahead of every fair thread, and
/// ahead of lower-priority real-time threads (equal priorities round-robin fairly).
pub fn spawn_rt(entry: extern "C" fn() -> !, priority: u32) {
    spawn_classed(entry, DEFAULT_WEIGHT, SchedClass::RealTime(priority));
}

/// Spawn a deadline thread on the calling core: among runnable deadline threads the one with
/// the nearest absolute TSC `deadline` runs first (earliest-deadline-first), ahead of all
/// real-time and fair threads.
pub fn spawn_deadline(entry: extern "C" fn() -> !, deadline: u64) {
    spawn_classed(entry, DEFAULT_WEIGHT, SchedClass::Deadline(deadline));
}

/// Spawn a thread on the calling core with an explicit weight and scheduling class.
fn spawn_classed(entry: extern "C" fn() -> !, weight: u32, class: SchedClass) {
    // Interrupts off: the timer IRQ locks this same SCHED, so a tick landing mid-critical-
    // section would re-enter `yield_now` and self-deadlock the non-reentrant mutex.
    interrupts::without_interrupts(|| {
        let core = apic::local::id() as usize;
        let mut guard = this_sched().lock();
        if let Some(s) = guard.as_mut() {
            // Read the mid-save marker UNDER the SCHED lock so `(s.current, RELEASING)` is one
            // atomic snapshot; matches `move_thread`'s idiom.
            let releasing = RELEASING[core].load(Ordering::Acquire);
            add_thread(s, entry, weight, class, releasing);
        }
    });
    // This core may have gone tickless while idle; re-arm so the new thread is preempted.
    crate::apic::timer_rearm();
}

/// Spawn a preemptible **userspace** thread on the core with APIC id `apic_id`, so user
/// processes run in parallel across cores. The thread runs the program at `entry`/`user_stack`
/// in ring 3 under the page table `cr3`, and stays on that core. The target picks it up on its
/// next tick / idle check.
pub fn spawn_user_on(apic_id: u8, cr3: u64, entry: u64, user_stack: u64) -> u64 {
    let pid = interrupts::without_interrupts(|| {
        SCHED[apic_id as usize].lock().as_mut().map_or(0, |s| {
            // Read the target core's mid-save marker UNDER its SCHED lock — the same lock the switch
            // publishes it under — so `(s.current, RELEASING)` is one atomic snapshot and this
            // cross-core spawn never recycles a slot still executing `switch()`; matches `move_thread`.
            let releasing = RELEASING[apic_id as usize].load(Ordering::Acquire);
            add_user_thread(s, cr3, entry, user_stack, releasing)
        })
    });
    // Wake the target so it runs the new thread and re-arms its own (possibly tickless) timer.
    if apic_id as u32 != apic::local::id() {
        apic::local::send_fixed_ipi(apic_id, crate::interrupts::WAKE_VECTOR);
    }
    crate::sched::runtime::wake_one_idle();
    pid
}

/// Spawn a preemptible thread on the core with APIC ID `apic_id` (to spread compute work
/// across cores). The target core picks it up on its next timer tick / idle check.
pub fn spawn_on(apic_id: u8, entry: extern "C" fn() -> !) {
    // Interrupts off so that if `apic_id` is the calling core, its own timer IRQ can't
    // re-enter `yield_now` while we hold the lock (harmless for a remote core).
    interrupts::without_interrupts(|| {
        let mut guard = SCHED[apic_id as usize].lock();
        if let Some(s) = guard.as_mut() {
            // Read the target core's mid-save marker UNDER its SCHED lock — the same lock the switch
            // publishes it under — so `(s.current, RELEASING)` is one atomic snapshot and this
            // cross-core spawn never recycles a slot still executing `switch()`; matches `move_thread`.
            let releasing = RELEASING[apic_id as usize].load(Ordering::Acquire);
            add_thread(s, entry, DEFAULT_WEIGHT, SchedClass::Fair, releasing);
        }
    });
    // The target may be parked with its timer disarmed (tickless). Poke it so it wakes, runs
    // the new thread, and re-arms its own tick (only that core can arm its own deadline).
    if apic_id as u32 != apic::local::id() {
        apic::local::send_fixed_ipi(apic_id, crate::interrupts::WAKE_VECTOR);
    }
    // Also wake an idle core so, if this placement overloaded the target, a parked peer wakes
    // and migrates a thread off it (active load balancing) instead of sleeping through it.
    crate::sched::runtime::wake_one_idle();
}

/// Move one runnable compute thread from core `from` to core `to` (both APIC ids). The moved
/// slot is never the source's current thread, its executor (slot 0, no owned stack), or a
/// thread mid-save (marked in [`RELEASING`]) — so it is always fully **off-cpu**: its saved
/// `rsp` and stack are settled and can be resumed on another core. Both schedulers are locked
/// in APIC-id order (a global order, so no ABBA deadlock). Returns whether a thread was moved.
fn move_thread(from: usize, to: usize) -> bool {
    if from == to {
        return false;
    }
    let (lo, hi) = if from < to { (from, to) } else { (to, from) };
    interrupts::without_interrupts(|| {
        let mut g_lo = SCHED[lo].lock();
        let mut g_hi = SCHED[hi].lock();
        // Bind from/to to the two guards (distinct, so both borrows are sound).
        let (from_opt, to_opt) = if from == lo {
            (g_lo.as_mut(), g_hi.as_mut())
        } else {
            (g_hi.as_mut(), g_lo.as_mut())
        };
        let (Some(from_s), Some(to_s)) = (from_opt, to_opt) else {
            return false;
        };
        let cur = from_s.current;
        let releasing = RELEASING[from].load(Ordering::Acquire);
        let Some(j) = from_s.slots.iter().enumerate().position(|(i, sl)| {
            // Only kernel threads (kstack_top == 0) migrate: a userspace thread's RSP0 lives in
            // its origin core's TSS, so it stays put.
            // A blocked thread must not migrate: its wait handle names (core, slot), which a move
            // would invalidate (the waker would clear the wrong slot → a lost wakeup).
            i != cur
                && i != releasing
                && !sl.finished
                && !sl.blocked
                && sl._stack.is_some()
                && sl.kstack_top == 0
        }) else {
            return false;
        };
        // Detach from the source (tombstone the slot) and attach to the target at a fair-share
        // vruntime.
        let stack = from_s.slots[j]._stack.take();
        let rsp = from_s.slots[j].rsp;
        let weight = from_s.slots[j].weight;
        let class = from_s.slots[j].class;
        let cr3 = from_s.slots[j].cr3;
        from_s.slots[j].finished = true;
        let vruntime = to_s.min_vruntime();
        to_s.slots.push(Slot {
            rsp,
            _stack: stack,
            finished: false,
            blocked: false,
            vruntime,
            weight,
            class,
            cr3,
            kstack_top: 0,
            user: None,
            tid: 0,
            tgid: 0,
            fsbase: 0,
            // A migrated thread is a *kernel* thread (only `kstack_top == 0` threads migrate), which
            // uses no XMM — a fresh default area is correct (its FPU state is never saved/restored).
            fpu: FxArea::boxed_default(),
        });
        true
    })
}

/// Live-migrate (pull) one runnable compute thread from the core with APIC id `peer_apic` to
/// this core, for idle-core load balancing. Returns whether a thread was moved.
pub fn migrate_from(peer_apic: u8) -> bool {
    move_thread(peer_apic as usize, apic::local::id() as usize)
}

/// Push every compute thread off this core onto the given online peers (round-robin), waking
/// each so it runs the pushed work. Used to drain a core that is going offline. The caller
/// must be the executor (thread 0), so all compute threads are non-current and movable.
pub fn migrate_all_to(online_peers: &[u8]) {
    if online_peers.is_empty() {
        return;
    }
    let me = apic::local::id() as usize;
    let mut i = 0usize;
    while move_thread(me, online_peers[i % online_peers.len()] as usize) {
        let peer = online_peers[i % online_peers.len()];
        apic::local::send_fixed_ipi(peer, crate::interrupts::WAKE_VECTOR);
        i += 1;
    }
}

/// The APIC ids of every core that has run a userspace thread of thread-group `tgid` (see
/// [`USER_TGID_BY_CORE`]). Two or more distinct cores prove the group's threads run in genuine
/// parallel across physical cores (real SMP, what Node needs). Returns a bitmask of APIC ids.
pub fn cores_that_ran_tgid(tgid: u64) -> u64 {
    let mut mask = 0u64;
    for (core, slot) in USER_TGID_BY_CORE.iter().enumerate() {
        if core < 64 && slot.load(Ordering::SeqCst) == tgid {
            mask |= 1 << core;
        }
    }
    mask
}

/// Number of runnable (non-finished) threads on the core with APIC id `apic_id`, or
/// `usize::MAX` if it has no scheduler yet (so it is never chosen as "least loaded"). Used
/// for placement load-balancing.
pub fn runnable_count(apic_id: u8) -> usize {
    interrupts::without_interrupts(|| {
        SCHED[apic_id as usize]
            .lock()
            .as_ref()
            .map_or(usize::MAX, |s| {
                s.slots
                    .iter()
                    .filter(|sl| !sl.finished && !sl.blocked)
                    .count()
            })
    })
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
                .any(|(i, slot)| i != s.current && !slot.finished && !slot.blocked)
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
    // Service the timer wheel FIRST, before any decision to go tickless — so a due deadline
    // (nanosleep / futex-timeout / timerfd) is delivered on this very tick. Empty-wheel fast path.
    crate::linux::timer::service_expired();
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
        PREEMPTIONS[apic::local::id() as usize].fetch_add(1, Ordering::Relaxed);
        yield_now();
    } else if crate::linux::timer::has_pending() {
        // Nothing to preempt, but a timer is still outstanding: keep this core ticking at 1 kHz so
        // the wheel is serviced within a quantum. A fully idle core with NO pending timer takes the
        // else-less fall-through here and does not re-arm — staying tickless.
        crate::apic::timer_rearm();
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
                // Pick the runnable thread with the smallest scheduling key: highest class
                // first (deadline → real-time → fair), then within a class by deadline /
                // priority / vruntime. So a runnable real-time thread always beats a fair one.
                let mut nxt = None;
                let mut best = (u8::MAX, u64::MAX, u64::MAX);
                for i in 0..n {
                    if !s.slots[i].finished && !s.slots[i].blocked {
                        let key = s.slots[i].key();
                        if nxt.is_none() || key < best {
                            best = key;
                            nxt = Some(i);
                        }
                    }
                }
                // Reclaim finished threads' stacks — never the current thread (it is running this
                // code) nor the one we are about to switch to. A finished thread has already
                // switched off the CPU, so a userspace thread's address space is now inactive. If
                // the finished thread was the LAST out of an orphan group (it registered itself the
                // reaper in `terminate`, after switching off its cr3), hand that shared CR3 to the
                // reaper — this is the point at which the free is provably tied to the last thread
                // being off-CPU. Runs on every yield, switch or not, so a finished reaper is picked
                // up promptly even when the caller remains the only runnable thread.
                for i in 0..n {
                    if i != cur && Some(i) != nxt && s.slots[i].finished {
                        s.slots[i]._stack = None;
                        queue_if_reaper(s.slots[i].tid, s.slots[i].cr3, s.slots[i].tgid);
                    }
                }
                match nxt {
                    Some(nxt) if nxt != cur => {
                        s.current = nxt;
                        // Publish the OUTGOING slot's mid-save marker HERE — under the SCHED lock, at
                        // the same commit point as `s.current = nxt` — so a migrator on another core
                        // won't touch it, and (critically) no cross-core reclaimer (`install_slot` /
                        // `reclaim_finished_in`, e.g. `reap_dead`'s bounded-wait loop) can ever observe
                        // this slot as `finished && i != current && RELEASING == NO_SLOT` during the
                        // unlocked FXSAVE/CR3/FXRSTOR/`switch()` window below and recycle it out from
                        // under the running switch (freeing its live kernel-stack/FPU `Box`, or the
                        // last-thread reaper's still-active page tables). Interrupts are disabled here,
                        // so this core id is stable across the whole switch; the thread we switch *to*
                        // clears the marker (`blos_thread_bootstrap` for a fresh thread, or the resume
                        // point just past `switch()` below).
                        RELEASING[apic::local::id() as usize].store(cur, Ordering::Release);
                        // Stable heap pointers to each thread's FPU save area (the `Box` outlives any
                        // `slots` realloc, so these stay valid across the unlocked switch below), plus
                        // whether the OUTGOING thread is a user thread — kernel threads are soft-float,
                        // so their (absent) XMM/MXCSR is neither saved nor restored. Consumed by the
                        // FXSAVE/FXRSTOR at the switch site.
                        let cur_fpu = s.slots[cur].fpu.0.as_mut_ptr();
                        let next_fpu = s.slots[nxt].fpu.0.as_ptr();
                        let cur_is_user = s.slots[cur].kstack_top != 0;
                        Some((
                            &mut s.slots[cur].rsp as *mut u64,
                            s.slots[nxt].rsp,
                            s.slots[nxt].cr3,
                            s.slots[nxt].kstack_top,
                            s.slots[nxt].fsbase,
                            cur_fpu,
                            next_fpu,
                            cur_is_user,
                        ))
                    }
                    // `cur` is still the lowest-vruntime runnable thread — keep running it.
                    _ => None,
                }
            }
            None => None,
        }
    };

    if let Some((prev, next, next_cr3, next_kstack, next_fsbase, cur_fpu, next_fpu, cur_is_user)) =
        choice
    {
        let core = apic::local::id() as usize;
        SWITCHES[core].fetch_add(1, Ordering::Relaxed);
        // Save the OUTGOING user thread's live FPU/SSE state (x87, MXCSR, XMM0–15) into its own slot
        // before touching anything else, so a sibling scheduled next on this core can't clobber the
        // registers it still holds across this preemption. The soft-float kernel uses no XMM, so a
        // kernel outgoing thread (`cur_is_user == false`) has nothing to save. `cur_fpu` is 16-aligned
        // kernel heap, reachable under the current (outgoing) CR3; FXSAVE reads the *live* registers,
        // so it must run before any FP could execute (nothing in the switch does — belt and braces).
        if cur_is_user {
            // SAFETY: `cur_fpu` is this thread's 512-byte, 16-aligned FxArea; SSE is enabled on this
            // core, so FXSAVE executes rather than faulting.
            unsafe { fxsave(cur_fpu) };
        }
        // Install the incoming thread's privilege stack (RSP0) and address space (CR3) before
        // switching. Both the outgoing and incoming *kernel* stacks are heap allocations mapped
        // by every address space (shared kernel entries), so the CR3 load is safe to do here,
        // before we run on the incoming stack. For kernel-only workloads next_kstack is 0 and
        // next_cr3 equals the current CR3, so this is a no-op (no RSP0 write, no TLB flush).
        if next_kstack != 0 {
            crate::gdt::set_privilege_stack(VirtAddr::new(next_kstack));
        }
        if next_cr3 != current_cr3() {
            let frame = PhysFrame::containing_address(PhysAddr::new(next_cr3));
            // SAFETY: next_cr3 is a valid L4 table (the kernel table or a process table that
            // clones all kernel entries), so kernel code/stacks/heap stay mapped across the load.
            unsafe { Cr3::write(frame, Cr3Flags::empty()) };
        }
        // Restore the incoming userspace thread's `%fs` thread pointer (its TLS block). The MSR is
        // per-CPU and not saved by the switch, so without this two Linux threads sharing a core
        // would read each other's `errno`/TLS. Only userspace threads carry a nonzero base.
        if next_kstack != 0 {
            x86_64::registers::model_specific::FsBase::write(VirtAddr::new(next_fsbase));
        }
        // Restore the INCOMING user thread's FPU/SSE state — its own saved XMM/MXCSR, or the clean
        // default template for a thread that has never run. Gated to user threads (`next_kstack != 0`,
        // the same indicator RSP0/FS_BASE use): the soft-float kernel needs no XMM. Safe after the CR3
        // switch — FXRSTOR touches only FPU registers, and `next_fpu` is kernel heap mapped in every
        // address space (shared high-half), so it is reachable under the incoming CR3. Kernel code
        // between here and the ring-3 return is soft-float and won't disturb the restored registers.
        if next_kstack != 0 {
            // SAFETY: `next_fpu` is the incoming thread's 512-byte, 16-aligned FxArea holding a valid
            // FXSAVE image (its own or the default template); SSE is enabled on this core.
            unsafe { fxrstor(next_fpu) };
        }
        // The outgoing slot's mid-save marker was already published under the SCHED lock at the
        // commit point (`s.current = nxt`), so this entire FXSAVE/CR3/FXRSTOR/`switch()` window ran
        // with the slot fenced against cross-core reclaim. The thread we switch *to* clears it.
        // SAFETY: `prev` is written before we run `next` (so before any realloc from a
        // spawn on the resumed thread); slots are push-only so the saved indices stay valid.
        unsafe { switch(prev, next) };
        // Resumed as some other thread; the predecessor we were switched away from has now
        // been fully saved, so release its slot for migration (mirrors the fresh-thread
        // trampoline's `blos_thread_bootstrap`).
        RELEASING[apic::local::id() as usize].store(NO_SLOT, Ordering::Release);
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
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

    static RT_RUNS: AtomicUsize = AtomicUsize::new(0);
    static FAIR_RUNS: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn rt_thread() -> ! {
        for _ in 0..200 {
            // A real-time thread outranks every fair thread, so no fair thread may run for as
            // long as this one is runnable.
            assert_eq!(
                FAIR_RUNS.load(Ordering::SeqCst),
                0,
                "a fair thread ran while a real-time thread was runnable"
            );
            RT_RUNS.fetch_add(1, Ordering::SeqCst);
            super::yield_now();
        }
        super::exit();
    }
    extern "C" fn fair_spinner() -> ! {
        loop {
            FAIR_RUNS.fetch_add(1, Ordering::SeqCst);
            super::yield_now();
        }
    }

    #[test_case]
    fn realtime_thread_preempts_fair() {
        init_current();
        spawn(fair_spinner); // fair class
        super::spawn_rt(rt_thread, 50); // real-time class
                                        // Hand off; the RT thread monopolizes until it exits, then we regain control. The
                                        // in-thread assertion above is the real proof (no fair thread ran while RT was
                                        // runnable); reaching here without a panic means it held every iteration. Fair
                                        // threads may — and do — run only after the RT thread exits.
        while RT_RUNS.load(Ordering::SeqCst) < 200 {
            yield_now();
        }
        assert_eq!(
            RT_RUNS.load(Ordering::SeqCst),
            200,
            "RT thread did not complete"
        );
    }

    static EDF_ORDER: AtomicUsize = AtomicUsize::new(0);
    static EARLY_POS: AtomicUsize = AtomicUsize::new(usize::MAX);
    static LATE_POS: AtomicUsize = AtomicUsize::new(usize::MAX);

    extern "C" fn deadline_early() -> ! {
        EARLY_POS.store(EDF_ORDER.fetch_add(1, Ordering::SeqCst), Ordering::SeqCst);
        super::exit();
    }
    extern "C" fn deadline_late() -> ! {
        LATE_POS.store(EDF_ORDER.fetch_add(1, Ordering::SeqCst), Ordering::SeqCst);
        super::exit();
    }

    #[test_case]
    fn deadline_earliest_first() {
        init_current();
        // Spawn the later deadline FIRST — spawn order must not matter, only the deadline.
        super::spawn_deadline(deadline_late, 5000);
        super::spawn_deadline(deadline_early, 1000);
        while EARLY_POS.load(Ordering::SeqCst) == usize::MAX
            || LATE_POS.load(Ordering::SeqCst) == usize::MAX
        {
            yield_now();
        }
        assert!(
            EARLY_POS.load(Ordering::SeqCst) < LATE_POS.load(Ordering::SeqCst),
            "nearer deadline should run first (early={}, late={})",
            EARLY_POS.load(Ordering::SeqCst),
            LATE_POS.load(Ordering::SeqCst)
        );
    }

    #[test_case]
    fn context_switches_are_counted() {
        let apic = crate::apic::local::id() as u8;
        let (before, _) = super::thread_stats(apic);
        init_current();
        spawn(thread_a);
        for _ in 0..100 {
            yield_now();
        }
        let (after, _) = super::thread_stats(apic);
        assert!(
            after > before,
            "context switches not counted ({before} → {after})"
        );
    }

    static B_HANDLE: spin::Mutex<Option<(u8, usize)>> = spin::Mutex::new(None);
    static B_WOKEN: AtomicBool = AtomicBool::new(false);

    extern "C" fn blocker() -> ! {
        // Block ourselves, publish the handle, then yield off the CPU. Everything past the yield
        // runs only after `unblock`.
        let h = super::block_current();
        *B_HANDLE.lock() = Some(h);
        super::yield_now();
        B_WOKEN.store(true, Ordering::SeqCst);
        super::exit();
    }

    #[test_case]
    fn blocked_thread_is_not_scheduled_until_unblocked() {
        init_current();
        spawn(blocker);
        // Let the blocker run once so it blocks itself and publishes its handle.
        let mut spins = 0;
        while B_HANDLE.lock().is_none() {
            yield_now();
            spins += 1;
            assert!(spins < 100_000, "blocker never ran");
        }
        // It is blocked: no amount of scheduling may run it until we unblock it.
        for _ in 0..2000 {
            yield_now();
        }
        assert!(
            !B_WOKEN.load(Ordering::SeqCst),
            "a blocked thread was scheduled before being unblocked"
        );
        // Unblock it; now it must run to completion.
        super::unblock(B_HANDLE.lock().unwrap());
        spins = 0;
        while !B_WOKEN.load(Ordering::SeqCst) {
            yield_now();
            spins += 1;
            assert!(spins < 100_000, "unblock did not wake the thread");
        }
    }
}
