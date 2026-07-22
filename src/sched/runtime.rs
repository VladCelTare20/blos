//! The Hydra runtime: one work-stealing scheduler per core.
//!
//! Each core drains its own deque (LIFO, cache-warm), then steals from peers, then pulls
//! the global injector, and parks (`hlt`) when everything is empty — re-armed by a wake
//! IPI. Tasks are `Arc<Task>`; run-queue slots are raw handles (see [`super::task`]).

use super::deque::{self, Steal, Stealer};
use super::injector::Injector;
use super::policy::{self, SchedStats};
use super::task::{self, Task, COMPLETE, IDLE, NOTIFIED, RUNNING, RUNNING_NOTIFIED};
use crate::{apic, interrupts, percpu, rcu, topology};
use alloc::sync::Arc;
use alloc::vec::Vec;
use conquer_once::spin::OnceCell;
use core::future::Future;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Poll;

/// Lock-free ring capacity before the injector spills to its overflow deque.
const INJECTOR_CAPACITY: usize = 1 << 14;

static INJECTOR: OnceCell<Injector> = OnceCell::uninit();
static STEALERS: OnceCell<Vec<Stealer>> = OnceCell::uninit();

fn injector() -> &'static Injector {
    INJECTOR.try_get().expect("runtime not initialized")
}
static PARKED: OnceCell<Vec<AtomicBool>> = OnceCell::uninit();
/// `cpu_index -> apic_id`, for directing wake IPIs.
static APIC_IDS: OnceCell<Vec<u8>> = OnceCell::uninit();

/// Per-core liveness heartbeat, bumped every scheduler-loop iteration. A monitor that sees a
/// non-parked core's heartbeat frozen has found a wedged core (a parked core legitimately
/// freezes it until woken). Indexed by `cpu_index`.
static HEARTBEAT: [core::sync::atomic::AtomicU64; percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; percpu::MAX_CPUS];

/// This core's liveness heartbeat (see [`HEARTBEAT`]).
pub fn heartbeat(cpu_index: usize) -> u64 {
    HEARTBEAT
        .get(cpu_index)
        .map_or(0, |h| h.load(Ordering::Relaxed))
}

/// CPU hotplug state. `ONLINE` (default true) is whether a core participates in scheduling;
/// `OFFLINE_REQ` is a pending request for a core to drain its work and park itself.
static ONLINE: [core::sync::atomic::AtomicBool; percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(true) }; percpu::MAX_CPUS];
static OFFLINE_REQ: [core::sync::atomic::AtomicBool; percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; percpu::MAX_CPUS];

/// Whether core `cpu_index` is online (participating in scheduling).
pub fn is_online(cpu_index: usize) -> bool {
    ONLINE
        .get(cpu_index)
        .is_none_or(|f| f.load(Ordering::Acquire))
}

/// Offline core `cpu_index`: it drains its threads to online peers and its async queue to the
/// injector, then parks until [`online`]d. Requires at least one other online core to take the
/// work; returns whether the core went offline. Blocks until it has.
pub fn offline(cpu_index: usize) -> bool {
    let Ok(apic_ids) = APIC_IDS.try_get() else {
        return false;
    };
    if cpu_index >= apic_ids.len() || !is_online(cpu_index) {
        return false;
    }
    // Need somewhere to put the work.
    if (0..apic_ids.len()).all(|i| i == cpu_index || !is_online(i)) {
        return false;
    }
    OFFLINE_REQ[cpu_index].store(true, Ordering::SeqCst);
    // Nudge the target so it reaches the offline check promptly (it may be parked).
    apic::local::send_fixed_ipi(apic_ids[cpu_index], interrupts::WAKE_VECTOR);
    while is_online(cpu_index) {
        core::hint::spin_loop();
    }
    true
}

/// Bring core `cpu_index` back online after [`offline`]; blocks until it resumes.
pub fn online(cpu_index: usize) {
    let Ok(apic_ids) = APIC_IDS.try_get() else {
        return;
    };
    if cpu_index >= apic_ids.len() {
        return;
    }
    OFFLINE_REQ[cpu_index].store(false, Ordering::SeqCst);
    // wake_one_idle skips offline cores, so wake this one directly.
    apic::local::send_fixed_ipi(apic_ids[cpu_index], interrupts::WAKE_VECTOR);
    while !is_online(cpu_index) {
        core::hint::spin_loop();
    }
}

/// Drain this core and park it (an extended RCU-quiescent state) until it is brought back
/// online. Runs in the executor (thread 0) context, so every compute thread is non-current and
/// can be pushed to a peer.
fn go_offline(cpu_index: usize) {
    let apic_ids = APIC_IDS.try_get().map(Vec::as_slice).unwrap_or(&[]);
    let me = apic::local::id() as u8;
    let peers: Vec<u8> = apic_ids
        .iter()
        .copied()
        .enumerate()
        .filter(|&(i, a)| a != me && is_online(i))
        .map(|(_, a)| a)
        .collect();

    // Hand off compute threads and queued async work.
    super::thread::migrate_all_to(&peers);
    let cpu = percpu::this_cpu();
    while let Some(handle) = cpu.run_queue.pop() {
        injector().push(handle);
    }
    wake_one_idle();

    // Park (RCU-idle so grace periods don't wait on us) until onlined.
    rcu::enter_idle(cpu_index);
    if let Ok(parked) = PARKED.try_get() {
        parked[cpu_index].store(true, Ordering::SeqCst);
    }
    ONLINE[cpu_index].store(false, Ordering::SeqCst);
    while OFFLINE_REQ[cpu_index].load(Ordering::SeqCst) {
        use x86_64::instructions::interrupts as irq;
        irq::disable();
        if OFFLINE_REQ[cpu_index].load(Ordering::SeqCst) {
            irq::enable_and_hlt();
        } else {
            irq::enable();
        }
    }
    ONLINE[cpu_index].store(true, Ordering::SeqCst);
    if let Ok(parked) = PARKED.try_get() {
        parked[cpu_index].store(false, Ordering::SeqCst);
    }
    rcu::exit_idle(cpu_index);
}

/// Whether core `cpu_index` is currently parked (idle). A frozen heartbeat on a parked core
/// is expected; on a non-parked core it means the core is wedged.
pub fn is_parked(cpu_index: usize) -> bool {
    PARKED
        .try_get()
        .ok()
        .and_then(|p| p.get(cpu_index))
        .is_some_and(|f| f.load(Ordering::Relaxed))
}

/// Initialize the runtime for `apic_ids.len()` cores. Returns one [`deque::Worker`] per
/// core (to be stored in that core's PerCpu block); the matching stealers are kept here.
/// Also detects the machine topology (`numa_affinities` from the ACPI SRAT, may be empty) so
/// stealing prefers cache-near victims.
pub fn init(apic_ids: &[u8], numa_affinities: &[(u32, u32)]) -> Vec<deque::Worker> {
    let n = apic_ids.len();
    let mut workers = Vec::with_capacity(n);
    let mut stealers = Vec::with_capacity(n);
    for _ in 0..n {
        let (worker, stealer) = deque::new();
        workers.push(worker);
        stealers.push(stealer);
    }
    INJECTOR.init_once(|| Injector::with_capacity(INJECTOR_CAPACITY));
    STEALERS.init_once(|| stealers);
    PARKED.init_once(|| (0..n).map(|_| AtomicBool::new(false)).collect());
    APIC_IDS.init_once(|| apic_ids.to_vec());
    let apic_ids_u32: Vec<u32> = apic_ids.iter().map(|&id| id as u32).collect();
    topology::init(&apic_ids_u32, numa_affinities);
    rcu::init(n);
    workers
}

/// Spawn a compute thread on the **least-loaded** core (fewest runnable threads) — active,
/// push-based load balancing done at placement time. This spreads CPU-bound threads across
/// idle cores without the hazards of migrating a thread mid-context-switch. Falls back to the
/// local core before the runtime knows the topology.
pub fn spawn_thread_balanced(entry: extern "C" fn() -> !) {
    let Ok(apic_ids) = APIC_IDS.try_get() else {
        super::thread::spawn(entry);
        return;
    };
    let target = apic_ids
        .iter()
        .copied()
        .enumerate()
        .filter(|&(i, _)| is_online(i))
        .min_by_key(|&(_, a)| super::thread::runnable_count(a))
        .map(|(_, a)| a)
        .unwrap_or_else(|| apic::local::id() as u8);
    super::thread::spawn_on(target, entry);
}

/// Pick an ONLINE, scheduler-ready core to place a new userspace **clone-thread** on, preferring one
/// **other than** `exclude_apic` (the leader's core) so a process's threads land on DIFFERENT physical
/// cores and run in genuine parallel (what Node's libuv/V8 threadpool needs). Among eligible peers it
/// chooses the least-loaded (fewest runnable threads). Falls back to `exclude_apic` itself when it is
/// the only online, scheduler-ready core — e.g. a single-core boot — or before the topology is known.
/// Placement is fixed at spawn (userspace threads never migrate: RSP0 lives in one core's TSS).
pub fn pick_clone_core(exclude_apic: u8) -> u8 {
    let Ok(apic_ids) = APIC_IDS.try_get() else {
        return exclude_apic;
    };
    apic_ids
        .iter()
        .copied()
        .enumerate()
        .filter(|&(i, a)| a != exclude_apic && is_online(i))
        // Skip cores whose scheduler has not started (runnable_count == usize::MAX).
        .map(|(_, a)| (super::thread::runnable_count(a), a))
        .filter(|&(load, _)| load != usize::MAX)
        .min_by_key(|&(load, _)| load)
        .map(|(_, a)| a)
        .unwrap_or(exclude_apic)
}

/// Spawn a future as a new task on the runtime.
pub fn spawn(future: impl Future<Output = ()> + Send + 'static) {
    schedule(Task::new(future));
}

/// Cooperatively yield: return control to the scheduler once, then continue. Lets a
/// long-running task give other work a turn (and, in the injector-drained case, lets peers
/// steal).
pub async fn yield_now() {
    use core::pin::Pin;
    use core::task::Context;

    struct YieldNow(bool);
    impl Future for YieldNow {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
    YieldNow(false).await
}

/// Make `task` runnable: advance its state and, if we own the transition, enqueue a handle
/// and wake an idle core. Called from `spawn` and from a task's waker.
pub fn schedule(task: Arc<Task>) {
    loop {
        match task.state.load(Ordering::Acquire) {
            IDLE => {
                if task
                    .state
                    .compare_exchange(IDLE, NOTIFIED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    enqueue(task);
                    return;
                }
            }
            RUNNING => {
                // Woken mid-poll: mark it; the runner will re-enqueue after the poll.
                if task
                    .state
                    .compare_exchange(
                        RUNNING,
                        RUNNING_NOTIFIED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    return;
                }
            }
            // NOTIFIED or RUNNING_NOTIFIED: a run is already pending. Drop this reference.
            _ => return,
        }
    }
}

/// Push a task handle onto a run queue (the current core's deque, else the injector) and
/// wake a parked core to pick it up.
/// If a core's local deque already holds this many tasks, place new work on the injector
/// instead so idle cores pick it up — proactive load spreading rather than piling on.
const SPREAD_THRESHOLD: usize = 128;

fn enqueue(task: Arc<Task>) {
    let handle = task::into_handle(task);
    let pushed = percpu::current()
        .is_some_and(|cpu| cpu.run_queue.len() < SPREAD_THRESHOLD && cpu.run_queue.push(handle));
    if !pushed {
        injector().push(handle);
    }
    wake_one_idle();
}

/// Poll a dequeued task, applying the state transitions that keep it from being lost or
/// double-scheduled.
fn run_task(task: Arc<Task>, cpu_index: usize) {
    task.last_core.store(cpu_index, Ordering::Relaxed);
    task.state.store(RUNNING, Ordering::Release);
    match task.poll() {
        Poll::Ready(()) => {
            // Terminal state: a late waker will find COMPLETE and never re-poll this future.
            task.state.store(COMPLETE, Ordering::Release);
        }
        Poll::Pending => {
            // If nobody woke us during the poll, go idle; otherwise re-enqueue.
            if task
                .state
                .compare_exchange(RUNNING, IDLE, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                task.state.store(NOTIFIED, Ordering::Release);
                enqueue(task);
            }
        }
    }

    // Update this core's counters + load estimate.
    let cpu = percpu::this_cpu();
    let depth = cpu.run_queue.len() as u64 * policy::SCALE;
    let mut local = cpu.local.lock();
    local.stats.tasks_run += 1;
    local.stats.load = policy::ewma_update(local.stats.load, depth, 3);
}

/// Try to steal one handle from another core. Victims are tried in topology order — SMT
/// sibling, then same-LLC, then same-package, then remote — so a steal reuses a warm cache
/// line before reaching across the machine. The self-tuning budget caps how far out we
/// reach: few victims when balanced, more when steals are paying off. Every attempt feeds
/// the learned bandit + tuner (which still drive the budget, and the victim choice when no
/// topology was detected).
fn steal(cpu_index: usize) -> Option<usize> {
    let stealers = STEALERS.try_get().ok()?;
    let n = stealers.len();
    if n < 2 {
        return None;
    }
    let cpu = percpu::this_cpu();
    let budget = cpu.local.lock().tuner.victim_budget(n).max(1);

    // Try one victim: steal, then record the outcome for the learned policy.
    let try_victim = |victim: usize| -> Option<usize> {
        let stolen = loop {
            match stealers[victim].steal() {
                Steal::Success(handle) => break Some(handle),
                Steal::Retry => continue,
                Steal::Empty => break None,
            }
        };
        let mut local = cpu.local.lock();
        local.bandit.record(victim, stolen.is_some());
        local.tuner.record(stolen.is_some());
        if stolen.is_some() {
            local.stats.steals += 1;
        }
        stolen
    };

    match topology::get() {
        // Nearest-first: try the closest `budget` victims (cache-warm before remote).
        Some(t) => {
            for &victim in t.victim_order(cpu_index).iter().take(budget) {
                if let Some(handle) = try_victim(victim) {
                    return Some(handle);
                }
            }
        }
        // No topology detected: fall back to the learned bandit's victim choice.
        None => {
            for _ in 0..budget {
                let victim = cpu.local.lock().bandit.choose_victim()?;
                if let Some(handle) = try_victim(victim) {
                    return Some(handle);
                }
            }
        }
    }
    None
}

/// Pick the next task: local deque, then stealing, then the injector.
fn next_task(cpu_index: usize) -> Option<Arc<Task>> {
    let cpu = percpu::this_cpu();
    let handle = cpu
        .run_queue
        .pop()
        .or_else(|| steal(cpu_index))
        .or_else(|| injector().pop())?;
    // SAFETY: every handle in a run queue came from `task::into_handle` exactly once.
    Some(unsafe { task::from_handle(handle) })
}

/// Park until a wake IPI or other interrupt arrives, re-checking for work first to avoid a
/// lost wake-up.
fn park(cpu_index: usize) {
    use x86_64::instructions::interrupts as irq;
    let parked = PARKED.try_get().expect("runtime not initialized");
    // Disable interrupts BEFORE publishing the parked flag: a wake IPI that races us then
    // stays pending through the check and fires at enable_and_hlt, so we can never clear
    // our own flag and then sleep advertising "not parked".
    irq::disable();
    parked[cpu_index].store(true, Ordering::SeqCst);
    // Arm MONITOR on the parked flag before the final work re-check (no-op without MWAIT):
    // a writer that clears the flag now cancels the idle even if the IPI is missed.
    crate::power::arm_idle_monitor(&parked[cpu_index] as *const _ as *const u8);
    if has_work(cpu_index) {
        parked[cpu_index].store(false, Ordering::SeqCst);
        irq::enable();
        return;
    }
    percpu::this_cpu().local.lock().stats.parks += 1;
    // An idle core holds no RCU references — an extended quiescent state — so grace periods
    // need not wait for it to wake. Enter before sleeping, exit before touching shared data.
    rcu::enter_idle(cpu_index);
    // Sleep in a hardware C-state (MWAIT) or a bare halt. Interrupts are still masked; a wake
    // IPI that raced the park stays pending and ends the wait, so no wake is ever lost.
    crate::power::enter_idle();
    rcu::exit_idle(cpu_index);
    parked[cpu_index].store(false, Ordering::SeqCst);
    // MWAIT leaves interrupts masked on return; enable so the pending wake is serviced (a
    // no-op after the enable-and-halt fallback, which already returns with them enabled).
    irq::enable();
}

/// Snapshot every core's scheduler counters `(cpu_index, apic_id, stats)` for `sched`.
pub fn stats() -> alloc::vec::Vec<(usize, u32, SchedStats)> {
    let mut out = alloc::vec::Vec::new();
    if let Ok(stealers) = STEALERS.try_get() {
        for i in 0..stealers.len() {
            if let Some(cpu) = percpu::get(i) {
                out.push((i, cpu.apic_id, cpu.local.lock().stats));
            }
        }
    }
    out
}

/// Whether this core could make progress (used for the race-free park re-check).
/// Non-destructive — must never consume a task.
fn has_work(cpu_index: usize) -> bool {
    if !injector().is_empty() {
        return true;
    }
    if let Ok(stealers) = STEALERS.try_get() {
        return stealers
            .iter()
            .enumerate()
            .any(|(i, s)| i != cpu_index && !s.is_empty());
    }
    false
}

/// Wake one parked core (if any) with an IPI so it re-checks its queues — and, when idle,
/// tries to migrate a thread off an overloaded peer. Called when new work (a task or a
/// compute thread) appears, so idle cores rebalance instead of sleeping through the imbalance.
pub(crate) fn wake_one_idle() {
    let (Ok(parked), Ok(apic_ids)) = (PARKED.try_get(), APIC_IDS.try_get()) else {
        return;
    };
    for (i, flag) in parked.iter().enumerate() {
        // Skip offline cores — they must stay parked until explicitly brought online.
        if is_online(i) && flag.swap(false, Ordering::SeqCst) {
            apic::local::send_fixed_ipi(apic_ids[i], interrupts::WAKE_VECTOR);
            return;
        }
    }
}

/// Run this core's scheduler loop forever. The loop is thread 0 (the async executor) of a
/// per-core preemptive thread scheduler: when there are no async tasks it yields to any
/// runnable compute thread (spawned via [`super::thread::spawn`]), and only parks when the
/// core is truly idle. The LAPIC timer preempts between threads, so CPU-bound threads are
/// time-sliced while async work still makes progress.
pub fn run(cpu_index: usize) -> ! {
    super::thread::init_current();
    super::thread::enable_preemption();
    loop {
        // Honor a hotplug offline request: drain and park until brought back online.
        if OFFLINE_REQ[cpu_index].load(Ordering::Relaxed) {
            go_offline(cpu_index);
        }
        // Liveness heartbeat for the watchdog + a quiescent state for RCU (the executor holds
        // no RCU references between iterations — read sections run preemption-disabled, so
        // they always complete before we get here).
        if let Some(h) = HEARTBEAT.get(cpu_index) {
            h.fetch_add(1, Ordering::Relaxed);
        }
        rcu::quiescent_state(cpu_index);
        match next_task(cpu_index) {
            Some(task) => run_task(task, cpu_index),
            None if super::thread::has_other_ready() => {
                // About to hand the core to a compute thread: make sure the tick is armed
                // (it may have stopped while this core was idle) so the thread is preempted.
                apic::timer_rearm();
                super::thread::yield_now();
            }
            // Idle: reclaim any thread that finished on this core (freeing its stack and, if it was
            // its orphan group's last thread out, queuing the shared cr3 for reclaim) — a core with
            // nothing else to run never yields into `schedule`, so without this a clone-thread placed
            // here (Cornerstone 3) that exits as its group's last would linger un-reclaimed until the
            // core is next used. Then try to pull a compute thread from an overloaded peer (active
            // balancing) before parking; if one migrates, loop back and run it.
            None => {
                super::thread::reclaim_finished();
                if !try_migrate_thread() {
                    park(cpu_index);
                }
            }
        }
    }
}

/// Idle-core load balancing: try to live-migrate one compute thread from a peer to this core.
/// Returns whether a thread was pulled.
fn try_migrate_thread() -> bool {
    let Ok(apic_ids) = APIC_IDS.try_get() else {
        return false;
    };
    let me = apic::local::id() as u8;
    apic_ids
        .iter()
        .any(|&peer| peer != me && super::thread::migrate_from(peer))
}
