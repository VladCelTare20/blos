//! Userspace: the ring-3 execution machinery, the `int 0x80` syscall interface, and the ELF
//! loader. Per-process address-space isolation is layered on top in [`crate::process`].
//!
//! An ELF is loaded into user-accessible pages (via a caller-supplied mapper — the kernel's own
//! table for [`run`], or a private process table for `process::Process`), given a user stack,
//! and entered via `iretq`. Syscalls come in through `int 0x80`: the CPU switches to the TSS
//! privilege stack, a trap-frame stub saves the user registers and calls [`syscall_dispatch`],
//! and the result goes back in `rax`. The ABI is `rax` = number, args in `rdi/rsi/rdx/r10`;
//! implemented calls are exit, write, getpid, gettime, and the filesystem calls readfile /
//! writefile (whose pointer arguments are bounds-checked to the user region). `exit` doesn't
//! return through the stub — it long-jumps straight back to [`run_at`], unwinding to the kernel
//! with the code.

use crate::gdt;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use lazy_static::lazy_static;
use spin::Mutex;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTableFlags, PhysFrame, Size4KiB, Translate,
};
use x86_64::VirtAddr;

// Syscall numbers (BlOS ABI: rax = number, args in rdi/rsi/rdx/r10, `int 0x80`, result in rax).
pub const SYS_EXIT: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_GETPID: u64 = 2;
pub const SYS_GETTIME: u64 = 3;
pub const SYS_READFILE: u64 = 4;
pub const SYS_WRITEFILE: u64 = 5;
pub const SYS_SPAWN: u64 = 6;
pub const SYS_GETCPU: u64 = 7;
pub const SYS_SPAWN_ASYNC: u64 = 8;
pub const SYS_WAIT: u64 = 9;
pub const SYS_READLINE: u64 = 10;
/// Retired: a process now reads its arguments from its stack (SysV `argc`/`argv`), not a syscall.
/// The number stays reserved so the rest of the ABI keeps its values.
pub const _SYS_ARGS_RETIRED: u64 = 11;
pub const SYS_LISTDIR: u64 = 12;
pub const SYS_PING: u64 = 13;
pub const SYS_DNS: u64 = 14;
pub const SYS_TCP_CONNECT: u64 = 15;
pub const SYS_TCP_SEND: u64 = 16;
pub const SYS_TCP_RECV: u64 = 17;
pub const SYS_TCP_CLOSE: u64 = 18;
pub const SYS_TCP_ACCEPT: u64 = 19;
pub const SYS_FORK: u64 = 20;
pub const SYS_OPEN: u64 = 21;
pub const SYS_CLOSE: u64 = 22;
pub const SYS_READ: u64 = 23;
pub const SYS_LSEEK: u64 = 24;
pub const SYS_DUP: u64 = 25;
pub const SYS_DUP2: u64 = 26;
pub const SYS_PIPE: u64 = 27;
pub const SYS_SYNC: u64 = 28;
pub const SYS_SHA256: u64 = 29;
pub const SYS_MKDIR: u64 = 30;
pub const SYS_UNLINK: u64 = 31;
pub const SYS_CHDIR: u64 = 32;
pub const SYS_GETCWD: u64 = 33;
pub const SYS_STAT: u64 = 34;
pub const SYS_RENAME: u64 = 35;
pub const SYS_GETENV: u64 = 36;
pub const SYS_SETENV: u64 = 37;
pub const SYS_ENVLIST: u64 = 38;
pub const SYS_READKEY: u64 = 39;
pub const SYS_SCREEN_BLIT: u64 = 40;
pub const SYS_SCREEN_CURSOR: u64 = 41;
pub const SYS_SCREEN_DIMS: u64 = 42;
pub const SYS_GETUID: u64 = 43;
pub const SYS_SETUID: u64 = 44;
pub const SYS_SECCOMP: u64 = 45;
pub const SYS_TLS_CONNECT: u64 = 46;
pub const SYS_TLS_SEND: u64 = 47;
pub const SYS_TLS_RECV: u64 = 48;
pub const SYS_TLS_CLOSE: u64 = 49;

/// PIE placement window (a 512 GiB slice of L4[1]): where the loader randomizes a program's image
/// base (see [`aslr_base`]). This bounds *placement*, not pointer validity — a running process may
/// legitimately map (and pass the kernel pointers into) anywhere in the low canonical half.
const USER_REGION_START: u64 = 0x80_0000_0000;
/// A user vaddr is valid iff `0x1000 <= a < USER_ADDR_END` — the low canonical half.
/// (Page 0 stays unmapped as a null guard; the high half is kernel-only.) Syscall pointer
/// arguments must fall inside `[0x1000, USER_ADDR_END)` so a program can never trick the kernel
/// into reading or writing kernel memory on its behalf.
pub const USER_ADDR_END: u64 = 0x0000_8000_0000_0000; // == (KERNEL_L4_START as u64) << 39
/// Cap on a single syscall's user buffer, so a bogus length can't run the kernel off into
/// unmapped memory or spin forever.
const MAX_SYSCALL_BUF: u64 = 1 << 20;

/// Conventional load address for the built-in demo programs (a static, non-PIE layout).
pub const DEMO_LOAD_ADDR: u64 = 0x80_0000_0000;
/// Where a loaded program's user stack tops out (also under L4[1]), and its size. Programs keep
/// large working buffers in static (BSS) memory rather than on the stack (see `pkg` and the text
/// coreutils), so a modest stack suffices.
const USER_STACK_TOP: u64 = 0x0000_00F0_0000_0000;
const USER_STACK_PAGES: u64 = 16;

static EXIT_CODE: AtomicU64 = AtomicU64::new(0);
/// The exit code of the most recent preemptible userspace thread to call `exit` (see
/// [`crate::sched::thread::spawn_user`]). Lets a supervisor observe a thread's result even though
/// the thread simply terminates rather than returning a value.
static LAST_USER_EXIT: AtomicU64 = AtomicU64::new(u64::MAX);

/// The exit code recorded by the most recently exited preemptible userspace thread.
pub fn last_user_exit() -> u64 {
    LAST_USER_EXIT.load(Ordering::SeqCst)
}

/// Per-core record of the exit code of the last preemptible userspace thread to exit *on that
/// core*. Lets a test on one core observe several user threads finishing in parallel on others.
const MAX_APIC: usize = 256;
static LAST_USER_EXIT_BY_CORE: [AtomicU64; MAX_APIC] =
    [const { AtomicU64::new(u64::MAX) }; MAX_APIC];

/// The exit code of the last preemptible userspace thread that exited on the core with APIC id
/// `apic_id` (`u64::MAX` if none has).
pub fn last_user_exit_on(apic_id: u8) -> u64 {
    LAST_USER_EXIT_BY_CORE[apic_id as usize].load(Ordering::SeqCst)
}

/// A process-table entry. `exit` is `None` while the process runs, `Some(code)` once it exits.
/// `detached` marks a fire-and-forget process ([`spawn_orphan`]) that no one will `wait` on, so
/// the reaper drops its entry when it reclaims the address space; a process someone waits on
/// (`run_program` / `SYS_SPAWN_ASYNC`) is instead removed by the collector, so its result survives
/// until then.
#[derive(Clone, Copy)]
struct ProcEntry {
    exit: Option<u64>,
    detached: bool,
    /// A thread blocked in `wait` on this process, as a scheduler `(core, slot)` handle. Set while
    /// a waiter is parked; the process's exit wakes it (see [`proc_set_exit`]). At most one waiter
    /// (the spawn/wait model has one parent per child).
    waiter: Option<(u8, usize)>,
    /// The pid of the process that created this one (0 = none). Set for Linux `fork`/`clone`
    /// children so `wait4(-1)` (wait for *any* child) can find them; the native spawn/wait model
    /// always waits on a specific pid and leaves this 0.
    parent: u64,
}

lazy_static! {
    /// The process table: pid → [`ProcEntry`]. An entry is created at spawn and removed when the
    /// process is reaped, so the table stays bounded under churn. This replaces an earlier fixed
    /// `pid % 4096` array, which aliased any two pids 4096 apart — a real hazard once a long-lived
    /// server churns that many processes.
    ///
    /// **Locking:** taken both from syscalls (interrupts off) and from preemptible pollers that
    /// busy-wait on [`process_exit_code`]. So — like the per-core scheduler lock — every
    /// acquisition must hold interrupts off for its whole (short) critical section: otherwise a
    /// timer tick could preempt a poller mid-lock and hand the CPU to a syscall that spins on the
    /// same lock, deadlocking the core. [`with_table`] enforces that.
    static ref PROC_TABLE: Mutex<BTreeMap<u64, ProcEntry>> = Mutex::new(BTreeMap::new());
}

/// Run `f` with the process table locked and interrupts off (see the locking note on `PROC_TABLE`).
fn with_table<R>(f: impl FnOnce(&mut BTreeMap<u64, ProcEntry>) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut PROC_TABLE.lock()))
}

/// Register `pid` as a live process. `detached` = fire-and-forget (no waiter will collect it).
/// Called at spawn, before the child can run.
fn proc_register(pid: u64, detached: bool) {
    with_table(|t| {
        t.insert(
            pid,
            ProcEntry {
                exit: None,
                detached,
                waiter: None,
                parent: 0,
            },
        )
    });
}

/// Record `pid`'s parent, so `wait4(-1)` can enumerate a process's children. Called right after
/// [`proc_register`] for a Linux `fork`/`clone` child.
fn proc_set_parent(pid: u64, parent: u64) {
    with_table(|t| {
        if let Some(e) = t.get_mut(&pid) {
            e.parent = parent;
        }
    });
}

/// Record process `pid`'s exit `code` and wake any thread blocked in `wait` on it. Upserts, so a
/// process spawned directly through the scheduler (not via a pre-registering launcher) still has
/// its result recorded for a `wait`/poll — matching the old always-record array.
fn proc_set_exit(pid: u64, code: u64) {
    // Record the exit and take out the waiter under the lock — atomically w.r.t. a waiter arming
    // itself (both hold PROC_TABLE), so the wakeup is never lost. Wake it *after* releasing the
    // lock (unblock touches the scheduler).
    let waiter = with_table(|t| {
        let entry = t
            .entry(pid)
            .and_modify(|e| e.exit = Some(code))
            .or_insert(ProcEntry {
                exit: Some(code),
                detached: false,
                waiter: None,
                parent: 0,
            });
        entry.waiter.take()
    });
    if let Some(handle) = waiter {
        crate::sched::thread::unblock(handle);
    }
}

/// Remove `pid` from the process table once its result has been collected, keeping the table
/// bounded. Idempotent.
fn proc_reap(pid: u64) {
    with_table(|t| t.remove(&pid));
}

/// Remove `pid` only if it is a detached (fire-and-forget) process — the reaper's cleanup path.
/// A process someone waits on is left for its collector, so its exit code isn't lost.
fn proc_reap_if_detached(pid: u64) {
    with_table(|t| {
        if t.get(&pid).is_some_and(|e| e.detached) {
            t.remove(&pid);
        }
    });
}

/// The exit code of process `pid`, or `None` if it has not exited yet (or was already reaped).
/// Non-destructive — lets a supervisor (or a test) poll a spawned process's result.
pub fn process_exit_code(pid: u64) -> Option<u64> {
    with_table(|t| t.get(&pid).and_then(|e| e.exit))
}

/// Number of processes currently tracked (live or exited-but-not-yet-reaped). For tests/inspection
/// — a bounded value under churn is what distinguishes the reaped map from an ever-growing one.
pub fn proc_table_len() -> usize {
    with_table(|t| t.len())
}

/// Block the calling thread until process `child_pid` exits, returning its exit code — or `None`
/// if there is no such process (already reaped, or never existed). Real blocking: the thread is
/// descheduled ([`crate::sched::thread::block_current`]) and the child's exit wakes it, rather than
/// spinning. The check-and-block is atomic w.r.t. the child's exit (both take `PROC_TABLE`), so a
/// child that exits just as its parent goes to sleep still delivers the wakeup.
fn wait_for(child_pid: u64) -> Option<u64> {
    enum Step {
        Exited(u64),
        Blocked,
        Gone,
    }
    loop {
        let step = with_table(|t| match t.get_mut(&child_pid) {
            None => Step::Gone,
            Some(e) => match e.exit {
                Some(code) => Step::Exited(code),
                None => {
                    // Arm the wakeup and mark ourselves blocked, both under this lock, before we
                    // release it — so the child's exit can't slip in between and be missed.
                    e.waiter = Some(crate::sched::thread::block_current());
                    Step::Blocked
                }
            },
        });
        match step {
            Step::Exited(code) => return Some(code),
            Step::Gone => return None,
            // We are marked blocked; yield to switch off the CPU. Re-check on wake (spurious wakes
            // are allowed): loop back and read the exit code.
            Step::Blocked => crate::sched::thread::yield_now(),
        }
    }
}

/// Reclaim the address spaces of exited **orphan** processes — those launched to run on their own
/// ([`spawn_orphan`] / `SYS_SPAWN_ASYNC`) with no launcher that frees them. As the scheduler
/// reclaims each orphan's finished thread it queues the CR3 (see
/// [`crate::sched::thread::take_dead_cr3s`]); here we free the private mappings and return the
/// frames to the allocator. Safe to call from any kernel wait/idle loop; a no-op when nothing is
/// pending. Non-orphan children (from `run_program`/`sys_spawn`) are freed by their launcher and
/// are never queued here, so this never double-frees them.
pub fn reap_dead() {
    // Reclaim off-CPU finished slots on ALL cores so a group whose LAST thread exited on a remote
    // core (a Cornerstone 3 clone-thread) has its orphan cr3 queued now, rather than lingering until
    // that core is next used. If a last-thread reaper is registered but still mid-exit (not yet
    // off-CPU), briefly wait for it: a reaper is registered at the very end of `terminate`, so its
    // next act is `exit()` and it goes off-CPU within microseconds — waiting here means its address
    // space is freed on THIS reap instead of lagging past the next process's allocation (which under
    // cross-core execution would otherwise leave two address spaces transiently live). Bounded, so a
    // wedged thread can never hang the reaper; `reclaim_finished_all` releases each per-core lock
    // between iterations, so the reaper's own core is never starved of the lock it needs to switch off.
    let mut spins = 0u32;
    loop {
        crate::sched::thread::reclaim_finished_all();
        if !crate::sched::thread::reapers_pending() || spins >= 20_000 {
            break;
        }
        spins += 1;
        for _ in 0..64 {
            core::hint::spin_loop();
        }
    }
    let dead = crate::sched::thread::take_dead_cr3s();
    if dead.is_empty() {
        return;
    }
    // Tgids whose address space we actually freed this pass (vs. re-queued): only these get dropped
    // from the process table below, so a re-queued entry's still-live process is left intact.
    let mut freed: Vec<u64> = Vec::new();
    crate::memory::with_global(|_m, fa, phys| {
        for (cr3, pid) in &dead {
            // The scheduler enqueues a shared cr3 only from the group's LAST thread's own off-CPU
            // finished-slot reclaim (`claim_last_thread_reaper` registers that thread as the reaper;
            // `queue_if_reaper` fires only when its slot is reclaimed, which is strictly after it
            // switched off cr3). By then the live-thread count is already 0, so the check below is
            // always satisfied and every entry frees on its first pass. The re-queue branch is an
            // intentional defensive self-heal that is UNREACHABLE under this design: were an entry
            // ever seen with a live sibling still on the cr3, we RE-QUEUE it (never drop) so a later
            // reap frees it once the count reaches 0 — silently dropping would leak the entire address
            // space (the leak this reclaim exists to prevent).
            if crate::process::as_live_threads(*cr3) != 0 {
                crate::sched::thread::requeue_dead_cr3(*cr3, *pid);
                continue;
            }
            // SAFETY: this cr3 was queued only from its last thread's own off-CPU reclaim, which runs
            // after that thread switched off cr3 — so the last user of the address space is provably
            // gone and its page table is loaded on no core. (Userspace threads never migrate, so the
            // reaper's finished slot is reclaimed on its own core, after its final switch.) Freeing its
            // private mappings is therefore sound.
            unsafe { crate::process::AddressSpace::from_cr3(*cr3, phys).free(fa) };
            freed.push(*pid);
        }
    });
    // Drop reaped *fire-and-forget* orphans from the process table too (they have no `wait` to
    // collect them). Orphans a parent still waits on keep their entry until that `wait` collects it.
    for pid in &freed {
        proc_reap_if_detached(*pid);
    }
}

/// Load and launch the program at `path` with argument line `args` as a fire-and-forget
/// concurrent process, returning its pid (`None` if it could not be loaded). Unlike
/// [`run_program`], the caller neither waits for nor frees the child: it is registered as an
/// orphan, so [`reap_dead`] reclaims its address space after it exits. For background/daemon
/// launches from kernel context.
pub fn spawn_orphan(path: &str, args: &str) -> Option<u64> {
    let elf = crate::fs::read(path).ok()?;
    let proc = crate::memory::with_global(|_m, fa, phys| {
        crate::process::Process::load_with_args(&elf, args, fa, phys)
    })??;
    // Register the orphan atomically w.r.t. this core so the child cannot run (and exit, and be
    // reclaimed) before its bookkeeping is in place. Its args already live on its stack.
    let pid = x86_64::instructions::interrupts::without_interrupts(|| {
        let pid = proc.spawn();
        proc_register(pid, true); // fire-and-forget: the reaper drops the entry, no waiter collects
        crate::fd::inherit(crate::sched::thread::current_tgid(), pid);
        crate::env::inherit(crate::sched::thread::current_tgid(), pid);
        crate::sched::thread::mark_orphan(pid);
        pid
    });
    Some(pid)
}

lazy_static! {
    /// The saved register state for each `fork`ed child that has not yet started, by pid. Populated
    /// by [`sys_fork`] before the child can run; [`take_fork_frame`] hands it to the child's first
    /// scheduling, which resumes it (see [`resume_fork`]) instead of entering a fresh program.
    static ref FORK_FRAMES: Mutex<BTreeMap<u64, TrapFrame>> = Mutex::new(BTreeMap::new());
}

/// Take the saved fork trap frame for `pid`, if this thread is a freshly `fork`ed child.
pub fn take_fork_frame(pid: u64) -> Option<ForkFrame> {
    FORK_FRAMES.lock().remove(&pid).map(ForkFrame)
}

/// Opaque handle to a forked child's saved registers (so [`crate::sched::thread`] can pass it from
/// [`take_fork_frame`] to [`resume_fork`] without naming the private [`TrapFrame`]).
pub struct ForkFrame(TrapFrame);

/// Resume a `fork`ed child at its parent's exact register state (with `rax` = 0). Never returns —
/// it iretqs into ring 3 at the instruction after the parent's `fork` call.
pub fn resume_fork(frame: ForkFrame) -> ! {
    // `f` lives on this kernel stack; `resume_user` points rsp at it and iretqs from it.
    let f = frame.0;
    // SAFETY: `f` is a full, valid trap frame (a copy of the parent's syscall frame with rax=0);
    // resume_user restores it and returns to ring 3 under the child's (already installed) CR3.
    unsafe { resume_user(&f) }
}

/// `fork()` → duplicate the calling process. Returns the child's pid to the parent and 0 to the
/// child. The child gets a copy-on-write clone of the parent's address space (pages are shared
/// read-only until either side writes) and resumes at the same point with its own pid namespace.
fn sys_fork(frame: &TrapFrame) -> u64 {
    let parent_cr3 = x86_64::registers::control::Cr3::read()
        .0
        .start_address()
        .as_u64();
    // Copy-on-write clone of the parent's address space.
    let child_cr3 = crate::memory::with_global(|_m, fa, phys| {
        crate::process::AddressSpace::from_cr3(parent_cr3, phys)
            .fork_cow(fa, phys)
            .map(|child| child.cr3())
    });
    let Some(Some(child_cr3)) = child_cr3 else {
        return u64::MAX;
    };
    // `fork_cow` turned the parent's writable pages read-only+COW; flush so its next write faults
    // and copies, instead of hitting the stale writable TLB entry.
    x86_64::instructions::tlb::flush_all();

    // The child resumes with the parent's registers, but fork returns 0 in the child.
    let mut child_frame = *frame;
    child_frame.rax = 0;
    // Spawn the child + record its frame/bookkeeping before it can run (interrupts masked, so the
    // queued thread can't start until this syscall returns). The child is an orphan the parent
    // collects with `wait`, exactly like SYS_SPAWN_ASYNC.
    x86_64::instructions::interrupts::without_interrupts(|| {
        let parent = crate::sched::thread::current_tgid();
        let pid = crate::sched::thread::spawn_user(child_cr3, frame.rip, frame.rsp);
        FORK_FRAMES.lock().insert(pid, child_frame);
        proc_register(pid, false);
        crate::fd::inherit(parent, pid); // the child inherits the parent's open descriptors
        crate::env::inherit(parent, pid); // …and its working directory
        crate::sched::thread::mark_orphan(pid);
        pid
    })
}

/// Linux `fork()` / `vfork()` — duplicate the calling **Linux** process, returning the child's pid
/// to the parent and (through the child's saved frame) 0 to the child. This is the native
/// copy-on-write [`sys_fork`] plus the Linux-personality state a child must inherit: it becomes a
/// Linux process ([`crate::linux::fork_child`] duplicates its fd table and program-break / mmap
/// bookkeeping), keeps the parent's cwd, and — critically — carries over the parent's `%fs` thread
/// pointer, because musl touches `errno` (which lives in TLS) the instant `fork` returns.
pub(crate) fn linux_fork(frame: &TrapFrame) -> u64 {
    let parent_cr3 = x86_64::registers::control::Cr3::read()
        .0
        .start_address()
        .as_u64();
    let child_cr3 = crate::memory::with_global(|_m, fa, phys| {
        crate::process::AddressSpace::from_cr3(parent_cr3, phys)
            .fork_cow(fa, phys)
            .map(|child| child.cr3())
    });
    let Some(Some(child_cr3)) = child_cr3 else {
        return (-crate::linux::ENOMEM) as u64;
    };
    x86_64::instructions::tlb::flush_all();

    let mut child_frame = *frame;
    child_frame.rax = 0; // fork returns 0 in the child
    let parent_fsbase = crate::sched::thread::current_fsbase();
    x86_64::instructions::interrupts::without_interrupts(|| {
        let parent = crate::sched::thread::current_tgid();
        let pid = crate::sched::thread::spawn_user(child_cr3, frame.rip, frame.rsp);
        FORK_FRAMES.lock().insert(pid, child_frame);
        proc_register(pid, false);
        proc_set_parent(pid, parent);
        crate::linux::fork_child(parent, pid); // Linux personality + duplicate fd table + brk/mmap
        crate::env::inherit(parent, pid); // cwd + uid
        crate::sched::thread::set_pid_fsbase(pid, parent_fsbase); // child's TLS pointer
        crate::sched::thread::mark_orphan(pid);
        pid
    })
}

/// Linux `clone(flags, child_stack, ptid, ctid, tls)`. Two shapes:
///
/// - **No `CLONE_VM`** — musl implements `fork()` as `clone(SIGCHLD, 0)`, a clone with a private
///   (copy-on-write) address space: routed to [`linux_fork`] unchanged.
/// - **`CLONE_VM`** (the pthread case — musl sends `0x3D0F00`) — a **thread**: it *shares* the
///   caller's address space, fd table and thread group, running on its own `child_stack` with its
///   own `tid` and `%fs` (`tls`, per `CLONE_SETTLS`). This is where two threads first run under one
///   `cr3`. The child is built fork-shaped (a copy of the caller's frame with `rax = 0`, so it
///   returns 0 from `clone`) but resumes on `child_stack` (musl primed it with the thread entry),
///   and the address space is **not** cloned. `SETTID`/`CLEARTID` flags write the new tid / register
///   the join word (all 4-byte `int`s). Returns the new `tid` to the parent.
pub(crate) fn linux_clone(
    frame: &mut TrapFrame,
    flags: u64,
    child_stack: u64,
    ptid: u64,
    ctid: u64,
    tls: u64,
) -> u64 {
    const CLONE_VM: u64 = 0x0000_0100;
    const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
    const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

    // A non-`CLONE_VM` clone is a fork (private, copy-on-write address space).
    if flags & CLONE_VM == 0 {
        return linux_fork(frame);
    }

    // A thread needs its own stack: musl always passes one, and without it the child would run on the
    // parent's stack and corrupt it.
    if child_stack == 0 {
        return (-crate::linux::EINVAL) as u64;
    }

    let cr3 = x86_64::registers::control::Cr3::read()
        .0
        .start_address()
        .as_u64();
    let tgid = crate::sched::thread::current_tgid();

    // Fork-shaped child frame, but on its own stack: same registers/rip as the caller, `rax = 0`
    // (the child's `clone` returns 0), `rsp = child_stack`. The address space is SHARED, not cloned.
    let mut child = *frame;
    child.rax = 0;
    child.rsp = child_stack;

    // One more live thread sharing this address space, so it outlives every sibling's exit and is
    // freed only by the last thread out (§3.5).
    crate::process::as_add_thread(cr3);

    // Place the new thread on a DIFFERENT physical core than the leader's (real parallelism — Cornerstone
    // 3), least-loaded among online peers. `spawn_thread_on` stashes the child's returns-twice resume
    // frame in `FORK_FRAMES` (the closure below) BEFORE the slot becomes runnable, so the target core —
    // whose timer our local `without_interrupts` does NOT mask — can never schedule it frameless. The
    // single-core path masked the local timer across spawn+stash; cross-core needs stash-before-install.
    let leader_core = crate::apic::local::id() as u8;
    let target = crate::sched::runtime::pick_clone_core(leader_core);
    let tid = crate::sched::thread::spawn_thread_on(target, cr3, tgid, tls, |tid| {
        FORK_FRAMES.lock().insert(tid, child);
    });

    // SETTID / CLEARTID. A tid is a 32-bit `int`, so every write is exactly 4 bytes (an 8-byte write
    // would clobber the adjacent word). All targets live in the shared address space, active now, so
    // the validated user-write path resolves against the right CR3.
    if flags & CLONE_PARENT_SETTID != 0 && ptid != 0 {
        write_user(ptid, &(tid as u32).to_le_bytes());
    }
    if flags & CLONE_CHILD_SETTID != 0 && ctid != 0 {
        write_user(ctid, &(tid as u32).to_le_bytes());
    }
    if flags & CLONE_CHILD_CLEARTID != 0 {
        // On the child's exit, write 0 to `*ctid` and (Cornerstone 4) `FUTEX_WAKE` it — how a joiner
        // observes the thread's death.
        crate::linux::set_thread_clear_child_tid(tid, ctid);
    }

    tid // the parent gets the new thread's tid
}

/// Encode an exit `code` as a Linux `wait`-status word and write it to `wstatus` (if non-null).
/// We treat every exit as a normal termination — `WIFEXITED` true, `WEXITSTATUS` = the low byte —
/// which is what a shell reads back as `$?` (a signal-killed child already carries `128 + signo`).
fn write_wstatus(wstatus: u64, code: u64) {
    if wstatus != 0 {
        let status = (code & 0xff) << 8;
        write_user(wstatus, &status.to_le_bytes());
    }
}

/// Linux `wait4(pid, wstatus, options, rusage)` — reap a child and report its status. A specific
/// `pid > 0` blocks efficiently on that child ([`wait_for`]); `pid <= 0` ("any child") polls the
/// process table for a finished child of the caller, yielding between checks. `WNOHANG` returns 0
/// immediately when no child has exited. Returns the reaped child's pid, or `-ECHILD` when the
/// caller has no matching child.
pub(crate) fn linux_wait4(parent: u64, wpid_arg: u64, wstatus: u64, options: u64) -> u64 {
    const WNOHANG: u64 = 1;
    let wpid = wpid_arg as i64;
    if wpid > 0 {
        // Wait on one specific child.
        let child = wpid as u64;
        if options & WNOHANG != 0 {
            return match process_exit_code(child) {
                Some(code) => {
                    write_wstatus(wstatus, code);
                    proc_reap(child);
                    child
                }
                None => {
                    // Still running → 0; unknown pid → ECHILD.
                    if with_table(|t| t.contains_key(&child)) {
                        0
                    } else {
                        (-crate::linux::ECHILD) as u64
                    }
                }
            };
        }
        match wait_for(child) {
            Some(code) => {
                write_wstatus(wstatus, code);
                proc_reap(child);
                child
            }
            None => (-crate::linux::ECHILD) as u64,
        }
    } else {
        // Wait on *any* child of `parent`.
        loop {
            let exited = with_table(|t| {
                t.iter()
                    .find(|(_, e)| e.parent == parent && e.exit.is_some())
                    .map(|(pid, e)| (*pid, e.exit.unwrap()))
            });
            if let Some((cpid, code)) = exited {
                write_wstatus(wstatus, code);
                proc_reap(cpid);
                return cpid;
            }
            let has_children = with_table(|t| t.values().any(|e| e.parent == parent));
            if !has_children {
                return (-crate::linux::ECHILD) as u64;
            }
            if options & WNOHANG != 0 {
                return 0;
            }
            reap_dead();
            crate::sched::thread::yield_now();
        }
    }
}

/// Read a NULL-terminated array of C-string pointers (an `argv`/`envp` vector) from user memory.
fn read_user_str_array(mut ptr: u64) -> Vec<alloc::string::String> {
    let mut out = Vec::new();
    if ptr == 0 {
        return out;
    }
    for _ in 0..4096 {
        let Some(slot) = user_bytes(ptr, 8) else {
            break;
        };
        let p = rd_u64(slot, 0);
        if p == 0 {
            break;
        }
        match crate::linux::read_cstr(p) {
            Some(s) => out.push(s),
            None => break,
        }
        ptr += 8;
    }
    out
}

/// Linux `execve(path, argv, envp)` — replace the calling process's image with the program at
/// `path`, keeping its pid, open descriptors and cwd. A fresh address space is built for the new
/// image ([`crate::process::build_linux_image`]); the running thread is switched onto it, the old
/// image's frames are freed, and the register frame is reset to the new entry point (the loader has
/// already placed `argc`/`argv`/`envp`/auxv on the new stack). On success this "returns" into the
/// new program; on failure it sets `rax = -errno` and the original program continues.
pub(crate) fn linux_execve(frame: &mut TrapFrame, path_ptr: u64, argv_ptr: u64, envp_ptr: u64) {
    let Some(path) = crate::linux::read_cstr(path_ptr) else {
        frame.rax = (-crate::linux::EFAULT) as u64;
        return;
    };
    let argv = read_user_str_array(argv_ptr);
    let envp = read_user_str_array(envp_ptr);
    let Ok(elf) = crate::fs::read(&path) else {
        frame.rax = (-crate::linux::ENOENT) as u64;
        return;
    };
    if elf.len() < 4 || elf[0..4] != *b"\x7fELF" {
        frame.rax = (-crate::linux::ENOEXEC) as u64;
        return;
    }
    let argv_refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let envp_refs: Vec<&str> = envp.iter().map(|s| s.as_str()).collect();
    let built = crate::memory::with_global(|_m, fa, phys| {
        crate::process::Process::build_linux_image(&elf, &argv_refs, &envp_refs, &path, fa, phys)
    });
    let Some(Some((new_cr3, entry, stack_top, brk))) = built else {
        frame.rax = (-crate::linux::ENOMEM) as u64;
        return;
    };
    let pid = crate::sched::thread::current_tgid();
    let old_cr3 = x86_64::registers::control::Cr3::read()
        .0
        .start_address()
        .as_u64();
    // Descriptors marked close-on-exec must not survive into the new image.
    crate::linux::vfs_close_cloexec(pid);
    // Adopt the new image on this thread, atomically w.r.t. preemption: load its CR3, tell the
    // scheduler to reload *that* on future switches, restart the program break, and drop the TLS
    // pointer (the new image sets its own via arch_prctl).
    x86_64::instructions::interrupts::without_interrupts(|| {
        let frame_phys = PhysFrame::containing_address(x86_64::PhysAddr::new(new_cr3));
        unsafe {
            x86_64::registers::control::Cr3::write(
                frame_phys,
                x86_64::registers::control::Cr3Flags::empty(),
            )
        };
        crate::sched::thread::set_current_cr3(new_cr3);
        crate::linux::reset_for_exec(pid, brk);
        crate::sched::thread::set_current_fsbase(0);
    });
    x86_64::instructions::tlb::flush_all();
    // The old image is no longer mapped on any core (single thread, already switched off it) — free
    // its private frames. INVARIANT: `execve` today runs only on a single-threaded process
    // (multithreaded `execve` must first reap the other threads — a later stage), and this thread
    // never dropped its own live-thread count (execve does not call `as_thread_exiting`; it just
    // switched CR3 to `new_cr3`), so `old_cr3`'s count is EXACTLY 1 here. The assert fires if a
    // threaded `execve` is ever added without first reaping the siblings, before this frees an address
    // space out from under a running one.
    debug_assert!(
        crate::process::as_live_threads(old_cr3) == 1,
        "execve expected a single-threaded old address space (count 1); a live sibling remains (cr3 {old_cr3:#x})"
    );
    crate::memory::with_global(|_m, fa, phys| unsafe {
        crate::process::AddressSpace::from_cr3(old_cr3, phys).free(fa)
    });
    // Reset the register frame: SysV entry state is all-zero GPRs (rdx = 0 = "no atexit handler"),
    // with rip/rsp at the new program's entry and stack.
    frame.rax = 0;
    frame.rbx = 0;
    frame.rcx = 0;
    frame.rdx = 0;
    frame.rsi = 0;
    frame.rdi = 0;
    frame.rbp = 0;
    frame.r8 = 0;
    frame.r9 = 0;
    frame.r10 = 0;
    frame.r11 = 0;
    frame.r12 = 0;
    frame.r13 = 0;
    frame.r14 = 0;
    frame.r15 = 0;
    frame.rip = entry;
    frame.rsp = stack_top;
}

/// Maximum userspace nesting depth: a program may `spawn` a child, which may spawn its own, up
/// to this many levels of ring-3-within-a-syscall.
const MAX_NEST: usize = 8;
/// A stack of setjmp buffers (rbx, rbp, r12..r15, rsp, rip), one per nested [`run_at`], so a
/// child's `exit` long-jumps back to *its* launcher rather than the outermost one.
static mut KJMP: [[u64; 8]; MAX_NEST] = [[0; 8]; MAX_NEST];
/// Current userspace nesting depth (number of live `run_at` frames). Only one run-tree exists at
/// a time — userspace is non-preemptible and entered from a single point — so this is not shared
/// across concurrent contexts.
static NEST_DEPTH: AtomicUsize = AtomicUsize::new(0);

/// Pointer to nesting frame `d`'s setjmp buffer.
fn kjmp(d: usize) -> *mut u64 {
    // SAFETY: `d` is bounded by MAX_NEST at every call site; taking a raw pointer into the
    // static array forms no reference to it.
    unsafe { core::ptr::addr_of_mut!(KJMP[d]) as *mut u64 }
}

/// Per-nesting-level kernel syscall stacks. Level `d`'s program makes its syscalls on `RSP0`
/// pointed here, so a child (level `d+1`) never overwrites its parent's in-flight syscall frame.
const NEST_STACK_SIZE: usize = 0x4000; // 16 KiB per level
static mut NEST_STACKS: [[u8; NEST_STACK_SIZE]; MAX_NEST] = [[0; NEST_STACK_SIZE]; MAX_NEST];

/// Top (highest address) of nesting level `d`'s kernel syscall stack.
fn nest_stack_top(d: usize) -> VirtAddr {
    // SAFETY: `d < MAX_NEST` at every call site; address-of forms no reference to the static.
    let base = unsafe { core::ptr::addr_of!(NEST_STACKS[d]) as u64 };
    VirtAddr::new(base + NEST_STACK_SIZE as u64)
}

/// The trap frame a syscall builds on the kernel (privilege) stack: the general-purpose
/// registers we save/restore, then the CPU's interrupt frame. Field order matches the push
/// order in `syscall_entry`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct TrapFrame {
    pub(crate) r15: u64,
    pub(crate) r14: u64,
    pub(crate) r13: u64,
    pub(crate) r12: u64,
    pub(crate) rbp: u64,
    pub(crate) rbx: u64,
    pub(crate) r11: u64,
    pub(crate) r10: u64,
    pub(crate) r9: u64,
    pub(crate) r8: u64,
    pub(crate) rcx: u64,
    pub(crate) rdx: u64,
    pub(crate) rsi: u64,
    pub(crate) rdi: u64,
    pub(crate) rax: u64,
    // CPU-pushed interrupt frame:
    pub(crate) rip: u64,
    pub(crate) cs: u64,
    pub(crate) rflags: u64,
    pub(crate) rsp: u64,
    pub(crate) ss: u64,
}

core::arch::global_asm!(
    // int 0x80 entry: save the user GP registers into a trap frame, call the dispatcher with a
    // pointer to it, then restore (rax now holds the return value) and iretq back to ring 3.
    ".global syscall_entry",
    "syscall_entry:",
    "  push rax",
    "  push rdi",
    "  push rsi",
    "  push rdx",
    "  push rcx",
    "  push r8",
    "  push r9",
    "  push r10",
    "  push r11",
    "  push rbx",
    "  push rbp",
    "  push r12",
    "  push r13",
    "  push r14",
    "  push r15",
    "  mov rdi, rsp", // &TrapFrame
    "  call syscall_dispatch",
    "  pop r15",
    "  pop r14",
    "  pop r13",
    "  pop r12",
    "  pop rbp",
    "  pop rbx",
    "  pop r11",
    "  pop r10",
    "  pop r9",
    "  pop r8",
    "  pop rcx",
    "  pop rdx",
    "  pop rsi",
    "  pop rdi",
    "  pop rax",
    "  iretq",
    // resume_user(frame: *const TrapFrame) -> !: point rsp at a full trap frame, restore every GP
    // register from it, and iretq into ring 3. Used to launch a `fork`ed child at exactly the
    // parent's saved register state (with rax already set to 0).
    ".global resume_user",
    "resume_user:",
    "  mov rsp, rdi",  // rsp = &TrapFrame (r15 slot at the bottom)
    "  mov eax, 0x1b", // user_data selector (RPL 3) — match enter_ring3 so the child's DS/ES are
    "  mov ds, ax",    // the user segments, not whatever the kernel thread held (iretq loads only
    "  mov es, ax",    // CS/SS). Benign in 64-bit flat mode but keeps the entry paths consistent.
    "  pop r15",
    "  pop r14",
    "  pop r13",
    "  pop r12",
    "  pop rbp",
    "  pop rbx",
    "  pop r11",
    "  pop r10",
    "  pop r9",
    "  pop r8",
    "  pop rcx",
    "  pop rdx",
    "  pop rsi",
    "  pop rdi",
    "  pop rax",
    "  iretq",
    // blos_setjmp(buf) -> u64: save callee-saved + rsp + return addr; returns 0.
    ".global blos_setjmp",
    "blos_setjmp:",
    "  mov r8, [rsp]",
    "  mov [rdi + 56], r8", // return address
    "  mov [rdi + 0], rbx",
    "  mov [rdi + 8], rbp",
    "  mov [rdi + 16], r12",
    "  mov [rdi + 24], r13",
    "  mov [rdi + 32], r14",
    "  mov [rdi + 40], r15",
    "  lea r8, [rsp + 8]", // caller's rsp after ret
    "  mov [rdi + 48], r8",
    "  xor eax, eax",
    "  ret",
    // blos_longjmp(buf, val) -> !: restore the saved context, making blos_setjmp return `val`.
    ".global blos_longjmp",
    "blos_longjmp:",
    "  mov rbx, [rdi + 0]",
    "  mov rbp, [rdi + 8]",
    "  mov r12, [rdi + 16]",
    "  mov r13, [rdi + 24]",
    "  mov r14, [rdi + 32]",
    "  mov r15, [rdi + 40]",
    "  mov rsp, [rdi + 48]",
    "  mov rax, rsi",
    "  jmp [rdi + 56]",
);

// Ring-3 selectors, fixed by the GDT layout in `gdt.rs` (user_data at index 3, user_code at
// index 4), both with RPL 3. The `syscall_entry_fast` stub hard-codes them into the trap frame it
// builds; `syscall_init` asserts they still match `gdt::selectors()`.
const USER_CS: u64 = 0x23; // user_code: (4 << 3) | 3
const USER_SS: u64 = 0x1b; // user_data: (3 << 3) | 3

// Byte offsets into the packed TSS the stub reaches through GS after `swapgs` (which loads GS.base
// with this core's TSS base — see `gdt::init`). RSP0 is the kernel privilege stack; RSP1 is unused
// (we never enter ring 1), so the stub borrows it as scratch for the user RSP.
const TSS_RSP0_OFF: u32 = 4;
const TSS_RSP1_OFF: u32 = 12;

core::arch::global_asm!(
    // `syscall` fast-path entry. On entry (ring 3 → ring 0 via the `syscall` instruction):
    //   rcx = user return RIP, r11 = user RFLAGS, rax = number, rdi/rsi/rdx/r10 = args,
    //   IF cleared by SFMASK (so this runs non-preemptibly), and RSP is still the *user* stack —
    //   `syscall` performs no stack switch. rcx and r11 are the only scratch registers.
    // We find this core's kernel stack (the TSS's RSP0) by pointing GS at the TSS base stashed in
    // KERNEL_GS_BASE (`swapgs`), switch to it, build the exact same TrapFrame the int 0x80 stub
    // does, restore GS, call the shared dispatcher, then return to ring 3 with sysretq. Reading
    // RSP0 live from the TSS means this works whether or not the per-cpu (GS) block is installed,
    // and always uses the current thread's / nested run's kernel stack.
    ".global syscall_entry_fast",
    "syscall_entry_fast:",
    "  swapgs",                        // GS.base = this core's TSS base
    "  mov gs:[{rsp1}], rsp",          // stash user rsp in the unused TSS RSP1 slot
    "  mov rsp, gs:[{rsp0}]",          // switch to the kernel stack (TSS RSP0)
    // CPU-frame tail of TrapFrame (ss, rsp, rflags, cs, rip), pushed high→low. cs/ss are only for
    // layout — the dispatcher ignores them and sysret takes CS/SS from STAR.
    "  push {uss}",
    "  push qword ptr gs:[{rsp1}]",    // user rsp
    "  push r11",                      // user rflags
    "  push {ucs}",
    "  push rcx",                      // user return rip
    "  swapgs",                        // restore GS.base (kernel per-cpu, or 0 if uninstalled)
    // 15 GP registers, TrapFrame order (rax at the top … r15 at rsp):
    "  push rax",
    "  push rdi",
    "  push rsi",
    "  push rdx",
    "  push rcx",
    "  push r8",
    "  push r9",
    "  push r10",
    "  push r11",
    "  push rbx",
    "  push rbp",
    "  push r12",
    "  push r13",
    "  push r14",
    "  push r15",
    "  mov rdi, rsp", // &TrapFrame
    "  call syscall_dispatch",
    "  pop r15",
    "  pop r14",
    "  pop r13",
    "  pop r12",
    "  pop rbp",
    "  pop rbx",
    "  pop r11",
    "  pop r10",
    "  pop r9",
    "  pop r8",
    "  pop rcx",
    "  pop rdx",
    "  pop rsi",
    "  pop rdi",
    "  pop rax", // return value the dispatcher wrote
    // rsp now points at the saved rip; restore rip→rcx, rflags→r11, and the user rsp for sysretq.
    "  pop rcx",    // user rip
    "  add rsp, 8", // skip cs
    "  pop r11",    // user rflags
    "  pop rsp",    // user rsp
    "  sysretq",
    rsp0 = const TSS_RSP0_OFF,
    rsp1 = const TSS_RSP1_OFF,
    ucs = const USER_CS,
    uss = const USER_SS,
);

extern "C" {
    fn syscall_entry();
    fn syscall_entry_fast();
    fn resume_user(frame: *const TrapFrame) -> !;
    fn blos_setjmp(buf: *mut u64) -> u64;
    fn blos_longjmp(buf: *mut u64, val: u64) -> !;
}

/// Enable the `syscall`/`sysret` fast path on the calling core. `syscall` is far cheaper than the
/// `int 0x80` trap: it takes no IDT lookup and no automatic stack switch, jumping straight to
/// `LSTAR` with the user RIP/RFLAGS in rcx/r11. We program:
/// - **STAR** with the kernel/user segment selectors (our GDT lays user_data before user_code
///   exactly as sysret requires);
/// - **LSTAR** with the entry stub;
/// - **SFMASK** to clear IF (syscalls run non-preemptibly, matching the int 0x80 gate), plus DF /
///   TF / AC / NT for a clean kernel entry;
/// - **EFER.SCE** to turn the instructions on.
///
/// Must run on every core (the MSRs are per-logical-CPU). Idempotent.
pub fn syscall_init() {
    use x86_64::registers::model_specific::{Efer, EferFlags, LStar, SFMask, Star};
    use x86_64::registers::rflags::RFlags;

    let sel = gdt::selectors();
    assert_eq!(sel.user_code.0 as u64, USER_CS, "user CS selector mismatch");
    assert_eq!(sel.user_data.0 as u64, USER_SS, "user SS selector mismatch");
    Star::write(
        sel.user_code,
        sel.user_data,
        sel.kernel_code,
        sel.kernel_data,
    )
    .expect("STAR segment selectors are laid out for syscall/sysret");
    LStar::write(VirtAddr::new(syscall_entry_fast as *const () as u64));
    SFMask::write(
        RFlags::INTERRUPT_FLAG
            | RFlags::DIRECTION_FLAG
            | RFlags::TRAP_FLAG
            | RFlags::ALIGNMENT_CHECK
            | RFlags::NESTED_TASK,
    );
    // SAFETY: SCE only enables the syscall/sysret instructions; STAR/LSTAR/SFMASK are set above,
    // and the read-modify-write preserves LME/LMA/NXE. Idempotent.
    unsafe {
        Efer::update(|f| f.insert(EferFlags::SYSTEM_CALL_EXTENSIONS));
    }
}

/// Address of the `int 0x80` syscall entry stub, for installing the IDT gate.
pub fn syscall_entry_addr() -> u64 {
    syscall_entry as *const () as u64
}

/// `write(fd, buf, len)` → bytes written, or `u64::MAX` on error. Routed through the process's
/// descriptor table, so `fd` 1/2 go to the console but a redirected `fd` goes to its file.
fn sys_write(fd: u64, ptr: u64, len: u64) -> u64 {
    let Some(data) = user_bytes(ptr, len) else {
        return u64::MAX;
    };
    let pid = crate::sched::thread::current_tgid();
    crate::fd::write(pid, fd as usize, data).map_or(u64::MAX, |n| n as u64)
}

/// `open(path, path_len, flags)` → a new descriptor, or `u64::MAX` on error. A relative `path` is
/// resolved against the process's working directory.
fn sys_open(path_ptr: u64, path_len: u64, flags: u64) -> u64 {
    let Some(path) = user_path(path_ptr, path_len) else {
        return u64::MAX;
    };
    let pid = crate::sched::thread::current_tgid();
    let path = crate::env::resolve(pid, path);
    crate::fd::open(pid, &path, flags).map_or(u64::MAX, |fd| fd as u64)
}

/// `close(fd)` → 0 on success, `u64::MAX` if it was not open.
fn sys_close(fd: u64) -> u64 {
    let pid = crate::sched::thread::current_tgid();
    if crate::fd::close(pid, fd as usize) {
        0
    } else {
        u64::MAX
    }
}

/// `read(fd, buf, cap)` → bytes read (0 = EOF / no input), or `u64::MAX` on a bad descriptor.
fn sys_read(fd: u64, buf_ptr: u64, buf_cap: u64) -> u64 {
    let Some(dst) = user_bytes_mut(buf_ptr, buf_cap) else {
        return u64::MAX;
    };
    let pid = crate::sched::thread::current_tgid();
    crate::fd::read(pid, fd as usize, dst).map_or(u64::MAX, |n| n as u64)
}

/// `lseek(fd, offset, whence)` → the new offset, or `u64::MAX` on error. `offset` is a signed i64.
fn sys_lseek(fd: u64, offset: u64, whence: u64) -> u64 {
    let pid = crate::sched::thread::current_tgid();
    crate::fd::lseek(pid, fd as usize, offset as i64, whence).map_or(u64::MAX, |o| o as u64)
}

/// `dup(fd)` → a new descriptor onto the same object, or `u64::MAX`.
fn sys_dup(fd: u64) -> u64 {
    let pid = crate::sched::thread::current_tgid();
    crate::fd::dup(pid, fd as usize).map_or(u64::MAX, |n| n as u64)
}

/// `dup2(oldfd, newfd)` → `newfd` now onto `oldfd`'s object, or `u64::MAX`.
fn sys_dup2(oldfd: u64, newfd: u64) -> u64 {
    let pid = crate::sched::thread::current_tgid();
    crate::fd::dup2(pid, oldfd as usize, newfd as usize).map_or(u64::MAX, |n| n as u64)
}

/// `pipe(fds)` → create a pipe and write its `[read_fd, write_fd]` (two little-endian u64s) into
/// the 16-byte user buffer at `fds`. Returns 0, or `u64::MAX` if the buffer is bad.
fn sys_pipe(fds_ptr: u64) -> u64 {
    let pid = crate::sched::thread::current_tgid();
    let (read, write) = crate::fd::pipe(pid);
    let Some(dst) = user_bytes_mut(fds_ptr, 16) else {
        return u64::MAX;
    };
    dst[0..8].copy_from_slice(&(read as u64).to_le_bytes());
    dst[8..16].copy_from_slice(&(write as u64).to_le_bytes());
    0
}

/// `sync()` → flush the filesystem's persistent overlay to disk (user data + installed programs);
/// returns bytes written, or `u64::MAX` if there is no disk or the write failed. This is what makes
/// a runtime install durable across reboot (see [`crate::boot_filesystem`]).
fn sys_sync() -> u64 {
    if !crate::blockfs::available() {
        return u64::MAX;
    }
    crate::blockfs::save().map_or(u64::MAX, |n| n as u64)
}

/// `sha256(data, len, out)` → hash `data` with SHA-256 and write the 32-byte digest to `out`.
/// Returns 0, or `u64::MAX` if either buffer is out of range. Lets `pkg` verify a download's
/// integrity against the kernel's known-answer-tested implementation ([`crate::crypto`]).
fn sys_sha256(data_ptr: u64, data_len: u64, out_ptr: u64) -> u64 {
    let Some(data) = user_bytes(data_ptr, data_len) else {
        return u64::MAX;
    };
    let Some(out) = user_bytes_mut(out_ptr, 32) else {
        return u64::MAX;
    };
    out.copy_from_slice(&crate::crypto::sha256(data));
    0
}

/// `mkdir(path, path_len)` → create the directory at `path`, including any missing parents (like
/// `mkdir -p`). Returns 0, or `u64::MAX` on a bad path.
fn sys_mkdir(path_ptr: u64, path_len: u64) -> u64 {
    let Some(path) = user_path(path_ptr, path_len) else {
        return u64::MAX;
    };
    let path = crate::env::resolve(crate::sched::thread::current_tgid(), path);
    crate::fs::mkdir_all(&path).map_or(u64::MAX, |()| 0)
}

/// `unlink(path, path_len)` → remove the file or empty directory at `path`. Returns 0, or
/// `u64::MAX` if it does not exist (or a directory is not empty).
fn sys_unlink(path_ptr: u64, path_len: u64) -> u64 {
    let Some(path) = user_path(path_ptr, path_len) else {
        return u64::MAX;
    };
    let path = crate::env::resolve(crate::sched::thread::current_tgid(), path);
    crate::fs::remove(&path).map_or(u64::MAX, |()| 0)
}

/// `chdir(path, path_len)` → change the process's working directory. Returns 0, or `u64::MAX` if
/// the target is not an existing directory (the cwd is left unchanged).
fn sys_chdir(path_ptr: u64, path_len: u64) -> u64 {
    let Some(path) = user_path(path_ptr, path_len) else {
        return u64::MAX;
    };
    let pid = crate::sched::thread::current_tgid();
    if crate::env::set_cwd(pid, path) {
        0
    } else {
        u64::MAX
    }
}

/// `getcwd(buf, cap)` → write the process's absolute working directory into `buf`; returns its
/// length (0 if it doesn't fit).
fn sys_getcwd(buf_ptr: u64, buf_cap: u64) -> u64 {
    let pid = crate::sched::thread::current_tgid();
    let cwd = crate::env::get_cwd(pid);
    let bytes = cwd.as_bytes();
    if bytes.len() as u64 > buf_cap {
        return 0;
    }
    let Some(dst) = user_bytes_mut(buf_ptr, bytes.len() as u64) else {
        return 0;
    };
    dst.copy_from_slice(bytes);
    bytes.len() as u64
}

/// `stat(path, path_len, out)` → write `path`'s metadata into the 24-byte buffer `out`
/// (`[0]` = 1 for a directory else 0; `[8..16]` = size, little-endian; `[16..24]` = mtime). Returns
/// 0, or `u64::MAX` if the path doesn't exist or the buffer is bad.
fn sys_stat(path_ptr: u64, path_len: u64, out_ptr: u64) -> u64 {
    let Some(path) = user_path(path_ptr, path_len) else {
        return u64::MAX;
    };
    let path = crate::env::resolve(crate::sched::thread::current_tgid(), path);
    let Ok(md) = crate::fs::stat(&path) else {
        return u64::MAX;
    };
    let Some(dst) = user_bytes_mut(out_ptr, 24) else {
        return u64::MAX;
    };
    dst.fill(0);
    dst[0] = (md.kind == crate::fs::FileKind::Dir) as u8;
    dst[8..16].copy_from_slice(&(md.size as u64).to_le_bytes());
    dst[16..24].copy_from_slice(&md.mtime.to_le_bytes());
    0
}

/// `getenv(name, name_len, buf, buf_cap)` → write the value of environment variable `name` into
/// `buf`; returns its length, or `u64::MAX` if the variable is unset (or doesn't fit).
fn sys_getenv(name_ptr: u64, name_len: u64, buf_ptr: u64, buf_cap: u64) -> u64 {
    let Some(name) = user_path(name_ptr, name_len) else {
        return u64::MAX;
    };
    let pid = crate::sched::thread::current_tgid();
    let Some(value) = crate::env::get_var(pid, name) else {
        return u64::MAX;
    };
    let bytes = value.as_bytes();
    if bytes.len() as u64 > buf_cap {
        return u64::MAX;
    }
    let Some(dst) = user_bytes_mut(buf_ptr, bytes.len() as u64) else {
        return u64::MAX;
    };
    dst.copy_from_slice(bytes);
    bytes.len() as u64
}

/// `setenv(name, name_len, val, val_len)` → set environment variable `name` to `val`. Returns 0,
/// or `u64::MAX` on a bad argument.
fn sys_setenv(name_ptr: u64, name_len: u64, val_ptr: u64, val_len: u64) -> u64 {
    let (Some(name), Some(val)) = (user_path(name_ptr, name_len), user_path(val_ptr, val_len))
    else {
        return u64::MAX;
    };
    crate::env::set_var(crate::sched::thread::current_tgid(), name, val);
    0
}

/// `envlist(buf, buf_cap)` → write every environment variable as `NAME=value\n` lines into `buf`;
/// returns the bytes written (truncated to `buf_cap`).
fn sys_envlist(buf_ptr: u64, buf_cap: u64) -> u64 {
    let pid = crate::sched::thread::current_tgid();
    let lines = crate::env::env_lines(pid);
    let n = core::cmp::min(lines.len() as u64, buf_cap);
    let Some(dst) = user_bytes_mut(buf_ptr, n) else {
        return 0;
    };
    dst.copy_from_slice(&lines.as_bytes()[..n as usize]);
    n
}

/// `rename(from, from_len, to, to_len)` → move/rename `from` to `to` (both resolved against the
/// process cwd). Returns 0, or `u64::MAX` on error (missing source, clobbering a directory, …).
fn sys_rename(from_ptr: u64, from_len: u64, to_ptr: u64, to_len: u64) -> u64 {
    let (Some(from), Some(to)) = (user_path(from_ptr, from_len), user_path(to_ptr, to_len)) else {
        return u64::MAX;
    };
    let pid = crate::sched::thread::current_tgid();
    let (from, to) = (crate::env::resolve(pid, from), crate::env::resolve(pid, to));
    crate::fs::rename(&from, &to).map_or(u64::MAX, |()| 0)
}

/// Validate that `[ptr, ptr+len)` lies wholly within the low canonical half (`[0x1000,
/// USER_ADDR_END)`), and view it as a slice. Returns `None` (→ the syscall reports an error) for
/// any out-of-range or oversized request.
pub(crate) fn user_bytes(ptr: u64, len: u64) -> Option<&'static [u8]> {
    if len > MAX_SYSCALL_BUF {
        return None;
    }
    let end = ptr.checked_add(len)?;
    if ptr < 0x1000 || end > USER_ADDR_END {
        return None;
    }
    // The range is in the low half, but a page inside it may be unmapped — dereferencing that
    // from a syscall (CPL 0) would panic the kernel, not fault the process. Confirm every page is
    // actually mapped and user-readable first, so a bad pointer becomes a syscall error instead.
    if !crate::process::user_range_mapped(ptr, len, false) {
        return None;
    }
    // SAFETY: the range is bounded, confined to the low half, and now verified mapped +
    // user-accessible in the current address space; the borrow lives only for this syscall.
    Some(unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) })
}

/// Mutable counterpart of [`user_bytes`], for syscalls that fill a user buffer.
pub(crate) fn user_bytes_mut(ptr: u64, len: u64) -> Option<&'static mut [u8]> {
    if len > MAX_SYSCALL_BUF {
        return None;
    }
    let end = ptr.checked_add(len)?;
    if ptr < 0x1000 || end > USER_ADDR_END {
        return None;
    }
    // As `user_bytes`, but the buffer is written: require every page mapped, user-accessible, and
    // writable (a COW page counts — the write fault is resolved by `cow_fault`). A read-only or
    // unmapped page is rejected here rather than faulting the kernel mid-write.
    if !crate::process::user_range_mapped(ptr, len, true) {
        return None;
    }
    // SAFETY: as `user_bytes`, verified writable, and the caller holds the only reference for the
    // syscall's span.
    Some(unsafe { core::slice::from_raw_parts_mut(ptr as *mut u8, len as usize) })
}

/// Read a user pointer/length pair as a UTF-8 path.
fn user_path(ptr: u64, len: u64) -> Option<&'static str> {
    core::str::from_utf8(user_bytes(ptr, len)?).ok()
}

/// `readfile(path, path_len, buf, buf_cap)` → bytes read, or `u64::MAX` on error.
fn sys_readfile(path_ptr: u64, path_len: u64, buf_ptr: u64, buf_cap: u64) -> u64 {
    let Some(path) = user_path(path_ptr, path_len) else {
        return u64::MAX;
    };
    let path = crate::env::resolve(crate::sched::thread::current_tgid(), path);
    let Ok(data) = crate::fs::read(&path) else {
        return u64::MAX;
    };
    let n = core::cmp::min(data.len() as u64, buf_cap);
    let Some(dst) = user_bytes_mut(buf_ptr, n) else {
        return u64::MAX;
    };
    dst.copy_from_slice(&data[..n as usize]);
    n
}

/// `writefile(path, path_len, data, data_len)` → bytes written, or `u64::MAX` on error.
fn sys_writefile(path_ptr: u64, path_len: u64, data_ptr: u64, data_len: u64) -> u64 {
    let Some(path) = user_path(path_ptr, path_len) else {
        return u64::MAX;
    };
    let Some(data) = user_bytes(data_ptr, data_len) else {
        return u64::MAX;
    };
    let path = crate::env::resolve(crate::sched::thread::current_tgid(), path);
    match crate::fs::write(&path, data) {
        Ok(()) => data_len,
        Err(_) => u64::MAX,
    }
}

/// `spawn(path, path_len)` → run the program at `path` to completion in its own isolated address
/// space and return its exit code (`u64::MAX` on error). Runs *nested*: the caller is a ring-3
/// program whose `spawn` syscall we are servicing, so this drops a level deeper and returns here.
fn sys_spawn(path_ptr: u64, path_len: u64) -> u64 {
    let Some(path) = user_path(path_ptr, path_len) else {
        return u64::MAX;
    };
    let path = crate::env::resolve(crate::sched::thread::current_tgid(), path);
    let Ok(elf) = crate::fs::read(&path) else {
        return u64::MAX;
    };
    // `argv[0]` = the path (this nested-spawn form carries no extra arguments).
    let loaded = crate::memory::with_global(|_mapper, fa, phys| {
        crate::process::Process::load_with_args(&elf, &path, fa, phys)
    });
    let Some(Some(child)) = loaded else {
        return u64::MAX;
    };
    let cr3 = child.cr3();
    let code = child.run(); // synchronous: returns with the parent's CR3 restored
                            // The child ran to completion and its CR3 is no longer active — reclaim its address space.
                            // INVARIANT: this nested child is single-threaded (`sys_spawn` loads a native program that
                            // cannot `clone` threads). The synchronous `run_at` model long-jumps out of `terminate`
                            // before it reaches `as_thread_exiting`, so the child's exit never decremented the count —
                            // it is EXACTLY 1 here (the creation count), even though the child is fully off-CPU. The
                            // assert guards against a future threaded launcher freeing a cr3 a sibling could still run on.
    debug_assert!(
        crate::process::as_live_threads(cr3) == 1,
        "sys_spawn expected a single-threaded child (synchronous count 1); a live sibling remains (cr3 {cr3:#x})"
    );
    crate::memory::with_global(|_m, fa, phys| {
        // SAFETY: the nested child has exited and its table is no longer loaded.
        unsafe { crate::process::AddressSpace::from_cr3(cr3, phys).free(fa) };
    });
    code
}

/// `spawn_async(path, path_len, args, args_len)` → load the program at `path` into its own address
/// space and hand it to the scheduler as a **concurrent** preemptible process, returning its pid
/// (0 on error). `args` is the whitespace-separated argument line the child reads via `SYS_ARGS`
/// (its `argv`); if empty, the path is used, so `argv[0]` is always set. Unlike [`sys_spawn`], the
/// child runs alongside the caller; use `wait` to collect its result.
fn sys_spawn_async(path_ptr: u64, path_len: u64, args_ptr: u64, args_len: u64) -> u64 {
    let Some(path) = user_path(path_ptr, path_len) else {
        return 0;
    };
    let path = crate::env::resolve(crate::sched::thread::current_tgid(), path);
    // Snapshot the args (or default to the path) before spawning, while still in the parent's
    // address space where the pointer is valid.
    let args_bytes: Vec<u8> = if args_len == 0 {
        path.as_bytes().to_vec()
    } else {
        match user_bytes(args_ptr, args_len) {
            Some(b) => b.to_vec(),
            None => return 0,
        }
    };
    let args = core::str::from_utf8(&args_bytes).unwrap_or(&path);
    let Ok(elf) = crate::fs::read(&path) else {
        return 0;
    };
    let loaded = crate::memory::with_global(|_mapper, fa, phys| {
        crate::process::Process::load_with_args(&elf, args, fa, phys)
    });
    let Some(Some(child)) = loaded else {
        return 0;
    };
    let pid = child.spawn();
    // Register + mark the child orphan *before returning to the caller* — safe because this core
    // runs the syscall with interrupts masked, so the child (queued here) cannot run or exit yet.
    // Its args already live on its own stack (SysV argc/argv). The parent collects the result with
    // `wait`, but nothing frees the child's address space, so the reaper reclaims it on exit.
    proc_register(pid, false); // the parent collects the result with `wait`
    crate::fd::inherit(crate::sched::thread::current_tgid(), pid); // child inherits our fds
    crate::env::inherit(crate::sched::thread::current_tgid(), pid); // …and our cwd
    crate::sched::thread::mark_orphan(pid);
    pid
}

/// `listdir(path, path_len, buf, buf_cap)` → write the directory's entries into `buf` as
/// newline-separated names (a trailing `/` marks subdirectories); returns bytes written, or
/// `u64::MAX` if `path` is not a directory.
fn sys_listdir(path_ptr: u64, path_len: u64, buf_ptr: u64, buf_cap: u64) -> u64 {
    let Some(path) = user_path(path_ptr, path_len) else {
        return u64::MAX;
    };
    let path = crate::env::resolve(crate::sched::thread::current_tgid(), path);
    let Ok(entries) = crate::fs::list(&path) else {
        return u64::MAX;
    };
    let mut out = Vec::new();
    for e in entries {
        out.extend_from_slice(e.name.as_bytes());
        if e.kind == crate::fs::FileKind::Dir {
            out.push(b'/');
        }
        out.push(b'\n');
    }
    let n = core::cmp::min(out.len() as u64, buf_cap);
    let Some(dst) = user_bytes_mut(buf_ptr, n) else {
        return u64::MAX;
    };
    dst.copy_from_slice(&out[..n as usize]);
    n
}

/// Run the program at `path` with argument line `args` to completion and return its exit code
/// (`None` if it couldn't be loaded). Kernel-callable (e.g. from the in-kernel shell): the child
/// runs as a preemptible process and the caller cooperatively waits. The caller must be a
/// scheduler thread with preemption enabled (so the child gets CPU); it blocks until the child
/// exits.
pub fn run_program(path: &str, args: &str) -> Option<u64> {
    let elf = crate::fs::read(path).ok()?;
    let proc = crate::memory::with_global(|_m, fa, phys| {
        crate::process::Process::load_with_args(&elf, args, fa, phys)
    })??;
    let cr3 = proc.cr3();
    // Spawn + register atomically w.r.t. this core, so the child can't run (or exit) before its
    // bookkeeping is in place. Its args already live on its stack (SysV argc/argv).
    let pid = x86_64::instructions::interrupts::without_interrupts(|| {
        let pid = proc.spawn();
        proc_register(pid, false); // we wait for and collect this child below
        crate::fd::inherit(crate::sched::thread::current_tgid(), pid);
        crate::env::inherit(crate::sched::thread::current_tgid(), pid);
        pid
    });
    // Block until the child exits (it wakes us on exit), then collect + drop its table entry.
    let code = wait_for(pid).unwrap_or(u64::MAX);
    proc_reap(pid);
    // The child ran on this core, and `terminate` runs with interrupts off, so by the time we
    // observe its exit it has fully switched off the CPU — its address space is inactive and safe
    // to reclaim. INVARIANT: this child is single-threaded (a `run_program` launch is its own group's
    // leader and the launcher waits on that one thread). Unlike `sys_spawn`, it runs as a real
    // preemptible thread, so its `terminate` reached `as_thread_exiting` and dropped the count 1 → 0
    // before waking us — it is EXACTLY 0 here. The assert guards against a future threaded launcher
    // freeing a cr3 a sibling could still run on.
    debug_assert!(
        crate::process::as_live_threads(cr3) == 0,
        "run_program expected the child's last thread to have exited (count 0); a live sibling remains (cr3 {cr3:#x})"
    );
    crate::memory::with_global(|_m, fa, phys| {
        // SAFETY: the child process has exited and its CR3 is no longer loaded on any core.
        unsafe { crate::process::AddressSpace::from_cr3(cr3, phys).free(fa) };
    });
    // Reclaim any orphan grandchildren the program left running that have since exited.
    reap_dead();
    Some(code)
}

/// `readkey()` → block until one keypress and return it: a Unicode scalar for a printable/control
/// key, or a `KEY_*` code for a navigation key (see [`crate::task::keyboard::read_key`]). The raw
/// input primitive for programs that do their own line editing / full-screen redraw.
fn sys_readkey() -> u64 {
    crate::task::keyboard::read_key()
}

/// `screen_blit(cells, len)` → paint the whole text screen from a row-major ASCII buffer. Returns
/// 0, or `u64::MAX` on a bad buffer. For full-screen programs (the text editor).
fn sys_screen_blit(ptr: u64, len: u64) -> u64 {
    let Some(cells) = user_bytes(ptr, len) else {
        return u64::MAX;
    };
    crate::vga_buffer::blit(cells);
    0
}

/// `screen_cursor(row, col)` → move the hardware text cursor. Always returns 0.
fn sys_screen_cursor(row: u64, col: u64) -> u64 {
    crate::vga_buffer::set_cursor(row as usize, col as usize);
    0
}

/// `screen_dims()` → the text screen size packed as `(rows << 32) | cols`.
fn sys_screen_dims() -> u64 {
    let (rows, cols) = crate::vga_buffer::screen_dims();
    (rows as u64) << 32 | cols as u64
}

/// `getuid()` → the calling process's user id (0 = root).
fn sys_getuid() -> u64 {
    crate::env::get_uid(crate::sched::thread::current_tgid()) as u64
}

/// `setuid(uid)` → change the calling process's user id. Returns 0 on success, or `u64::MAX` if
/// not permitted (only root may change it; see [`crate::env::set_uid`]).
fn sys_setuid(uid: u64) -> u64 {
    let pid = crate::sched::thread::current_tgid();
    if crate::env::set_uid(pid, uid as u32) {
        0
    } else {
        u64::MAX
    }
}

/// `seccomp(mask)` → irreversibly restrict the calling process (and every child it later forks) to
/// the syscalls whose bit is set in `mask`; bit *n* permits syscall *n*. `SYS_EXIT` is always
/// permitted. After this returns, calling any other syscall terminates the process
/// ([`SECCOMP_EXIT_CODE`]). Returns 0 on success, or `u64::MAX` if a filter was already installed
/// (a sandbox can only be narrowed by a fresh child, never widened).
fn sys_seccomp(mask: u64) -> u64 {
    let pid = crate::sched::thread::current_tgid();
    if crate::env::set_filter(pid, mask) {
        0
    } else {
        u64::MAX
    }
}

/// `readline(buf, buf_cap)` → read a line of console input into the user buffer (no trailing
/// newline); returns its length.
fn sys_readline(buf_ptr: u64, buf_cap: u64) -> u64 {
    let Some(dst) = user_bytes_mut(buf_ptr, buf_cap) else {
        return 0;
    };
    crate::task::keyboard::read_line(dst) as u64
}

/// `wait(pid)` → block until the child process `pid` exits, then return its exit code. Blocking
/// is cooperative: the caller yields the CPU so the child (and everything else) makes progress,
/// re-checking each time it is rescheduled.
fn sys_wait(pid: u64) -> u64 {
    let code = wait_for(pid).unwrap_or(u64::MAX);
    proc_reap(pid); // collected — drop the table entry
    reap_dead(); // and reclaim any exited orphan siblings while we're here
    code
}

/// Pack an IPv4 address into a u64 (octet 0 in the low byte) for passing in a register.
fn ip_to_u32(ip: crate::net::Ipv4Addr) -> u64 {
    ip[0] as u64 | (ip[1] as u64) << 8 | (ip[2] as u64) << 16 | (ip[3] as u64) << 24
}

/// Unpack an IPv4 address from the low 32 bits of a register value.
fn u32_to_ip(v: u64) -> crate::net::Ipv4Addr {
    [v as u8, (v >> 8) as u8, (v >> 16) as u8, (v >> 24) as u8]
}

/// `ping(ip)` → 1 if the host answers an ICMP echo, else 0.
fn sys_ping(ip: u64) -> u64 {
    crate::net::ping(u32_to_ip(ip)) as u64
}

/// `dns(host, host_len)` → the resolved IPv4 packed into a u32, or 0 on failure.
fn sys_dns(host_ptr: u64, host_len: u64) -> u64 {
    let Some(host) = user_path(host_ptr, host_len) else {
        return 0;
    };
    crate::net::dns::resolve(host).map_or(0, ip_to_u32)
}

/// `tcp_connect(ip, port)` → a socket handle, or `u64::MAX` on failure.
fn sys_tcp_connect(ip: u64, port: u64) -> u64 {
    crate::net::socket::connect(u32_to_ip(ip), port as u16).map_or(u64::MAX, |h| h as u64)
}

/// `tcp_accept(port, timeout_ms)` → a socket handle for an accepted connection, or `u64::MAX` on
/// timeout.
fn sys_tcp_accept(port: u64, timeout_ms: u64) -> u64 {
    crate::net::socket::accept(port as u16, timeout_ms).map_or(u64::MAX, |h| h as u64)
}

/// `tcp_send(handle, buf, len)` → bytes sent, or `u64::MAX` for a bad handle.
fn sys_tcp_send(handle: u64, buf_ptr: u64, buf_len: u64) -> u64 {
    let Some(data) = user_bytes(buf_ptr, buf_len) else {
        return u64::MAX;
    };
    crate::net::socket::send(handle as usize, data).map_or(u64::MAX, |n| n as u64)
}

/// `tcp_recv(handle, buf, buf_cap, timeout_ms)` → bytes received (0 = none / timeout), or
/// `u64::MAX` for a bad handle.
fn sys_tcp_recv(handle: u64, buf_ptr: u64, buf_cap: u64, timeout_ms: u64) -> u64 {
    let Some(data) = crate::net::socket::recv(handle as usize, timeout_ms) else {
        return u64::MAX;
    };
    let n = core::cmp::min(data.len() as u64, buf_cap);
    let Some(dst) = user_bytes_mut(buf_ptr, n) else {
        return u64::MAX;
    };
    dst.copy_from_slice(&data[..n as usize]);
    n
}

/// `tls_connect(host_ptr, host_len, port)` → a TLS session handle, or `u64::MAX` on failure (DNS,
/// TCP connect, or the TLS 1.3 handshake).
fn sys_tls_connect(host_ptr: u64, host_len: u64, port: u64) -> u64 {
    let Some(host) = user_path(host_ptr, host_len) else {
        return u64::MAX;
    };
    let pid = crate::sched::thread::current_tgid();
    crate::tls::session::connect(pid, host, port as u16).unwrap_or(u64::MAX)
}

/// `tls_send(handle, buf, len)` → bytes sent, or `u64::MAX` for a bad/foreign handle or a send
/// failure.
fn sys_tls_send(handle: u64, buf_ptr: u64, buf_len: u64) -> u64 {
    let Some(data) = user_bytes(buf_ptr, buf_len) else {
        return u64::MAX;
    };
    let pid = crate::sched::thread::current_tgid();
    crate::tls::session::send(handle, pid, data).map_or(u64::MAX, |n| n as u64)
}

/// `tls_recv(handle, buf, buf_cap, timeout_ms)` → bytes received (0 = none / timeout, or a clean
/// close), or `u64::MAX` for a bad/foreign handle (or a fatal protocol error that leaves the
/// session unusable) — same convention as `sys_tcp_recv`: a live handle with nothing to report
/// yet is `0`, never `u64::MAX`.
fn sys_tls_recv(handle: u64, buf_ptr: u64, buf_cap: u64, timeout_ms: u64) -> u64 {
    let pid = crate::sched::thread::current_tgid();
    let Some(data) = crate::tls::session::recv(handle, pid, timeout_ms) else {
        return u64::MAX;
    };
    let n = core::cmp::min(data.len() as u64, buf_cap);
    let Some(dst) = user_bytes_mut(buf_ptr, n) else {
        return u64::MAX;
    };
    dst.copy_from_slice(&data[..n as usize]);
    n
}

/// Exit code recorded for a userspace program that the kernel terminated because of a fault
/// (e.g. a W^X violation or a bad memory access) — 128 + SIGSEGV, by convention.
pub const FAULT_EXIT_CODE: u64 = 139;

/// Exit code recorded for a program the kernel killed for calling a syscall its installed filter
/// forbids — 128 + SIGSYS, by convention. A denied syscall never returns to the program; the
/// process dies, so it can never continue past a call its sandbox disallowed.
pub const SECCOMP_EXIT_CODE: u64 = 159;

/// Terminate the currently running userspace program with exit `code` and never return. In the
/// synchronous (`run_at`) model it long-jumps back to the launcher; a preemptible thread records
/// its result (globally, per-core, per-pid) and asks the scheduler to drop it.
pub(crate) fn terminate(code: u64) -> ! {
    EXIT_CODE.store(code, Ordering::SeqCst);
    let depth = NEST_DEPTH.load(Ordering::SeqCst);
    if depth > 0 {
        // SAFETY: depth >= 1 here, and kjmp(depth-1) was populated by run_at.
        unsafe { blos_longjmp(kjmp(depth - 1), 1) };
    }
    LAST_USER_EXIT.store(code, Ordering::SeqCst);
    LAST_USER_EXIT_BY_CORE[crate::apic::local::id() as usize].store(code, Ordering::SeqCst);
    let tid = crate::sched::thread::current_tid();
    let pid = crate::sched::thread::current_tgid();
    // Whether this exiting thread is the LAST of its group — the one that runs the whole-process
    // teardown. A single-threaded process is trivially its own last thread (count 1 → 0). Determined
    // by the per-address-space live-thread count below; assume last until a sibling proves otherwise.
    let mut last_thread = true;
    if tid != 0 {
        // --- PER-THREAD cleanup (ALWAYS runs, last thread or not) ---
        // `clear_child_tid` (set by `set_tid_address` / `CLONE_CHILD_CLEARTID`): write 0 to the
        // thread's tid word in user memory so a joiner sees the thread has died. This runs while the
        // exiting thread's address space is still active (we have not switched off it yet), so the
        // validated user-write path resolves against the right CR3.
        if let Some(uaddr) = crate::linux::take_clear_child_tid(tid) {
            if uaddr != 0 {
                // The tid word is a 32-bit `int` (musl's `pthread.tid`, and what the futex/join wait
                // on), so write exactly 4 bytes — an 8-byte write would clobber the adjacent word.
                write_user(uaddr, &0u32.to_le_bytes());
                // Wake any `pthread_join` (or other) waiter futex-parked on this thread's tid word:
                // musl joins by `FUTEX_WAIT`ing on the joinee's tid until it reads 0 (just written).
                crate::linux::futex::futex_wake(uaddr, 1, 0xFFFF_FFFF);
            }
        }
        // Drop this thread from its address space's live-thread count. For a single-threaded process
        // this goes 1 → 0 (last thread); for a thread group the space survives until the last sibling
        // exits (count reaches 0). A non-last thread's exit must NOT tear down the shared process
        // state below (siblings still use the fd table / env / sockets / TLS / brk).
        let cr3 = x86_64::registers::control::Cr3::read()
            .0
            .start_address()
            .as_u64();
        last_thread = crate::process::as_thread_exiting(cr3) == 0;
    }
    if pid != 0 && last_thread {
        // --- WHOLE-PROCESS teardown (ONLY the last thread of the group) ---
        // Reclaim the process's kernel-side resources shared by every thread of the group: its open
        // sockets, TLS sessions, fd table, env/cwd, Linux brk/mmap/LINUX_PIDS, and its exit record.
        // Gated on `last_thread` so a sibling's exit never frees these out from under a still-running
        // thread.
        crate::net::socket::close_owned_by(pid);
        crate::tls::session::close_owned_by(pid);
        crate::fd::exit_process(pid);
        crate::env::exit_process(pid);
        crate::linux::exit_process(pid);
        // The shared address space itself must be freed by THIS thread — the uniquely-determined last
        // one out (it just drove the live-thread count to 0 above) — and only from its OWN off-CPU
        // reclaim. We are still ON the shared cr3 here (teardown ran against it, and `exit()` below
        // switches us off only at its `yield`), so we must NOT free it now. Instead register our tid
        // as the reaper: the scheduler queues the cr3 for [`reap_dead`] when it later reclaims this
        // thread's finished slot — which, because our own final yield skips our slot, happens strictly
        // after we have switched off cr3. This ties the free to the last thread being provably
        // off-CPU, so an earlier sibling's reclaim (which under multi-core execution can observe the
        // count reach 0 while we still run this teardown) can never queue and free the cr3 out from
        // under us. A no-op for non-orphan groups (freed synchronously by their launcher), so a shared
        // cr3 is freed exactly once, at last exit (no premature free, no double-free).
        //
        // Register the reaper BEFORE recording the exit code: a waiter that observes the exit (e.g.
        // `reap_dead`'s bounded wait, or `wait4`) is then guaranteed the reaper is already registered,
        // so it reclaims THIS group's address space promptly instead of racing the registration.
        crate::sched::thread::claim_last_thread_reaper(pid, tid);
        proc_set_exit(pid, code);
    }
    crate::sched::thread::exit();
}

/// Terminate the WHOLE thread group (`exit_group` / `_exit`): kill every sibling thread of the
/// caller's `tgid`, then exit this thread as the group's last — so the whole-process teardown in
/// [`terminate`] runs exactly once. This is musl's process exit (a program returning from `main`, or
/// calling `exit()`, funnels here). A sibling still running on another core can't be synchronously
/// reaped (full kill/signal delivery is a later stage); it is left to exit on its own and becomes the
/// true last thread then. Never returns.
pub(crate) fn terminate_group(code: u64) -> ! {
    let tgid = crate::sched::thread::current_tgid();
    if tgid != 0 {
        let cr3 = x86_64::registers::control::Cr3::read()
            .0
            .start_address()
            .as_u64();
        // Tombstone the siblings, then account for each: clear its join word and drop the shared
        // live-thread count, since a killed sibling never runs its own `terminate`.
        for sib in crate::sched::thread::kill_group_siblings(tgid) {
            if let Some(uaddr) = crate::linux::take_clear_child_tid(sib) {
                if uaddr != 0 {
                    write_user(uaddr, &0u32.to_le_bytes());
                    // Wake a `pthread_join` parked on this (killed) sibling's tid word (see above).
                    crate::linux::futex::futex_wake(uaddr, 1, 0xFFFF_FFFF);
                }
            }
            // A sibling killed before it was ever scheduled still holds its returns-twice resume
            // frame; take (and discard) it so the (now unreachable) entry does not linger.
            let _ = take_fork_frame(sib);
            crate::process::as_thread_exiting(cr3);
        }
    }
    // Exit this thread; with the siblings accounted for it is (now) the last, so `terminate` runs the
    // whole-process teardown.
    terminate(code)
}

/// Kill the current userspace program because it faulted in ring 3 — a page fault (W^X violation,
/// wild pointer, …) or a CPU exception (`#GP`/`#DE`/`#UD`/`#NM`/`#XM`; see [`crate::interrupts`]).
/// Called from the exception handlers; the process dies with [`FAULT_EXIT_CODE`] instead of taking
/// the kernel down with it. Routes through [`terminate_group`], not the per-thread [`terminate`]: an
/// unhandled fatal fault in one thread kills the WHOLE thread group (as Linux delivers a fatal
/// unhandled signal group-wide), so siblings never keep running on the now-inconsistent shared state
/// of a crashed process. For a single-threaded process `terminate_group` == `terminate` (no siblings
/// to kill), so this is a no-op change there. Never returns.
pub fn on_user_fault() -> ! {
    terminate_group(FAULT_EXIT_CODE)
}

/// The syscall dispatcher, called from `syscall_entry` with the user's saved registers.
#[no_mangle]
extern "C" fn syscall_dispatch(frame: &mut TrapFrame) {
    // Syscall filtering (seccomp-style): if any process has a filter installed, enforce this
    // process's allow-mask before dispatching. A forbidden syscall kills the process outright — it
    // never returns, so a sandboxed program cannot proceed past a call its filter denies. The
    // `any_filter` gate keeps the unfiltered hot path to a single atomic load.
    if crate::env::any_filter() {
        let pid = crate::sched::thread::current_tgid();
        if pid != 0 && !crate::env::syscall_allowed(pid, frame.rax) {
            terminate(SECCOMP_EXIT_CODE);
        }
    }
    // Linux personality: a process loaded from a Linux ELF carries Linux syscall numbers on the same
    // `syscall` instruction; route it to the Linux ABI. The `any` gate keeps native processes free.
    if crate::linux::any() {
        let pid = crate::sched::thread::current_tgid();
        if pid != 0 && crate::linux::is_linux(pid) {
            crate::linux::dispatch(frame);
            return;
        }
    }
    let ret = match frame.rax {
        SYS_EXIT => terminate(frame.rdi),
        SYS_WRITE => sys_write(frame.rdi, frame.rsi, frame.rdx),
        SYS_GETPID => crate::sched::thread::current_tgid(),
        SYS_GETTIME => crate::time::now_unix(),
        SYS_READFILE => sys_readfile(frame.rdi, frame.rsi, frame.rdx, frame.r10),
        SYS_WRITEFILE => sys_writefile(frame.rdi, frame.rsi, frame.rdx, frame.r10),
        SYS_SPAWN => sys_spawn(frame.rdi, frame.rsi),
        SYS_GETCPU => crate::apic::local::id() as u64,
        SYS_SPAWN_ASYNC => sys_spawn_async(frame.rdi, frame.rsi, frame.rdx, frame.r10),
        SYS_WAIT => sys_wait(frame.rdi),
        SYS_READLINE => sys_readline(frame.rdi, frame.rsi),
        // SYS_ARGS retired: a process reads its argv from its stack (SysV argc/argv), not a syscall.
        SYS_LISTDIR => sys_listdir(frame.rdi, frame.rsi, frame.rdx, frame.r10),
        SYS_PING => sys_ping(frame.rdi),
        SYS_DNS => sys_dns(frame.rdi, frame.rsi),
        SYS_TCP_CONNECT => sys_tcp_connect(frame.rdi, frame.rsi),
        SYS_TCP_SEND => sys_tcp_send(frame.rdi, frame.rsi, frame.rdx),
        SYS_TCP_RECV => sys_tcp_recv(frame.rdi, frame.rsi, frame.rdx, frame.r10),
        SYS_TCP_CLOSE => {
            crate::net::socket::close(frame.rdi as usize);
            0
        }
        SYS_TCP_ACCEPT => sys_tcp_accept(frame.rdi, frame.rsi),
        SYS_TLS_CONNECT => sys_tls_connect(frame.rdi, frame.rsi, frame.rdx),
        SYS_TLS_SEND => sys_tls_send(frame.rdi, frame.rsi, frame.rdx),
        SYS_TLS_RECV => sys_tls_recv(frame.rdi, frame.rsi, frame.rdx, frame.r10),
        SYS_TLS_CLOSE => {
            crate::tls::session::close(frame.rdi, crate::sched::thread::current_tgid());
            0
        }
        SYS_FORK => sys_fork(frame),
        SYS_OPEN => sys_open(frame.rdi, frame.rsi, frame.rdx),
        SYS_CLOSE => sys_close(frame.rdi),
        SYS_READ => sys_read(frame.rdi, frame.rsi, frame.rdx),
        SYS_LSEEK => sys_lseek(frame.rdi, frame.rsi, frame.rdx),
        SYS_DUP => sys_dup(frame.rdi),
        SYS_DUP2 => sys_dup2(frame.rdi, frame.rsi),
        SYS_PIPE => sys_pipe(frame.rdi),
        SYS_SYNC => sys_sync(),
        SYS_SHA256 => sys_sha256(frame.rdi, frame.rsi, frame.rdx),
        SYS_MKDIR => sys_mkdir(frame.rdi, frame.rsi),
        SYS_UNLINK => sys_unlink(frame.rdi, frame.rsi),
        SYS_CHDIR => sys_chdir(frame.rdi, frame.rsi),
        SYS_GETCWD => sys_getcwd(frame.rdi, frame.rsi),
        SYS_STAT => sys_stat(frame.rdi, frame.rsi, frame.rdx),
        SYS_RENAME => sys_rename(frame.rdi, frame.rsi, frame.rdx, frame.r10),
        SYS_GETENV => sys_getenv(frame.rdi, frame.rsi, frame.rdx, frame.r10),
        SYS_SETENV => sys_setenv(frame.rdi, frame.rsi, frame.rdx, frame.r10),
        SYS_ENVLIST => sys_envlist(frame.rdi, frame.rsi),
        SYS_READKEY => sys_readkey(),
        SYS_SCREEN_BLIT => sys_screen_blit(frame.rdi, frame.rsi),
        SYS_SCREEN_CURSOR => sys_screen_cursor(frame.rdi, frame.rsi),
        SYS_SCREEN_DIMS => sys_screen_dims(),
        SYS_GETUID => sys_getuid(),
        SYS_SETUID => sys_setuid(frame.rdi),
        SYS_SECCOMP => sys_seccomp(frame.rdi),
        _ => u64::MAX, // ENOSYS
    };
    frame.rax = ret;
}

/// Enter ring 3 at `entry` with stack `user_stack` and the given RFLAGS. Never returns (the
/// program leaves ring 3 only via a syscall or, if RFLAGS has IF set, a timer preemption).
unsafe fn enter_ring3(entry: u64, user_stack: u64, rflags: u64) -> ! {
    let sel = gdt::selectors();
    let cs = sel.user_code.0 as u64;
    let ss = sel.user_data.0 as u64;
    core::arch::asm!(
        "mov ds, {ss:x}",
        "mov es, {ss:x}",
        "push {ss}",       // SS
        "push {rsp}",      // RSP
        "push {rflags}",   // RFLAGS
        "push {cs}",       // CS
        "push {entry}",    // RIP
        // Zero every general-purpose register (except RSP, which now points at the iretq frame we
        // just pushed) so a FRESH program enters ring 3 with a well-defined register state — the
        // SysV entry contract (only RSP defined; RDX = 0 means "no atexit handler to register"),
        // exactly as a real OS's `execve` does. The iretq frame is already on the (kernel) stack, so
        // the operand registers below have served their purpose and are safe to clobber. Without this,
        // a fresh thread inherited whatever leftover values happened to be in these registers, so a
        // program that reads a register it never set (e.g. a demo relying on r10 = 0 for a syscall
        // arg) behaved nondeterministically — a latent hazard that any unrelated codegen shift could
        // trip. (Fork/clone resume through `resume_user`, which restores a saved frame, not here.)
        "xor eax, eax",
        "xor ebx, ebx",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor edi, edi",
        "xor ebp, ebp",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "xor r12d, r12d",
        "xor r13d, r13d",
        "xor r14d, r14d",
        "xor r15d, r15d",
        "iretq",
        ss = in(reg) ss,
        rsp = in(reg) user_stack,
        rflags = in(reg) rflags,
        cs = in(reg) cs,
        entry = in(reg) entry,
        options(noreturn),
    );
}

/// Enter ring 3 **preemptibly** (interrupts enabled): the LAPIC timer can force a context
/// switch out of this program mid-execution, and the scheduler resumes it later. Used by a
/// userspace thread ([`crate::sched::thread::spawn_user`]); the scheduler has already installed
/// this thread's CR3 and privilege (RSP0) stack before calling here. Never returns to the caller.
///
/// # Safety
/// `entry`/`user_stack` must point into the current process's mapped, user-accessible pages.
pub unsafe fn enter_user_preemptible(entry: u64, user_stack: u64) -> ! {
    // RFLAGS: reserved bit 1 + IF (0x200) → interrupts enabled in ring 3.
    enter_ring3(entry, user_stack, 0x202)
}

/// A loaded, ready-to-run user image.
pub struct UserImage {
    pub entry: u64,
    pub stack_top: u64,
}

/// Enter ring 3 at `entry`/`stack_top` under the *current* address space and return the exit
/// code. The caller must have interrupts disabled (ring 3 runs non-preemptibly); this returns
/// with interrupts still disabled, since the `exit` long-jump doesn't restore RFLAGS. Used by
/// [`run`] (single address space) and by `process::Process::run` (after switching CR3).
pub fn run_at(entry: u64, stack_top: u64) -> u64 {
    let depth = NEST_DEPTH.fetch_add(1, Ordering::SeqCst);
    assert!(depth < MAX_NEST, "userspace nesting too deep");
    // Give this level its own syscall (RSP0) stack, so a program we go on to `spawn` can't
    // clobber the stack frame of the syscall we're servicing. Restore the previous RSP0 after.
    let prev_rsp0 = gdt::privilege_stack();
    gdt::set_privilege_stack(nest_stack_top(depth));
    // SAFETY: blos_setjmp saves this kernel context into our frame; `exit` (or a child's exit)
    // long-jumps back here. kjmp(depth) is a distinct buffer per nesting level.
    let jumped = unsafe { blos_setjmp(kjmp(depth)) };
    if jumped == 0 {
        // SAFETY: entry/stack come from a validated ELF mapped user-accessible. IF clear (0x002)
        // → this program runs non-preemptibly and leaves ring 3 only through a syscall.
        unsafe { enter_ring3(entry, stack_top, 0x002) };
    }
    gdt::set_privilege_stack(prev_rsp0);
    NEST_DEPTH.fetch_sub(1, Ordering::SeqCst);
    EXIT_CODE.load(Ordering::SeqCst)
}

/// Run a loaded image in ring 3 (in the current address space) and return its exit code.
/// Interrupts are disabled around the ring-3 excursion and restored to the caller's state.
pub fn run(image: &UserImage) -> u64 {
    let irqs_were_on = x86_64::instructions::interrupts::are_enabled();
    x86_64::instructions::interrupts::disable();
    let code = run_at(image.entry, image.stack_top);
    if irqs_were_on {
        x86_64::instructions::interrupts::enable();
    }
    code
}

/// Map `pages` fresh, zeroed, user-accessible pages starting at `base` (page-aligned), executable
/// and writable. `phys_offset` reaches the frames to zero them.
/// Map `pages` fresh, zeroed, user-accessible pages at `base` with the given protection `flags`
/// (which must include PRESENT | USER_ACCESSIBLE). Pages already mapped are left as-is.
pub(crate) fn map_user_range(
    mapper: &mut OffsetPageTable,
    fa: &mut impl FrameAllocator<Size4KiB>,
    phys_offset: u64,
    base: u64,
    pages: u64,
    flags: PageTableFlags,
) {
    for i in 0..pages {
        let addr = base + i * 0x1000;
        let page: Page<Size4KiB> = Page::containing_address(VirtAddr::new(addr));
        // Skip if already mapped (overlapping segments).
        if mapper.translate_page(page).is_ok() {
            continue;
        }
        let frame: PhysFrame = fa.allocate_frame().expect("out of frames for user page");
        // SAFETY: zeroing the fresh frame via the physical mapping, then mapping it at a page
        // in the user range that we just confirmed is unmapped.
        unsafe {
            core::ptr::write_bytes(
                (phys_offset + frame.start_address().as_u64()) as *mut u8,
                0,
                4096,
            );
            mapper
                .map_to(page, frame, flags, fa)
                .expect("user map_to")
                .flush();
        }
    }
}

pub(crate) fn rd_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
pub(crate) fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
pub(crate) fn rd_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// Load a static ELF64 executable into user memory and set up a user stack carrying `args` as the
/// SysV `argc`/`argv` (whitespace-separated; `argv[0]` is the first word). Returns the image, or
/// `None` if the ELF is malformed / not an x86-64 executable.
pub fn load_elf(
    elf: &[u8],
    mapper: &mut OffsetPageTable,
    fa: &mut impl FrameAllocator<Size4KiB>,
    phys_offset: u64,
    args: &str,
) -> Option<UserImage> {
    if elf.len() < 64 || &elf[0..4] != b"\x7FELF" || elf[4] != 2 || elf[5] != 1 {
        return None; // not ELF, not 64-bit, or not little-endian
    }
    if rd_u16(elf, 18) != 0x3E {
        return None; // not x86-64
    }
    let phoff = rd_u64(elf, 32) as usize;
    let phentsize = rd_u16(elf, 54) as usize;
    let phnum = rd_u16(elf, 56) as usize;

    // ASLR: a position-independent executable (ET_DYN = 3) is relocated to a **random base inside
    // the placement window (L4[1])** — we shift every address by `delta` and apply its
    // R_X86_64_RELATIVE relocations. `delta` is chosen so the image's lowest page lands at a random
    // page-aligned address in L4[1], well clear of the stack. The whole low half is now private to
    // the process, so any low-half base would be valid; L4[1] is simply the conventional slot. A
    // fixed executable
    // (ET_EXEC = 2, the hand-assembled demos) loads at its link address (delta 0).
    let is_pie = rd_u16(elf, 16) == 3;
    let delta = if is_pie {
        let mut min_v = u64::MAX;
        for i in 0..phnum {
            let ph = phoff + i * phentsize;
            if ph + 56 <= elf.len() && rd_u32(elf, ph) == 1 {
                min_v = min_v.min(rd_u64(elf, ph + 16));
            }
        }
        aslr_base().wrapping_sub(min_v & !0xFFF)
    } else {
        0
    };
    // SECURITY: bound the entry point to the low canonical half. A non-canonical entry would `#GP`
    // the later `iretq` in `enter_ring3` *in ring 0* → kernel panic (DoS); a kernel-half entry would
    // hand ring 3 a kernel address. The checked add also refuses a wrapping `e_entry + delta`.
    let entry = rd_u64(elf, 24).checked_add(delta)?;
    if !(0x1000..USER_ADDR_END).contains(&entry) {
        return None; // entry point escapes the low canonical half
    }

    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if ph + 56 > elf.len() || rd_u32(elf, ph) != 1 {
            continue; // only PT_LOAD (type 1)
        }
        let pflags = rd_u32(elf, ph + 4);
        let offset = rd_u64(elf, ph + 8) as usize;
        let vaddr = rd_u64(elf, ph + 16).checked_add(delta)?; // final address, no wrap of p_vaddr + delta
        let filesz = rd_u64(elf, ph + 32) as usize;
        let memsz = rd_u64(elf, ph + 40);

        // SECURITY: bound every segment's final placement to the low canonical half (defense in
        // depth, mirroring the Linux loader in `crate::linux::load`). A segment that landed in the
        // kernel high half would let `copy_to_user` overwrite kernel memory through the physical
        // map; a non-canonical address would panic `VirtAddr::new` downstream. The checked adds
        // also refuse a wrapping `p_vaddr + delta` or `vaddr + memsz`.
        let seg_end = vaddr.checked_add(memsz)?; // no overflow of vaddr + memsz
        if vaddr < 0x1000 || seg_end > USER_ADDR_END {
            return None; // segment escapes the low canonical half — reject the whole load
        }

        // W^X: honour the segment's flags — writable only if PF_W (0x2), executable only if PF_X
        // (0x1). A writable segment is therefore mapped non-executable, and code non-writable.
        let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        if pflags & 0x2 != 0 {
            flags |= PageTableFlags::WRITABLE;
        }
        if pflags & 0x1 == 0 {
            flags |= PageTableFlags::NO_EXECUTE;
        }

        let page_base = vaddr & !0xFFF;
        let pages = (vaddr + memsz).div_ceil(0x1000) - page_base / 0x1000;
        map_user_range(mapper, fa, phys_offset, page_base, pages, flags);
        // Copy the file-backed part page-by-page *through the physical map*: the target pages
        // live in `mapper`'s address space, which may not be the current CR3 (a process is
        // mapped before its CR3 is loaded), so writing via `vaddr` directly would fault.
        let src = elf.get(offset..offset + filesz)?;
        let mut copied = 0usize;
        while copied < filesz {
            let va = vaddr + copied as u64;
            let page_off = (va & 0xFFF) as usize;
            let n = core::cmp::min(filesz - copied, 0x1000 - page_off);
            let phys = mapper.translate_addr(VirtAddr::new(va))?;
            // SAFETY: `phys` is the frame backing this user page (just mapped writable); the
            // physical map makes it reachable regardless of the active address space.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src[copied..].as_ptr(),
                    (phys_offset + phys.as_u64()) as *mut u8,
                    n,
                );
            }
            copied += n;
        }
    }

    // Apply the PIE's relocations against the chosen base (no-op for a fixed ET_EXEC image).
    if is_pie {
        apply_relocations(elf, mapper, phys_offset, delta)?;
    }

    // A user stack just below USER_STACK_TOP — writable and non-executable (W^X).
    let stack_base = USER_STACK_TOP - USER_STACK_PAGES * 0x1000;
    let stack_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::NO_EXECUTE;
    map_user_range(
        mapper,
        fa,
        phys_offset,
        stack_base,
        USER_STACK_PAGES,
        stack_flags,
    );
    // Lay out argc/argv on the freshly mapped stack; the returned rsp is where `_start` reads them.
    let stack_top = build_arg_stack(mapper, phys_offset, args);
    Some(UserImage { entry, stack_top })
}

/// Choose a random, page-aligned base address for a position-independent program, inside the user
/// window (L4[1] = `USER_REGION_START`) so each exec places the image somewhere different (ASLR).
/// Entropy is the timestamp counter mixed with a monotonically increasing salt (so two loads at
/// nearly the same instant still differ). The 16 GiB range sits just above `USER_REGION_START`,
/// far below the user stack, so the image + its relocations always stay in the private user slot.
fn aslr_base() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static SALT: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
    // SAFETY: RDTSC is always available on x86-64 and has no side effects.
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    let mut x = tsc ^ SALT.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    // xorshift64* mix.
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    x = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
    // 16 GiB of range in 4 KiB steps (~22 bits of entropy), page-aligned, above the region start.
    USER_REGION_START + (x % 0x40_0000) * 0x1000
}

/// Apply a position-independent executable's `R_X86_64_RELATIVE` relocations after it has been
/// mapped at base offset `delta`. Reads the relocation table from the ELF's `PT_DYNAMIC`
/// (`DT_RELA`/`DT_RELASZ`) and patches each target through the physical map (the pages live in
/// `mapper`'s address space, not necessarily the current CR3): `*(r_offset+delta) = r_addend+delta`.
fn apply_relocations(
    elf: &[u8],
    mapper: &mut OffsetPageTable,
    phys_offset: u64,
    delta: u64,
) -> Option<()> {
    let phoff = rd_u64(elf, 32) as usize;
    let phentsize = rd_u16(elf, 54) as usize;
    let phnum = rd_u16(elf, 56) as usize;

    // Collect PT_LOAD segments (to map a vaddr back to a file offset) and locate PT_DYNAMIC.
    let mut loads: Vec<(u64, usize, usize)> = Vec::new();
    let mut dyn_off = 0usize;
    let mut dyn_size = 0usize;
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if ph + 56 > elf.len() {
            break;
        }
        match rd_u32(elf, ph) {
            1 => loads.push((
                rd_u64(elf, ph + 16),
                rd_u64(elf, ph + 8) as usize,
                rd_u64(elf, ph + 32) as usize,
            )),
            2 => {
                dyn_off = rd_u64(elf, ph + 8) as usize;
                dyn_size = rd_u64(elf, ph + 32) as usize;
            }
            _ => {}
        }
    }
    if dyn_off == 0 {
        return Some(()); // no dynamic section — nothing to relocate
    }

    // Walk the .dynamic array for the relocation table's location/size/entry-size.
    let mut rela_vaddr = 0u64;
    let mut rela_sz = 0usize;
    let mut rela_ent = 24usize;
    let mut o = dyn_off;
    while o + 16 <= dyn_off + dyn_size && o + 16 <= elf.len() {
        let tag = rd_u64(elf, o);
        let val = rd_u64(elf, o + 8);
        match tag {
            0 => break,                   // DT_NULL
            7 => rela_vaddr = val,        // DT_RELA
            8 => rela_sz = val as usize,  // DT_RELASZ
            9 => rela_ent = val as usize, // DT_RELAENT
            _ => {}
        }
        o += 16;
    }
    if rela_vaddr == 0 || rela_sz == 0 || rela_ent == 0 {
        return Some(());
    }

    // The table's vaddr is a link-time (pre-delta) address; find its file offset.
    let rela_off = vaddr_to_offset(&loads, rela_vaddr)?;
    for i in 0..rela_sz / rela_ent {
        let e = rela_off + i * rela_ent;
        if e + 24 > elf.len() {
            break;
        }
        let r_offset = rd_u64(elf, e);
        let r_info = rd_u64(elf, e + 8);
        let r_addend = rd_u64(elf, e + 16);
        if r_info & 0xFFFF_FFFF != 8 {
            continue; // only R_X86_64_RELATIVE (type 8)
        }
        // SECURITY: bound the relocation target to the low canonical half BEFORE touching the
        // physical map. `r_offset` comes straight from the attacker-controlled relocation table, so
        // an unbounded `target` would let a crafted PIE patch 8 bytes of live kernel memory through
        // the writable physical map (bypassing the page's RO/NX), or panic `VirtAddr::new` on a
        // non-canonical address (DoS). The checked adds also refuse a wrapping `r_offset + delta`.
        let target = r_offset.checked_add(delta)?; // no wrap
        if target < 0x1000 || target.checked_add(8)? > USER_ADDR_END {
            return None; // relocation target escapes the low canonical half — reject the load
        }
        let phys = mapper.translate_addr(VirtAddr::new(target))?;
        // SAFETY: `phys` backs a mapped user page reachable via the physical map; 8 aligned bytes.
        unsafe {
            core::ptr::write_unaligned(
                (phys_offset + phys.as_u64()) as *mut u64,
                r_addend.wrapping_add(delta),
            );
        }
    }
    Some(())
}

/// Map a link-time virtual address to its offset in the ELF file, using the PT_LOAD table.
fn vaddr_to_offset(loads: &[(u64, usize, usize)], vaddr: u64) -> Option<usize> {
    for &(v, off, sz) in loads {
        if vaddr >= v && vaddr < v + sz as u64 {
            return Some(off + (vaddr - v) as usize);
        }
    }
    None
}

/// Lay out the SysV initial process stack at the top of the (already-mapped) user stack — `argc`,
/// the `argv[]` pointers + a NULL terminator, an empty `envp` (NULL), a minimal auxv (`AT_NULL`),
/// then the argument strings — and return the initial rsp: the 16-byte-aligned address of `argc`,
/// exactly where a program's `_start` finds its arguments. `args` is the whitespace-separated
/// command line; `argv[0]` is its first word (the program name).
fn build_arg_stack(mapper: &mut OffsetPageTable, phys_offset: u64, args: &str) -> u64 {
    let tokens: Vec<&str> = args.split_whitespace().collect();
    let argc = tokens.len();

    // Pack the argument strings ending at the stack top; remember each one's user address.
    let total: u64 = tokens.iter().map(|t| t.len() as u64 + 1).sum();
    let str_base = (USER_STACK_TOP - total) & !0xF;
    let mut strs: Vec<u8> = Vec::with_capacity(total as usize);
    let mut ptrs: Vec<u64> = Vec::with_capacity(argc);
    for t in &tokens {
        ptrs.push(str_base + strs.len() as u64);
        strs.extend_from_slice(t.as_bytes());
        strs.push(0);
    }

    // The pointer block below the strings: argc, argv[] + NULL, envp NULL, auxv AT_NULL (type,val).
    let words = 1 + (argc + 1) + 1 + 2;
    let rsp = (str_base - words as u64 * 8) & !0xF; // argc address, 16-aligned per the SysV ABI
    let mut block: Vec<u64> = Vec::with_capacity(words);
    block.push(argc as u64);
    block.extend_from_slice(&ptrs);
    block.push(0); // argv terminator
    block.push(0); // envp terminator
    block.push(0); // auxv AT_NULL type
    block.push(0); // auxv AT_NULL value

    // SAFETY: reinterpret the u64 words as bytes to copy them; the layout is exactly what the ABI
    // expects little-endian in memory.
    let block_bytes =
        unsafe { core::slice::from_raw_parts(block.as_ptr() as *const u8, block.len() * 8) };
    copy_to_user(mapper, phys_offset, rsp, block_bytes);
    copy_to_user(mapper, phys_offset, str_base, &strs);
    rsp
}

/// Copy `src` into the process's address space at user address `vaddr`, page by page through the
/// physical map — the target pages belong to `mapper`, which may not be the active CR3, so a direct
/// write through `vaddr` could fault. The range must be mapped writable (it lies in the user stack).
pub(crate) fn copy_to_user(mapper: &mut OffsetPageTable, phys_offset: u64, vaddr: u64, src: &[u8]) {
    let mut copied = 0usize;
    while copied < src.len() {
        let va = vaddr + copied as u64;
        let page_off = (va & 0xFFF) as usize;
        let n = core::cmp::min(src.len() - copied, 0x1000 - page_off);
        let phys = mapper
            .translate_addr(VirtAddr::new(va))
            .expect("user arg-stack page not mapped");
        // SAFETY: `phys` backs this just-mapped writable user page; the physical map reaches it
        // regardless of the active address space.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src[copied..].as_ptr(),
                (phys_offset + phys.as_u64()) as *mut u8,
                n,
            );
        }
        copied += n;
    }
}

/// The top of the user stack (used by the Linux loader).
pub(crate) fn user_stack_top() -> u64 {
    USER_STACK_TOP
}

/// Map the user stack range (writable, non-executable) — shared by the native and Linux loaders.
pub(crate) fn map_user_stack(
    mapper: &mut OffsetPageTable,
    fa: &mut impl FrameAllocator<Size4KiB>,
    phys_offset: u64,
) {
    let stack_base = USER_STACK_TOP - USER_STACK_PAGES * 0x1000;
    let flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::NO_EXECUTE;
    map_user_range(mapper, fa, phys_offset, stack_base, USER_STACK_PAGES, flags);
}

/// Write `data` into user memory at `vaddr` in the **current** address space (a syscall runs under
/// the calling process's CR3), validating the range is user-writable first. Returns success.
pub(crate) fn write_user(vaddr: u64, data: &[u8]) -> bool {
    match user_bytes_mut(vaddr, data.len() as u64) {
        Some(dst) => {
            dst.copy_from_slice(data);
            true
        }
        None => false,
    }
}

/// Build a Linux/SysV initial process stack for a static-PIE binary: the argument + environment
/// strings, an `AT_RANDOM` block and the executable path at the top, then the `auxv` (with
/// `AT_RANDOM`/`AT_EXECFN`/`AT_NULL` appended), `envp`, `argv`, and `argc` — with the returned rsp
/// (address of `argc`) 16-byte aligned exactly as `_start` expects. `auxv` holds the caller's
/// entries (AT_PHDR/PHNUM/…); this adds the pointer-bearing ones once the string addresses are known.
pub(crate) fn build_linux_stack(
    mapper: &mut OffsetPageTable,
    phys_offset: u64,
    stack_top: u64,
    argv: &[&str],
    envp: &[&str],
    auxv: &[(u64, u64)],
    path: &str,
) -> Option<u64> {
    // Lay out the strings blob and remember each string's offset within it.
    let mut strings: Vec<u8> = Vec::new();
    let mut arg_off: Vec<usize> = Vec::new();
    for a in argv {
        arg_off.push(strings.len());
        strings.extend_from_slice(a.as_bytes());
        strings.push(0);
    }
    let mut env_off: Vec<usize> = Vec::new();
    for e in envp {
        env_off.push(strings.len());
        strings.extend_from_slice(e.as_bytes());
        strings.push(0);
    }
    let execfn_off = strings.len();
    strings.extend_from_slice(path.as_bytes());
    strings.push(0);
    let random_off = strings.len();
    // SAFETY: RDTSC is side-effect-free; 16 bytes of entropy for AT_RANDOM (canary + malloc seed).
    let mut r = unsafe { core::arch::x86_64::_rdtsc() } ^ 0x9E37_79B9_7F4A_7C15;
    for _ in 0..16 {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        strings.push(r as u8);
    }

    let s = strings.len() as u64;
    let string_base = (stack_top - s) & !0xF;
    let arg_addr = |o: usize| string_base + o as u64;

    // The pointer/word section: argc, argv[]+NULL, envp[]+NULL, auxv[]+extras+AT_NULL.
    let mut words: Vec<u64> = Vec::new();
    words.push(argv.len() as u64);
    for &o in &arg_off {
        words.push(arg_addr(o));
    }
    words.push(0);
    for &o in &env_off {
        words.push(arg_addr(o));
    }
    words.push(0);
    for &(t, v) in auxv {
        words.push(t);
        words.push(v);
    }
    words.push(25); // AT_RANDOM
    words.push(arg_addr(random_off));
    words.push(31); // AT_EXECFN
    words.push(arg_addr(execfn_off));
    words.push(0); // AT_NULL
    words.push(0);

    let a = (words.len() * 8) as u64;
    let rsp = (string_base - a) & !0xF;

    // Assemble the whole [rsp, stack_top) image and copy it in one shot.
    let total = (stack_top - rsp) as usize;
    let mut buf = alloc::vec![0u8; total];
    // SAFETY: reinterpret the u64 words as little-endian bytes.
    let words_bytes =
        unsafe { core::slice::from_raw_parts(words.as_ptr() as *const u8, words.len() * 8) };
    buf[..words_bytes.len()].copy_from_slice(words_bytes);
    let str_off = (string_base - rsp) as usize;
    buf[str_off..str_off + strings.len()].copy_from_slice(&strings);
    copy_to_user(mapper, phys_offset, rsp, &buf);
    Some(rsp)
}

/// The built-in demo: a static ELF at [`DEMO_LOAD_ADDR`] that greets from ring 3 and exits 0.
/// Seeded into the filesystem at `/bin/hello` so the shell's `exec` can load and run it.
pub fn demo_hello() -> Vec<u8> {
    demo_program(
        DEMO_LOAD_ADDR,
        0,
        b"Hello from a ring-3 userspace process!\n",
    )
}

// movabs opcodes (REX.W + `B8 + rd`) by destination register, plus a couple of fixed encodings.
const MOV_RAX: [u8; 2] = [0x48, 0xB8];
const MOV_RDI: [u8; 2] = [0x48, 0xBF];
const MOV_RSI: [u8; 2] = [0x48, 0xBE];
const MOV_RDX: [u8; 2] = [0x48, 0xBA];
const MOV_R10: [u8; 2] = [0x49, 0xBA];
const MOV_RCX: [u8; 2] = [0x48, 0xB9];
const INT80: [u8; 2] = [0xCD, 0x80];
const MOV_RDX_RAX: [u8; 3] = [0x48, 0x89, 0xC2]; // mov rdx, rax
const MOV_RDI_RAX: [u8; 3] = [0x48, 0x89, 0xC7]; // mov rdi, rax
const DEC_RCX: [u8; 3] = [0x48, 0xFF, 0xC9]; // dec rcx
const JNZ_BACK5: [u8; 2] = [0x75, 0xFB]; // jnz -5 (back to the dec)
const MOV_R12_RAX: [u8; 3] = [0x49, 0x89, 0xC4]; // mov r12, rax
const MOV_R13_RAX: [u8; 3] = [0x49, 0x89, 0xC5]; // mov r13, rax
const MOV_R14_RAX: [u8; 3] = [0x49, 0x89, 0xC6]; // mov r14, rax
const MOV_RDI_R12: [u8; 3] = [0x4C, 0x89, 0xE7]; // mov rdi, r12
const MOV_RDI_R13: [u8; 3] = [0x4C, 0x89, 0xEF]; // mov rdi, r13
const ADD_RAX_R14: [u8; 3] = [0x4C, 0x01, 0xF0]; // add rax, r14

/// Emit `movabs <reg>, imm64` (`opcode` is the register's 2-byte prefix) and return the offset
/// of the 8-byte immediate, so an address can be patched in once the layout is known.
fn emit_movabs(code: &mut Vec<u8>, opcode: [u8; 2], imm: u64) -> usize {
    code.extend_from_slice(&opcode);
    let at = code.len();
    code.extend_from_slice(&imm.to_le_bytes());
    at
}

/// Append a 56-byte `PT_LOAD` program header.
fn push_phdr(elf: &mut Vec<u8>, pflags: u32, offset: u64, vaddr: u64, filesz: u64, memsz: u64) {
    elf.extend_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    elf.extend_from_slice(&pflags.to_le_bytes());
    elf.extend_from_slice(&offset.to_le_bytes());
    elf.extend_from_slice(&vaddr.to_le_bytes()); // p_vaddr
    elf.extend_from_slice(&vaddr.to_le_bytes()); // p_paddr
    elf.extend_from_slice(&filesz.to_le_bytes());
    elf.extend_from_slice(&memsz.to_le_bytes());
    elf.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
}

/// Wrap raw machine `code` in a minimal static ELF64: a header, program headers, and the code at
/// file offset 0x1000 mapped and entered at `vaddr` as **R+X** (never writable). If `bss` is
/// `Some((addr, size))`, a second **R+W** (never executable) zeroed segment is added there for the
/// program's mutable buffers — so the layout is W^X, matching what a real toolchain produces.
fn wrap_elf(vaddr: u64, code: &[u8], bss: Option<(u64, u64)>) -> Vec<u8> {
    let mut elf = Vec::new();
    elf.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]); // magic, 64-bit, LE, SysV
    elf.extend_from_slice(&[0; 8]); // padding
    elf.extend_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
    elf.extend_from_slice(&0x3Eu16.to_le_bytes()); // e_machine = x86-64
    elf.extend_from_slice(&1u32.to_le_bytes()); // e_version
    elf.extend_from_slice(&vaddr.to_le_bytes()); // e_entry
    elf.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    elf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    elf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    let phnum: u16 = if bss.is_some() { 2 } else { 1 };
    elf.extend_from_slice(&phnum.to_le_bytes()); // e_phnum
    elf.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
    elf.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    elf.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
    push_phdr(
        &mut elf,
        5,
        0x1000,
        vaddr,
        code.len() as u64,
        code.len() as u64,
    ); // R+X code
    if let Some((bss_vaddr, bss_size)) = bss {
        push_phdr(&mut elf, 6, 0, bss_vaddr, 0, bss_size); // R+W zeroed data (filesz 0)
    }
    elf.resize(0x1000, 0); // pad to the program's file offset
    elf.extend_from_slice(code);
    elf
}

/// A hand-assembled minimal user program: `write(1, msg, len)` then `exit(exit_code)`, laid out
/// as a static ELF loaded at `vaddr`. Exercises the loader + ring-3 path without a userspace
/// toolchain.
pub fn demo_program(vaddr: u64, exit_code: u8, msg: &[u8]) -> Vec<u8> {
    let mut code = Vec::new();
    emit_movabs(&mut code, MOV_RAX, SYS_WRITE);
    emit_movabs(&mut code, MOV_RDI, 1); // fd = stdout
    let msg_patch = emit_movabs(&mut code, MOV_RSI, 0); // buf (patched below)
    emit_movabs(&mut code, MOV_RDX, msg.len() as u64); // len
    code.extend_from_slice(&INT80);
    emit_movabs(&mut code, MOV_RAX, SYS_EXIT);
    emit_movabs(&mut code, MOV_RDI, exit_code as u64);
    code.extend_from_slice(&INT80);

    let msg_addr = vaddr + code.len() as u64; // message sits right after the code
    code[msg_patch..msg_patch + 8].copy_from_slice(&msg_addr.to_le_bytes());
    code.extend_from_slice(msg);
    wrap_elf(vaddr, &code, None)
}

/// A program that executes `ud2` (an always-invalid opcode) from ring 3 — a `#UD` CPU exception,
/// pushed with no error code. With no `#UD` IDT entry a userspace `ud2` would take the whole kernel
/// down; with the ring-3 guard in place the exception is recognized as a userspace fault and the
/// process is killed with [`FAULT_EXIT_CODE`] while the kernel keeps running. If the (impossible)
/// `ud2` ever fell through, the program exits 0, so a broken guard surfaces as a wrong exit code
/// rather than a hang.
pub fn demo_fault_ud(vaddr: u64) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(&[0x0F, 0x0B]); // ud2 → #UD (invalid opcode), no error code
    emit_movabs(&mut code, MOV_RAX, SYS_EXIT); // only reached if ud2 did NOT fault
    emit_movabs(&mut code, MOV_RDI, 0);
    code.extend_from_slice(&INT80);
    wrap_elf(vaddr, &code, None)
}

/// A program that tries to write a byte to its own code — a W^X violation. If W^X is enforced the
/// write page-faults and the kernel kills the process ([`FAULT_EXIT_CODE`]); if it were not, the
/// program would fall through and exit 0.
pub fn demo_wx_write(vaddr: u64) -> Vec<u8> {
    let mut code = Vec::new();
    emit_movabs(&mut code, MOV_RAX, vaddr); // rax = our own (read-only, executable) code address
    code.extend_from_slice(&[0xC6, 0x00, 0x00]); // mov byte [rax], 0  → write into code
    emit_movabs(&mut code, MOV_RAX, SYS_EXIT); // only reached if the write did NOT fault
    emit_movabs(&mut code, MOV_RDI, 0);
    code.extend_from_slice(&INT80);
    wrap_elf(vaddr, &code, None)
}

/// A program that reads `path` from the filesystem into a buffer via `SYS_READFILE`, prints it
/// with `SYS_WRITE`, and exits 0 — a userspace program using a kernel service.
pub fn demo_readfile(vaddr: u64, path: &[u8]) -> Vec<u8> {
    const BUF_CAP: u64 = 1024;
    // The read buffer lives in a separate writable (W^X) segment, clear of the read-only code.
    let buf_addr = vaddr + 0x10000;
    let mut code = Vec::new();
    emit_movabs(&mut code, MOV_RAX, SYS_READFILE);
    let path_p = emit_movabs(&mut code, MOV_RDI, 0); // path ptr
    emit_movabs(&mut code, MOV_RSI, path.len() as u64); // path len
    emit_movabs(&mut code, MOV_RDX, buf_addr); // buf ptr (writable segment)
    emit_movabs(&mut code, MOV_R10, BUF_CAP); // buf cap
    code.extend_from_slice(&INT80); // rax = bytes read
    code.extend_from_slice(&MOV_RDX_RAX); // rdx = length for write
    emit_movabs(&mut code, MOV_RSI, buf_addr); // buf ptr
    emit_movabs(&mut code, MOV_RAX, SYS_WRITE);
    emit_movabs(&mut code, MOV_RDI, 1);
    code.extend_from_slice(&INT80);
    emit_movabs(&mut code, MOV_RAX, SYS_EXIT);
    emit_movabs(&mut code, MOV_RDI, 0);
    code.extend_from_slice(&INT80);

    let path_addr = vaddr + code.len() as u64;
    code[path_p..path_p + 8].copy_from_slice(&path_addr.to_le_bytes());
    code.extend_from_slice(path);
    wrap_elf(vaddr, &code, Some((buf_addr, BUF_CAP)))
}

/// A program that spins a busy countdown loop of `iterations` in ring 3 — making **no**
/// syscalls, so it can only leave ring 3 by being preempted — then prints `msg` and exits with
/// `exit_code`. Used to prove preemptible userspace: a co-scheduled thread makes progress only if
/// the timer forces this spinner off the CPU.
pub fn demo_spin(vaddr: u64, iterations: u64, exit_code: u8, msg: &[u8]) -> Vec<u8> {
    let mut code = Vec::new();
    emit_movabs(&mut code, MOV_RCX, iterations); // rcx = iterations
    code.extend_from_slice(&DEC_RCX); // loop: dec rcx
    code.extend_from_slice(&JNZ_BACK5); //       jnz loop
    emit_movabs(&mut code, MOV_RAX, SYS_WRITE);
    emit_movabs(&mut code, MOV_RDI, 1);
    let msg_patch = emit_movabs(&mut code, MOV_RSI, 0);
    emit_movabs(&mut code, MOV_RDX, msg.len() as u64);
    code.extend_from_slice(&INT80);
    emit_movabs(&mut code, MOV_RAX, SYS_EXIT);
    emit_movabs(&mut code, MOV_RDI, exit_code as u64);
    code.extend_from_slice(&INT80);

    let msg_addr = vaddr + code.len() as u64;
    code[msg_patch..msg_patch + 8].copy_from_slice(&msg_addr.to_le_bytes());
    code.extend_from_slice(msg);
    wrap_elf(vaddr, &code, None)
}

/// A program that spins `iterations` in ring 3, then reads which CPU it is running on
/// (`SYS_GETCPU`) and exits with that CPU's APIC id. Used to prove parallel userspace: several
/// of these on different cores each exit reporting their own (distinct) core.
pub fn demo_spin_getcpu(vaddr: u64, iterations: u64) -> Vec<u8> {
    let mut code = Vec::new();
    emit_movabs(&mut code, MOV_RCX, iterations);
    code.extend_from_slice(&DEC_RCX); // loop: dec rcx
    code.extend_from_slice(&JNZ_BACK5); //       jnz loop
    emit_movabs(&mut code, MOV_RAX, SYS_GETCPU);
    code.extend_from_slice(&INT80); // rax = this CPU's APIC id
    code.extend_from_slice(&MOV_RDI_RAX); // exit code = cpu id
    emit_movabs(&mut code, MOV_RAX, SYS_EXIT);
    code.extend_from_slice(&INT80);
    wrap_elf(vaddr, &code, None)
}

/// A program that launches two child programs **concurrently** (`SYS_SPAWN_ASYNC`), waits for
/// each (`SYS_WAIT`), and exits with the sum of their exit codes — demonstrating a parent
/// orchestrating child processes that run alongside it.
pub fn demo_spawn_wait(vaddr: u64, path_a: &[u8], path_b: &[u8]) -> Vec<u8> {
    let mut code = Vec::new();
    // pidA = spawn_async(path_a)
    emit_movabs(&mut code, MOV_RAX, SYS_SPAWN_ASYNC);
    let pa = emit_movabs(&mut code, MOV_RDI, 0);
    emit_movabs(&mut code, MOV_RSI, path_a.len() as u64);
    code.extend_from_slice(&INT80);
    code.extend_from_slice(&MOV_R12_RAX); // r12 = pidA
                                          // pidB = spawn_async(path_b)
    emit_movabs(&mut code, MOV_RAX, SYS_SPAWN_ASYNC);
    let pb = emit_movabs(&mut code, MOV_RDI, 0);
    emit_movabs(&mut code, MOV_RSI, path_b.len() as u64);
    code.extend_from_slice(&INT80);
    code.extend_from_slice(&MOV_R13_RAX); // r13 = pidB
                                          // codeA = wait(pidA)
    emit_movabs(&mut code, MOV_RAX, SYS_WAIT);
    code.extend_from_slice(&MOV_RDI_R12);
    code.extend_from_slice(&INT80);
    code.extend_from_slice(&MOV_R14_RAX); // r14 = codeA
                                          // codeB = wait(pidB)
    emit_movabs(&mut code, MOV_RAX, SYS_WAIT);
    code.extend_from_slice(&MOV_RDI_R13);
    code.extend_from_slice(&INT80); // rax = codeB
                                    // exit(codeA + codeB)
    code.extend_from_slice(&ADD_RAX_R14); // rax = codeB + codeA
    code.extend_from_slice(&MOV_RDI_RAX);
    emit_movabs(&mut code, MOV_RAX, SYS_EXIT);
    code.extend_from_slice(&INT80);

    let a_addr = vaddr + code.len() as u64;
    let b_addr = a_addr + path_a.len() as u64;
    code[pa..pa + 8].copy_from_slice(&a_addr.to_le_bytes());
    code[pb..pb + 8].copy_from_slice(&b_addr.to_le_bytes());
    code.extend_from_slice(path_a);
    code.extend_from_slice(path_b);
    wrap_elf(vaddr, &code, None)
}

/// A program that `spawn`s the program at `child_path` and exits with the child's exit code —
/// a userspace process launching another userspace process (in its own isolated address space).
pub fn demo_spawn(vaddr: u64, child_path: &[u8]) -> Vec<u8> {
    let mut code = Vec::new();
    emit_movabs(&mut code, MOV_RAX, SYS_SPAWN);
    let path_p = emit_movabs(&mut code, MOV_RDI, 0); // child path ptr
    emit_movabs(&mut code, MOV_RSI, child_path.len() as u64); // child path len
    code.extend_from_slice(&INT80); // rax = child exit code
    code.extend_from_slice(&MOV_RDI_RAX); // exit with the child's code
    emit_movabs(&mut code, MOV_RAX, SYS_EXIT);
    code.extend_from_slice(&INT80);

    let path_addr = vaddr + code.len() as u64;
    code[path_p..path_p + 8].copy_from_slice(&path_addr.to_le_bytes());
    code.extend_from_slice(child_path);
    wrap_elf(vaddr, &code, None)
}

/// A program that writes `data` to `path` (`SYS_WRITEFILE`), reads it back (`SYS_READFILE`),
/// prints what it read, and exits 0 — a userspace filesystem round trip.
pub fn demo_writeread(vaddr: u64, path: &[u8], data: &[u8]) -> Vec<u8> {
    const BUF_CAP: u64 = 1024;
    // The read-back buffer lives in a separate writable (W^X) segment.
    let buf_addr = vaddr + 0x10000;
    let mut code = Vec::new();
    // writefile(path, path_len, data, data_len)
    emit_movabs(&mut code, MOV_RAX, SYS_WRITEFILE);
    let path_p1 = emit_movabs(&mut code, MOV_RDI, 0);
    emit_movabs(&mut code, MOV_RSI, path.len() as u64);
    let data_p = emit_movabs(&mut code, MOV_RDX, 0);
    emit_movabs(&mut code, MOV_R10, data.len() as u64);
    code.extend_from_slice(&INT80);
    // readfile(path, path_len, buf, buf_cap)
    emit_movabs(&mut code, MOV_RAX, SYS_READFILE);
    let path_p2 = emit_movabs(&mut code, MOV_RDI, 0);
    emit_movabs(&mut code, MOV_RSI, path.len() as u64);
    emit_movabs(&mut code, MOV_RDX, buf_addr);
    emit_movabs(&mut code, MOV_R10, BUF_CAP);
    code.extend_from_slice(&INT80);
    code.extend_from_slice(&MOV_RDX_RAX); // rdx = bytes read
    emit_movabs(&mut code, MOV_RSI, buf_addr);
    emit_movabs(&mut code, MOV_RAX, SYS_WRITE);
    emit_movabs(&mut code, MOV_RDI, 1);
    code.extend_from_slice(&INT80);
    emit_movabs(&mut code, MOV_RAX, SYS_EXIT);
    emit_movabs(&mut code, MOV_RDI, 0);
    code.extend_from_slice(&INT80);

    let path_addr = vaddr + code.len() as u64;
    let data_addr = path_addr + path.len() as u64;
    code[path_p1..path_p1 + 8].copy_from_slice(&path_addr.to_le_bytes());
    code[path_p2..path_p2 + 8].copy_from_slice(&path_addr.to_le_bytes());
    code[data_p..data_p + 8].copy_from_slice(&data_addr.to_le_bytes());
    code.extend_from_slice(path);
    code.extend_from_slice(data);
    wrap_elf(vaddr, &code, Some((buf_addr, BUF_CAP)))
}
