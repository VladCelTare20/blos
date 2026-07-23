//! **`futex(2)` — the kernel wait-queue musl's threading is built on.**
//!
//! A futex is a userspace 32-bit word plus a kernel wait-queue: `FUTEX_WAIT(uaddr, val)` blocks the
//! caller *iff* `*uaddr == val` (else `-EAGAIN`), and `FUTEX_WAKE(uaddr, n)` wakes up to `n` waiters
//! parked on that word. musl builds its `pthread_mutex`, `pthread_cond` and `pthread_join` entirely
//! on this, so it is the first hard prerequisite for real multi-threaded Linux binaries (Node Stage
//! 1, Cornerstone 4).
//!
//! ## Physical-address keying
//! The wait-queue is keyed by the **physical byte address** of the futex word (frame base + in-page
//! offset), not its virtual address. `CLONE_VM` sibling threads share one address space, but a
//! future process-shared futex (or vaddr aliasing) could reach the same word through different
//! vaddrs — keying by physical address makes waiter and waker rendezvous on the same queue
//! regardless. `FUTEX_PRIVATE_FLAG` is the common (same-address-space) case and uses the same key.
//!
//! ## Lost-wakeup safety — the compare-and-enqueue is atomic under [`QUEUES`]
//! The classic futex race is: a waiter reads `*uaddr == val`, then — *before* it enqueues — a waker
//! changes `*uaddr` and issues `FUTEX_WAKE`, finds an empty queue, and the waiter then blocks
//! forever. We defeat it exactly like [`crate::user::wait_for`]: the *read of `*uaddr`* and the
//! *enqueue + block* happen **together while holding [`QUEUES`]**. A concurrent `FUTEX_WAKE` must
//! take the same lock, so it either runs entirely before the waiter reads (waiter sees the new value
//! → `-EAGAIN`, never blocks) or entirely after the waiter enqueues (it finds and wakes the waiter).
//! There is no in-between. The waker's userspace store to `*uaddr` precedes its `FUTEX_WAKE` syscall
//! (the futex contract), so those two orderings are exhaustive.
//!
//! ## Lock ordering (acquire downward only; a cycle wedges the kernel)
//! ```text
//!   QUEUES  >  mm-lock (translate + compare-read)  >  MEMORY
//!   QUEUES  >  SCHED   (block_current / unblock)
//! ```
//! - `QUEUES` is taken at syscall top level. Inside it we (a) take the per-address-space `mm` lock
//!   for the single page-table walk that yields the key **and** reads `*uaddr` for the compare
//!   (`with_active_mm_lock`, released before we touch `SCHED`), and (b) take `SCHED` via
//!   `block_current`/`unblock`. So `QUEUES > mm` and `QUEUES > SCHED`.
//! - **No cycle.** Nothing that holds `mm` ever takes `QUEUES` (`cow_fault`, `user_range_mapped`,
//!   `sys_mmap`, `sys_brk` never touch the futex queue), and nothing that holds `SCHED` ever takes
//!   `QUEUES` (the scheduler has no knowledge of futexes). `mm` and `SCHED` are never held at the
//!   same time here — the `mm` walk completes and drops its lock before any `block_current`.
//! - All of it runs with interrupts masked (`without_interrupts`), like `SCHED`/`PROC_TABLE`/`mm`,
//!   and the `QUEUES` lock is **never** held across [`yield_now`](crate::sched::thread::yield_now).
//!
//! ## Timeouts — parked on the timer wheel (Node Stage 2, Task 2)
//! Both timed and untimed waits truly block (`block_current`). An **untimed** wait — the path musl's
//! mutex/condvar/join actually take — is woken only by a `FUTEX_WAKE`. A **timed** wait ALSO registers
//! a [`Wake`](crate::linux::timer::TimerAction::Wake) entry on the kernel [timer wheel](crate::linux::timer)
//! at its absolute-TSC deadline, so it is woken by EITHER a `FUTEX_WAKE` (which dequeues it from
//! `QUEUES` and unblocks it → returns `0`) OR the wheel (which unblocks it at the deadline → the loop
//! finds it still queued past its deadline, dequeues itself, and returns `-ETIMEDOUT`). Queue
//! membership (read and mutated only under `QUEUES`) stays the wake condition, so the lost-wakeup fence
//! is unchanged; the wheel registration follows `arm` **outside** `QUEUES` because it only ever
//! `unblock`s — a benign extra wake the loop re-checks. On BOTH exits the still-pending timer is
//! cancelled (idempotently, a no-op if the wheel already fired) so a later reuse of this thread's
//! `(core, slot)` handle cannot be woken by a stale entry. The waiter's core is kept ticking while a
//! timer is pending (`on_timer_tick` re-arms on [`has_pending`](crate::linux::timer::has_pending)), so a
//! deadline fires within one quantum even when the parked waiter is alone on its core. Absolute-vs-
//! relative timeout semantics (`FUTEX_WAIT_BITSET`/`FUTEX_CLOCK_REALTIME`) are treated as **relative** —
//! a deliberate simplification, sufficient because the only timed waits in scope pass a relative
//! `timespec`, and musl's real waits pass `NULL` (infinite).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use spin::Mutex;
use x86_64::instructions::interrupts::without_interrupts;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{PageTable, PageTableFlags};
use x86_64::VirtAddr;

use super::{EAGAIN, EFAULT, EINVAL, ENOSYS, ETIMEDOUT};

// --- futex operations (the `op` argument, minus the flag bits). ---
const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;
/// Same-address-space futex (musl always sets this). Same physical key either way — masked off.
const FUTEX_PRIVATE_FLAG: u64 = 128;
/// Selects `CLOCK_REALTIME` for the (absolute) `*_BITSET` timeout. Masked off; see the module note.
const FUTEX_CLOCK_REALTIME: u64 = 256;
/// The plain (non-bitset) WAIT/WAKE match every waiter — a bitset of all ones.
const FUTEX_BITSET_ANY: u32 = 0xFFFF_FFFF;

/// A parked futex waiter: the scheduling handle to wake, plus its wake bitset.
struct Waiter {
    /// `(core, slot)` from [`block_current`](crate::sched::thread::block_current). Uniquely identifies
    /// the waiting thread while it is enqueued — a thread is in at most one `futex_wait` at a time, and
    /// a userspace thread never migrates, so no two live queue entries share a handle.
    handle: (u8, usize),
    /// Only a `FUTEX_WAKE` whose arg intersects this is allowed to wake the waiter.
    bitset: u32,
}

/// The global futex wait-queue: physical-address key → the threads parked on that word. An IF=0
/// spinlock; see the module-level lock-ordering and lost-wakeup notes.
static QUEUES: Mutex<BTreeMap<u64, Vec<Waiter>>> = Mutex::new(BTreeMap::new());

/// Parse and dispatch one `futex(2)` call. `op` carries the command plus the private/clock flag
/// bits; `timeout` is `r10` (a `struct timespec*` for the WAIT forms, ignored by WAKE); `val3` is
/// `r9` (the bitset for the `*_BITSET` forms). Result is in the syscall `-errno`/count encoding.
pub fn futex_op(uaddr: u64, op: u64, val: u64, timeout: u64, val3: u64) -> u64 {
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    match cmd {
        FUTEX_WAIT => match parse_timeout(timeout) {
            Ok(to) => futex_wait(uaddr, val as u32, to, FUTEX_BITSET_ANY) as u64,
            Err(e) => e as u64,
        },
        FUTEX_WAIT_BITSET => match parse_timeout(timeout) {
            Ok(to) => futex_wait(uaddr, val as u32, to, val3 as u32) as u64,
            Err(e) => e as u64,
        },
        FUTEX_WAKE => futex_wake(uaddr, val as u32, FUTEX_BITSET_ANY) as u64,
        FUTEX_WAKE_BITSET => futex_wake(uaddr, val as u32, val3 as u32) as u64,
        other => {
            // FUTEX_CMP_REQUEUE / PI / WAKE_OP etc. — out of scope (musl's mutex/condvar do not use
            // them). Log and report unsupported rather than silently mis-behaving.
            crate::serial_println!(
                "linux: futex op {other:#x} (uaddr {uaddr:#x}) unsupported — returning -ENOSYS"
            );
            (-ENOSYS) as u64
        }
    }
}

/// `FUTEX_WAIT`: block the caller while `*uaddr == val`, until a matching `FUTEX_WAKE` (returns `0`),
/// the optional relative `timeout` elapses (`-ETIMEDOUT`), or the value already differs (`-EAGAIN`).
/// A `0` bitset is `-EINVAL`; a misaligned or unmapped/kernel `uaddr` is `-EINVAL`/`-EFAULT`. Spurious
/// wakes are allowed — the caller re-checks its condition, per the futex contract.
pub fn futex_wait(uaddr: u64, val: u32, timeout: Option<u64>, bitset: u32) -> i64 {
    if bitset == 0 {
        return -EINVAL;
    }
    if uaddr & 0x3 != 0 {
        return -EINVAL; // the futex word is a 4-byte int and must be 4-byte aligned
    }
    let deadline = timeout.map(deadline_tsc);

    // Compare-and-enqueue + PARK, atomic under QUEUES (the whole lost-wakeup defense — see the module
    // note). Both timed and untimed waiters block here.
    let (key, handle) = match arm(uaddr, val, bitset) {
        Arm::Armed { key, handle } => (key, handle),
        Arm::Eagain => return -EAGAIN,
        Arm::Efault => return -EFAULT,
    };

    // We are parked, so nothing in this loop re-runs a timed waiter — the timer wheel must. Register
    // the deadline AFTER `arm` (QUEUES already dropped): the wheel only ever `unblock`s us, a benign
    // extra wake the loop re-checks, so registering outside QUEUES cannot lose a wakeup. Never hold
    // QUEUES across register/cancel/rearm/yield.
    let timer_id = deadline.map(|d| {
        crate::linux::timer::register(d, crate::linux::timer::TimerAction::Wake { handle })
    });
    // Guarantee this core ticks at least once so the wheel is serviced; `on_timer_tick` then keeps it
    // ticking while the timer is pending (`has_pending`), even if the parked waiter is alone on its core.
    if timer_id.is_some() {
        crate::apic::timer_rearm();
    }

    // Deschedule and re-check on every wake — a FUTEX_WAKE (dequeues us from QUEUES) or the wheel
    // (unblocks us at the deadline). The QUEUES lock is NEVER held across this yield.
    loop {
        crate::sched::thread::yield_now();
        let step = without_interrupts(|| {
            let mut q = QUEUES.lock();
            if !is_queued(&q, key, handle) {
                // A FUTEX_WAKE dequeued us (it dequeues before it unblocks) → a real wakeup.
                return Step::Woken;
            }
            match deadline {
                // Timed and past the deadline: time out, removing ourselves from the queue.
                Some(d) if now_tsc() >= d => {
                    dequeue(&mut q, key, handle);
                    Step::TimedOut
                }
                // Still waiting: a spurious wake — a stray unblock, or (for a timed wait) an early
                // wheel fire before the deadline. Re-park under QUEUES and wait again. If a FUTEX_WAKE
                // slips in after we release QUEUES but before we re-yield, it clears our blocked flag,
                // so the yield keeps us runnable and the next re-check sees us dequeued.
                _ => {
                    crate::sched::thread::block_current();
                    Step::Poll
                }
            }
        });
        match step {
            // Cancel the (still-pending) timer on BOTH exits: after we return, our (core, slot) handle
            // can be reused by another thread, and a lingering Wake entry would then unblock the wrong
            // slot. `cancel` is idempotent (no-op if the wheel already fired), so it is safe on the
            // timed-out path too. An untimed wait has no timer (`timer_id == None`) — cancel is skipped.
            Step::Woken => {
                if let Some(id) = timer_id {
                    crate::linux::timer::cancel(id);
                }
                return 0;
            }
            Step::TimedOut => {
                if let Some(id) = timer_id {
                    crate::linux::timer::cancel(id);
                }
                return -ETIMEDOUT;
            }
            // Spurious wake, re-parked above. For a timed wait keep this core ticking so the wheel
            // services our deadline within a quantum (mirrors `timer::sleep_ns`'s loop).
            Step::Poll => {
                if timer_id.is_some() {
                    crate::apic::timer_rearm();
                }
            }
        }
    }
}

/// `FUTEX_WAKE`: wake up to `n` waiters parked on `*uaddr` whose bitset intersects `bitset`; returns
/// the number woken (`0` if none), or `-EINVAL`/`-EFAULT` for a bad bitset/address. Callable from the
/// kernel too (thread exit's `clear_child_tid` wake).
pub fn futex_wake(uaddr: u64, n: u32, bitset: u32) -> i64 {
    if bitset == 0 {
        return -EINVAL;
    }
    if uaddr & 0x3 != 0 {
        return -EINVAL;
    }
    // Translate + collect the matching waiters under QUEUES, taking the mm lock for the page-table
    // walk NESTED INSIDE it (QUEUES > mm) — the SAME order as `arm`. Taking mm first here (mm > QUEUES)
    // would invert `arm`'s order and deadlock a concurrent waker/waiter on two cores. Waking
    // (`unblock`, which takes SCHED) happens after QUEUES is dropped, keeping the section short.
    let woken = without_interrupts(|| {
        let mut q = QUEUES.lock();
        let key = crate::process::with_active_mm_lock(|| translate(uaddr)).map(|(key, _)| key)?;
        let mut handles: Vec<(u8, usize)> = Vec::new();
        if let Some(v) = q.get_mut(&key) {
            let mut i = 0;
            while i < v.len() && (handles.len() as u32) < n {
                if v[i].bitset & bitset != 0 {
                    handles.push(v.remove(i).handle);
                } else {
                    i += 1;
                }
            }
            if v.is_empty() {
                q.remove(&key);
            }
        }
        Some(handles)
    });
    let Some(woken) = woken else {
        return -EFAULT; // uaddr not translatable
    };
    for h in &woken {
        crate::sched::thread::unblock(*h);
    }
    woken.len() as i64
}

/// The outcome of arming a wait (the compare-and-enqueue step).
enum Arm {
    Armed { key: u64, handle: (u8, usize) },
    Eagain,
    Efault,
}

/// Compare `*uaddr` against `val` and, if equal, enqueue + PARK the caller — **atomically under
/// [`QUEUES`]**. Both timed and untimed waiters park via `block_current`; a timed waiter is then also
/// registered on the timer wheel by the caller (outside `QUEUES`) so the wheel can wake it at its
/// deadline. See the module-level lost-wakeup argument.
fn arm(uaddr: u64, val: u32, bitset: u32) -> Arm {
    without_interrupts(|| {
        let mut q = QUEUES.lock();
        // Translate + read the compare value in one page-table walk, under the mm lock nested inside
        // QUEUES (QUEUES > mm). The read is a direct physical-map access, so it cannot fault.
        let (key, cur) = match crate::process::with_active_mm_lock(|| translate(uaddr)) {
            Some(kv) => kv,
            None => return Arm::Efault,
        };
        if cur != val {
            return Arm::Eagain;
        }
        // Park while still holding QUEUES, so a concurrent FUTEX_WAKE cannot miss us.
        let handle = crate::sched::thread::block_current();
        q.entry(key).or_default().push(Waiter { handle, bitset });
        Arm::Armed { key, handle }
    })
}

/// Whether `handle` is still enqueued under `key`.
fn is_queued(q: &BTreeMap<u64, Vec<Waiter>>, key: u64, handle: (u8, usize)) -> bool {
    q.get(&key)
        .is_some_and(|v| v.iter().any(|w| w.handle == handle))
}

/// Remove `handle` from `key`'s queue (idempotent); drops the key's entry when it empties.
fn dequeue(q: &mut BTreeMap<u64, Vec<Waiter>>, key: u64, handle: (u8, usize)) {
    if let Some(v) = q.get_mut(&key) {
        v.retain(|w| w.handle != handle);
        if v.is_empty() {
            q.remove(&key);
        }
    }
}

/// Walk the **active** address space's page tables for user vaddr `uaddr` and return
/// `(physical byte address = queue key, current u32 value)`. The value is read through the
/// physical-memory map, so it cannot fault the kernel. Returns `None` (→ `-EFAULT`) if any level is
/// absent, the leaf is not user-accessible, or paging is uninitialized.
///
/// The caller MUST hold the mm lock (`with_active_mm_lock`), so the walk is serialized against a
/// sibling `mmap`/`brk`/`cow_fault` mutating the same tables on another core. `uaddr` is assumed
/// 4-byte aligned (the WAIT/WAKE entry points check it); since every leaf page size is a multiple of
/// 4, the aligned `u32` never straddles a page and its physical address is contiguous.
fn translate(uaddr: u64) -> Option<(u64, u32)> {
    let phys_offset = crate::memory::phys_offset();
    if phys_offset == 0 {
        return None; // paging not initialized — cannot vouch for any pointer
    }
    let va = VirtAddr::new(uaddr);
    let idx = [
        usize::from(va.p4_index()),
        usize::from(va.p3_index()),
        usize::from(va.p2_index()),
        usize::from(va.p1_index()),
    ];
    let (l4_frame, _) = Cr3::read();
    let mut frame = l4_frame;
    for (level, &i) in idx.iter().enumerate() {
        // SAFETY: `frame` is a live table in the active address space, reached via the phys map.
        let table =
            unsafe { &*((phys_offset + frame.start_address().as_u64()) as *const PageTable) };
        let e = &table[i];
        let f = e.flags();
        if !f.contains(PageTableFlags::PRESENT) {
            return None; // a gap on the walk ⇒ unmapped
        }
        let leaf = level == 3 || f.contains(PageTableFlags::HUGE_PAGE);
        if leaf {
            if !f.contains(PageTableFlags::USER_ACCESSIBLE) {
                return None; // never let a program futex-compare against kernel memory
            }
            let page_size: u64 = match level {
                3 => 0x1000,
                2 => 0x20_0000,
                _ => 0x4000_0000,
            };
            let phys = e.addr().as_u64() + (uaddr & (page_size - 1));
            // SAFETY: `phys` is a present, user-accessible, in-bounds byte address; the phys map
            // covers all RAM and the 4-byte-aligned u32 lies wholly within the leaf page.
            let val = unsafe { core::ptr::read_volatile((phys_offset + phys) as *const u32) };
            return Some((phys, val));
        }
        frame = e.frame().ok()?;
    }
    None
}

/// Read the current cycle counter — a monotonic clock for a futex deadline.
fn now_tsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Absolute TSC deadline `timeout_ns` from now (clamped to "immediately" if the TSC isn't calibrated).
fn deadline_tsc(timeout_ns: u64) -> u64 {
    let hz = crate::apic::tsc_hz();
    if hz == 0 {
        return now_tsc();
    }
    let ticks = (timeout_ns as u128 * hz as u128 / 1_000_000_000u128) as u64;
    now_tsc().wrapping_add(ticks)
}

/// Parse the WAIT `timespec*` argument: `Ok(None)` for a NULL pointer (block forever), `Ok(Some(ns))`
/// for a relative timeout (negative fields clamp to 0 ⇒ an immediate timeout), `Err(-EFAULT)` for a
/// bad pointer. Read through the validated user-pointer path so a wild pointer can't fault the kernel.
fn parse_timeout(ptr: u64) -> Result<Option<u64>, i64> {
    if ptr == 0 {
        return Ok(None);
    }
    let bytes = crate::user::user_bytes(ptr, 16).ok_or(-EFAULT)?;
    let sec = i64::from_le_bytes(bytes[0..8].try_into().unwrap()).max(0) as u64;
    let nsec = i64::from_le_bytes(bytes[8..16].try_into().unwrap()).max(0) as u64;
    Ok(Some(sec.saturating_mul(1_000_000_000).saturating_add(nsec)))
}

/// The re-check outcome after a wake.
enum Step {
    Woken,
    TimedOut,
    Poll,
}
