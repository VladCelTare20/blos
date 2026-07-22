//! Processes with isolated virtual address spaces.
//!
//! Each process gets its own top-level page table (L4). It shares the kernel's *high half* (slots
//! `[KERNEL_L4_START, 512)` — kernel code, the heap, device MMIO, the physical-memory map, and
//! stacks) so all of that is reachable from ring 0, but keeps the entire *low half* (slots
//! `[0, KERNEL_L4_START)`) private and empty, giving the process a canonical userspace of its own
//! (`0x400000` and up). Because the kernel never maps the low half, two processes can map the
//! *same* user virtual addresses to different frames without colliding: real memory isolation.
//! Running a process switches CR3 to its table,
//! drops to ring 3, and — when the program calls `exit` — switches CR3 back. [`AddressSpace::free`]
//! reclaims a dead process's private frames to the allocator's free list.

use crate::user::{self, UserImage};
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, Ordering};
use lazy_static::lazy_static;
use spin::Mutex;
use x86_64::registers::control::{Cr3, Cr3Flags};
use x86_64::structures::paging::{
    FrameAllocator, FrameDeallocator, OffsetPageTable, PageTable, PageTableFlags, PhysFrame,
    Size4KiB,
};
use x86_64::{PhysAddr, VirtAddr};

/// Page-table flag bit (available to the OS) marking a **copy-on-write** page: present + readable
/// but writes trap so the fault handler can duplicate it (see [`cow_fault`]). Set by `fork` on
/// every writable user page it shares between parent and child.
const COW: PageTableFlags = PageTableFlags::BIT_9;

/// First kernel L4 slot. Slots `[KERNEL_L4_START, 512)` are the shared higher-half kernel;
/// slots `[0, KERNEL_L4_START)` are private per-process userspace. `0xFFFF_8000_0000_0000`.
pub const KERNEL_L4_START: usize = 256;

lazy_static! {
    /// Share counts for physical frames mapped by more than one address space (copy-on-write fork).
    /// A frame *absent* from the map has an implicit count of 1 — the common, unshared case — so
    /// only genuinely shared frames (count ≥ 2) cost an entry. Keyed by frame number (phys >> 12).
    static ref FRAME_REFS: Mutex<BTreeMap<u64, u32>> = Mutex::new(BTreeMap::new());
}

/// Record that one more address space now maps `frame` (called by `fork` when sharing a page).
fn frame_ref_inc(frame: PhysFrame) {
    let n = frame.start_address().as_u64() >> 12;
    *FRAME_REFS.lock().entry(n).or_insert(1) += 1;
}

/// Drop one reference to `frame`; free it via `fa` only when the last reference goes away. A frame
/// with an implicit count of 1 (not in the map) is freed immediately; a shared frame is just
/// decremented (and leaves the map once it falls back to a single owner).
///
/// # Safety
/// `frame` must be a user data frame this address space maps and is releasing.
unsafe fn frame_unref(frame: PhysFrame, fa: &mut impl FrameDeallocator<Size4KiB>) {
    let n = frame.start_address().as_u64() >> 12;
    let mut refs = FRAME_REFS.lock();
    match refs.get_mut(&n) {
        None => fa.deallocate_frame(frame), // implicit count 1 → this was the last reference
        Some(c) => {
            *c -= 1;
            if *c <= 1 {
                refs.remove(&n); // back to a single owner (which still holds the frame)
            }
        }
    }
}

/// Recursively free a page table at `level` (3 = L3 … 1 = L1) and everything it *privately* points
/// to — child tables, and at level 1 the mapped page frames — then the table frame itself.
///
/// # Safety
/// `frame` must be a live page table private to a now-dead address space (nothing else maps these
/// frames), reachable through the physical-memory map at `phys_offset`.
unsafe fn free_table(
    frame: PhysFrame,
    level: u8,
    phys_offset: u64,
    fa: &mut impl FrameDeallocator<Size4KiB>,
) {
    let table = &*((phys_offset + frame.start_address().as_u64()) as *const PageTable);
    for entry in table.iter() {
        if entry.flags().contains(PageTableFlags::PRESENT)
            && !entry.flags().contains(PageTableFlags::HUGE_PAGE)
        {
            if let Ok(child) = entry.frame() {
                if level > 1 {
                    free_table(child, level - 1, phys_offset, fa);
                } else {
                    // A mapped user page: drop a reference (frees it only if unshared — a
                    // copy-on-write page shared with a forked relative stays alive for the other).
                    frame_unref(child, fa);
                }
            }
        }
    }
    fa.deallocate_frame(frame); // the table itself
}

/// Build a copy-on-write clone of a page-table subtree at `level` (3 = L3 … 1 = L1): the child gets
/// fresh table frames, but the leaf data frames are *shared* with the parent — their refcount is
/// bumped, and a writable page is mapped read-only + `COW` in the child so its first write traps.
/// The **parent is left untouched** here (see [`mark_parent_cow`]), so a mid-clone allocation
/// failure is fully recoverable: on failure this frees everything it built (via [`free_table`],
/// which unrefs the leaves it shared) and returns `None`, leaving no leaked frames and no inflated
/// refcounts. Returns the child subtree's root table frame.
///
/// # Safety
/// `parent_frame` is a live table private to the parent's user region, reachable via the phys map.
unsafe fn build_cow_child(
    parent_frame: PhysFrame,
    level: u8,
    fa: &mut (impl FrameAllocator<Size4KiB> + FrameDeallocator<Size4KiB>),
    phys_offset: u64,
) -> Option<PhysFrame> {
    let child_frame = fa.allocate_frame()?;
    let parent = &*((phys_offset + parent_frame.start_address().as_u64()) as *const PageTable);
    let child = &mut *((phys_offset + child_frame.start_address().as_u64()) as *mut PageTable);
    child.zero();
    for i in 0..512 {
        let flags = parent[i].flags();
        if !flags.contains(PageTableFlags::PRESENT) || flags.contains(PageTableFlags::HUGE_PAGE) {
            continue;
        }
        let Ok(frame) = parent[i].frame() else {
            continue;
        };
        if level > 1 {
            match build_cow_child(frame, level - 1, fa, phys_offset) {
                Some(sub) => child[i].set_addr(sub.start_address(), flags),
                None => {
                    // Roll back what we built at this level (frees the tables and unrefs the shared
                    // leaves), then fail — the parent was never modified.
                    free_table(child_frame, level, phys_offset, fa);
                    return None;
                }
            }
        } else {
            // Leaf data page: share the frame; the child maps it COW (read-only) if it was writable.
            frame_ref_inc(frame);
            let child_flags = if flags.contains(PageTableFlags::WRITABLE) {
                (flags - PageTableFlags::WRITABLE) | COW
            } else {
                flags // shared read-only (e.g. code)
            };
            child[i].set_addr(frame.start_address(), child_flags);
        }
    }
    Some(child_frame)
}

/// Turn the parent's writable user pages read-only + `COW` after its child was cloned — so the
/// parent, too, copy-on-writes on its next write. Allocates nothing and cannot fail (it only edits
/// existing leaf PTE flags), so it runs *after* [`build_cow_child`] has committed to the child.
///
/// # Safety
/// `frame` is a live table private to the parent's user region, reachable via the phys map.
unsafe fn mark_parent_cow(frame: PhysFrame, level: u8, phys_offset: u64) {
    let table = &mut *((phys_offset + frame.start_address().as_u64()) as *mut PageTable);
    for i in 0..512 {
        let flags = table[i].flags();
        if !flags.contains(PageTableFlags::PRESENT) || flags.contains(PageTableFlags::HUGE_PAGE) {
            continue;
        }
        let Ok(child) = table[i].frame() else {
            continue;
        };
        if level > 1 {
            mark_parent_cow(child, level - 1, phys_offset);
        } else if flags.contains(PageTableFlags::WRITABLE) {
            table[i].set_addr(
                child.start_address(),
                (flags - PageTableFlags::WRITABLE) | COW,
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Per-address-space `mm` lock (Node Stage 1, Cornerstone 3) — thread-safe page tables.
//
// Once two threads of one process run concurrently under one `cr3` on DIFFERENT physical cores,
// BlOS's single-threaded memory assumptions become races: the lock-free page-table walks
// (`user_range_mapped`, `cow_fault`) and the multi-section mm bookkeeping (`brk`'s read → map →
// write; `mmap`'s reserve → map) can interleave across cores. This lock mirrors Linux's per-`mm`
// `mmap_lock`: it serializes every page-table READ or MUTATE of one address space so concurrent
// sibling threads take turns instead of corrupting each other.
//
// KEYED BY `cr3` — the L4 physical address. Every thread of a group shares one `cr3`, so they all
// share ONE lock (the whole point). The active `cr3` (`Cr3::read()`) is the calling/faulting
// thread's own, readable with no other lock — so the key needs neither `SCHED` nor the tgid map.
// A fixed pool of shards (hashed by `cr3 >> 12`) realizes "one lock per address space" without a
// per-fault heap allocation; two distinct live address spaces that collide on a shard merely take
// turns (always correct, never a deadlock — see the ordering rules below).
//
// LOCK ORDERING (top → bottom; acquiring downward only, NEVER upward):
//     mm-lock  >  MEMORY (global mapper + frame allocator)  >  FRAME_REFS
// Every mm-lock holder (`cow_fault`, `user_range_mapped`, `sys_mmap`, `sys_brk`) takes the mm-lock
// FIRST, then calls `memory::with_global`/`with_active_mapper` (the MEMORY lock) INSIDE it — so an
// `allocate_frame` under the lock is fine. The inverse (MEMORY held, then acquiring the mm-lock) is
// FORBIDDEN and audited absent: no `with_global`/`with_active_mapper` closure, and no code they call
// (`map_user_range`, `copy_to_user`, `frame_unref`, …), ever acquires an mm-lock. That single rule
// makes the shard pool AB-BA-free even across colliding address spaces.
//
// DISCIPLINE (violating any of these wedges the kernel):
//   * Taken with interrupts OFF (`without_interrupts`), following the SCHED/PROC_TABLE rule. Both
//     entry paths are already IF=0 — syscalls (int 0x80 / SFMASK clear IF, never re-enabled) and the
//     page-fault handler (interrupt gate) — so this is belt-and-suspenders that also keeps the hold
//     from being preempted (bounded critical section).
//   * NEVER held across a block/yield/schedule. The wrapped operations never block: `allocate_frame`
//     panics on OOM (it does not wait), and nothing here yields. The lock covers only the table
//     read/mutate + its bookkeeping.
//   * Not re-entrant on one thread. No mm-lock holder faults on its own user pages (all writes here
//     go through the physical-memory map, never a user vaddr) or calls another mm-lock taker, so
//     `cow_fault` can never re-enter a lock the same thread already holds. A syscall that validates a
//     user buffer (`user_range_mapped`) RELEASES the lock before the later user access that might COW-
//     fault, so that fault's `cow_fault` acquires a free lock — no self-deadlock.
const MM_LOCK_SHARDS: usize = 64;
static MM_LOCKS: [Mutex<()>; MM_LOCK_SHARDS] = [const { Mutex::new(()) }; MM_LOCK_SHARDS];

/// Shard index for address space `cr3` (page-aligned physical address → frame number → shard).
fn mm_shard(cr3: u64) -> usize {
    ((cr3 >> 12) as usize) & (MM_LOCK_SHARDS - 1)
}

/// Run `f` while holding the per-address-space `mm` lock for `cr3`, interrupts masked. `f` MUST NOT
/// block, yield, or acquire the mm-lock again; it MAY take the MEMORY lock (mm > MEMORY ordering).
pub fn with_mm_lock<R>(cr3: u64, f: impl FnOnce() -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let _guard = MM_LOCKS[mm_shard(cr3)].lock();
        f()
    })
}

/// Run `f` while holding the mm lock for the **currently active** address space (`Cr3::read()`) — the
/// calling process's own during a syscall, the faulting thread's own in the page-fault handler.
pub fn with_active_mm_lock<R>(f: impl FnOnce() -> R) -> R {
    let cr3 = Cr3::read().0.start_address().as_u64();
    with_mm_lock(cr3, f)
}

/// Handle a copy-on-write page fault: if `cr2` lies on a present, read-only page marked `COW` in
/// the active address space, give the faulting process a private, writable copy of it and report
/// `true` (the faulting instruction should be retried). Any other fault returns `false` (not COW).
///
/// Runs under the faulting thread's [`mm` lock](with_active_mm_lock) (IF=0 in the page-fault handler):
/// a concurrent sibling fault or `mmap`/`brk` on another core SERIALIZES here rather than racing the
/// shared page tables. The lock is taken ABOVE the MEMORY lock (`with_global` inside) — never the
/// reverse — and the copy/alloc under it touch only the physical map, so they cannot re-fault.
pub fn cow_fault(cr2: VirtAddr) -> bool {
    with_active_mm_lock(|| cow_fault_locked(cr2))
}

/// The body of [`cow_fault`], run with the address space's `mm` lock already held.
fn cow_fault_locked(cr2: VirtAddr) -> bool {
    let (l4_frame, _) = Cr3::read();
    let idx = [
        usize::from(cr2.p4_index()),
        usize::from(cr2.p3_index()),
        usize::from(cr2.p2_index()),
        usize::from(cr2.p1_index()),
    ];
    crate::memory::with_global(|_m, fa, phys_offset| {
        // Walk the active tables L4 → L3 → L2 to the L1 table holding cr2's entry.
        let mut frame = l4_frame;
        for &i in &idx[..3] {
            // SAFETY: each frame is a live table in the active address space, via the phys map.
            let table =
                unsafe { &*((phys_offset + frame.start_address().as_u64()) as *const PageTable) };
            let e = &table[i];
            if !e.flags().contains(PageTableFlags::PRESENT)
                || e.flags().contains(PageTableFlags::HUGE_PAGE)
            {
                return false;
            }
            let Ok(f) = e.frame() else {
                return false;
            };
            frame = f;
        }
        // SAFETY: `frame` is cr2's live L1 table, reachable via the phys map; we hold the global
        // memory lock so no other mapper touches it.
        let l1 =
            unsafe { &mut *((phys_offset + frame.start_address().as_u64()) as *mut PageTable) };
        let pte = &mut l1[idx[3]];
        let flags = pte.flags();
        if !flags.contains(PageTableFlags::PRESENT)
            || !flags.contains(COW)
            || flags.contains(PageTableFlags::WRITABLE)
        {
            return false; // present read-only-and-COW is the only case we copy
        }
        let Ok(old) = pte.frame() else {
            return false;
        };
        let Some(new) = fa.allocate_frame() else {
            return false; // out of memory: fall through to a real fault (process dies)
        };
        // SAFETY: both frames are reachable via the phys map; copy the shared page's contents.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (phys_offset + old.start_address().as_u64()) as *const u8,
                (phys_offset + new.start_address().as_u64()) as *mut u8,
                4096,
            );
        }
        pte.set_addr(
            new.start_address(),
            (flags - COW) | PageTableFlags::WRITABLE,
        );
        // SAFETY: this address space no longer references `old` (the PTE now points at `new`).
        unsafe { frame_unref(old, fa) };
        x86_64::instructions::tlb::flush(cr2);
        true
    })
    .unwrap_or(false)
}

/// Verify that every page of `[start, start + len)` is mapped and user-accessible in the *current*
/// address space (the process making a syscall), so the kernel can safely read — or, when `write`,
/// write — that buffer while servicing the call.
///
/// This is the guard that turns a bad user pointer into a clean syscall error instead of a kernel
/// crash. A syscall runs at CPL 0, so a fault on a user address it dereferences has the page-fault
/// error code's `USER_MODE` bit *clear* and would fall through to a kernel `panic!`. By walking the
/// active page tables (from `CR3`) up front, [`crate::user::user_bytes`] can reject an unmapped or
/// kernel-only pointer before ever touching it. A copy-on-write page counts as writable: a kernel
/// write to it faults with `PROTECTION_VIOLATION | CAUSED_BY_WRITE`, which [`cow_fault`] resolves
/// transparently. The caller (`user_bytes`) has already confined `[start, start+len)` to the user
/// address window and bounded `len`, so no overflow occurs here.
///
/// The walk runs under the address space's [`mm` lock](with_active_mm_lock) (Cornerstone 3): a sibling
/// thread `mmap`/`brk`-ing the SAME tables on another core serializes here instead of the walk reading
/// half-linked intermediate tables. The lock scope is ONLY the walk — it is released before the caller
/// dereferences the (now-validated) pointer, so a later COW write-fault's `cow_fault` re-takes a free
/// lock rather than self-deadlocking.
pub fn user_range_mapped(start: u64, len: u64, write: bool) -> bool {
    if len == 0 {
        return true; // an empty slice dereferences nothing
    }
    let phys_offset = crate::memory::phys_offset();
    if phys_offset == 0 {
        return false; // paging not initialized — cannot vouch for any pointer
    }
    with_active_mm_lock(|| {
        // The current address space's L4 table — the process making this syscall. Reading CR3 (not the
        // global mapper) keeps the walk usable from any context; the mm lock (above) serializes it
        // against a concurrent sibling mutating these same tables from another core.
        let (l4_frame, _) = Cr3::read();
        let first_page = start / 4096;
        let last_page = (start + len - 1) / 4096;
        for page in first_page..=last_page {
            let va = VirtAddr::new(page * 4096);
            let idx = [
                usize::from(va.p4_index()),
                usize::from(va.p3_index()),
                usize::from(va.p2_index()),
                usize::from(va.p1_index()),
            ];
            let mut frame = l4_frame;
            let mut mapped = false;
            for (level, &i) in idx.iter().enumerate() {
                // SAFETY: `frame` is a live table in the active address space, via the phys map.
                let table = unsafe {
                    &*((phys_offset + frame.start_address().as_u64()) as *const PageTable)
                };
                let e = &table[i];
                let f = e.flags();
                if !f.contains(PageTableFlags::PRESENT) {
                    break; // a gap anywhere on the walk ⇒ this page is unmapped
                }
                let is_leaf = level == 3 || f.contains(PageTableFlags::HUGE_PAGE);
                if is_leaf {
                    // The leaf must be user-accessible (never let a syscall touch kernel memory on
                    // userspace's behalf) and, for a write, writable — or COW, which resolves on the
                    // write fault.
                    mapped = f.contains(PageTableFlags::USER_ACCESSIBLE)
                        && (!write || f.contains(PageTableFlags::WRITABLE) || f.contains(COW));
                    break;
                }
                let Ok(next) = e.frame() else { break };
                frame = next;
            }
            if !mapped {
                return false;
            }
        }
        true
    })
}

static NEXT_PID: AtomicU64 = AtomicU64::new(1);

/// A process's private address space: a fresh L4 table sharing the kernel's mappings.
pub struct AddressSpace {
    l4_frame: PhysFrame,
    phys_offset: u64,
}

/// Per-address-space **live-thread refcount**, keyed by CR3 (the L4 frame's physical address).
///
/// A single-threaded process owns its address space alone: it is registered with count 1 when its
/// address space is created ([`AddressSpace::new`]) and reclaimed when that reaches 0 — exactly the
/// pre-thread "one process, one CR3" lifetime. Shared-address-space threads
/// (`CLONE_VM|CLONE_THREAD`, Cornerstone 2) bump the count on creation ([`as_add_thread`]) and drop
/// it on exit ([`as_thread_exiting`]), so a sibling's exit never frees the address space out from
/// under a still-running thread: the page tables are freed only by the *last* thread out (the reap
/// path gates on [`as_live_threads`] == 0). Entries are removed when the space is freed
/// ([`AddressSpace::free`]) so a recycled CR3 frame never inherits a stale count.
static AS_LIVE_THREADS: Mutex<BTreeMap<u64, usize>> = Mutex::new(BTreeMap::new());

/// Register a freshly created address space (`cr3`) with a live-thread count of 1 — its initial
/// (and, until a `CLONE_THREAD`, only) thread.
fn as_register(cr3: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        AS_LIVE_THREADS.lock().insert(cr3, 1);
    });
}

/// Drop `cr3`'s refcount entry entirely (the address space is being freed). Idempotent.
fn as_unregister(cr3: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        AS_LIVE_THREADS.lock().remove(&cr3);
    });
}

/// A new thread joined the group sharing `cr3` (a `CLONE_THREAD` child — Cornerstone 2). Bumps the
/// live-thread count so the address space outlives every sibling's exit. (Registers at 1 first if
/// the space somehow wasn't registered, then increments — defensive; `new` always registers.)
pub fn as_add_thread(cr3: u64) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        *AS_LIVE_THREADS.lock().entry(cr3).or_insert(1) += 1;
    });
}

/// A thread of the group sharing `cr3` is exiting: decrement the live-thread count. Returns the
/// number of threads still alive afterward (0 = the last one just left, so the address space may be
/// reclaimed). A no-op returning 0 for an unregistered `cr3`, preserving the pre-refcount
/// free-on-exit behavior.
pub fn as_thread_exiting(cr3: u64) -> usize {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut m = AS_LIVE_THREADS.lock();
        match m.get_mut(&cr3) {
            Some(c) => {
                *c = c.saturating_sub(1);
                *c
            }
            None => 0,
        }
    })
}

/// The number of live threads still sharing the address space `cr3` (0 if unregistered — matches the
/// historical single-owner behavior). The reap path frees a queued CR3 only when this is 0.
pub fn as_live_threads(cr3: u64) -> usize {
    x86_64::instructions::interrupts::without_interrupts(|| {
        AS_LIVE_THREADS.lock().get(&cr3).copied().unwrap_or(0)
    })
}

impl AddressSpace {
    /// Create a new address space by cloning the current (kernel) L4's high-half entries, leaving
    /// the entire low half private.
    ///
    /// INVARIANT (kernel high-half L4 slots are frozen after boot): this copies the source L4's
    /// high-half entries **by pointer** (slot `i` → the same next-level table). Every process
    /// therefore shares the kernel's page tables at slots `[256, 512)`, and a change *within* an
    /// already-populated high-half subtree (a new heap/MMIO page under an existing L4 slot)
    /// propagates to all of them for free. But **first-populating a new high-half L4 *slot* after
    /// the first process is created does NOT propagate** — the new slot's entry would be written
    /// only into the kernel L4, not into the copies already handed to live processes. So every
    /// high-half L4 slot the kernel will ever use must be pre-populated before the first
    /// `AddressSpace::new` (it is today: the heap and all MMIO windows are mapped during boot; see
    /// `allocator::init_heap` and `memory::map_mmio`). The source is `Cr3::read()`, which is the
    /// kernel table at boot and, during `execve`, a process table whose high half already equals
    /// the kernel's by this same invariant.
    ///
    /// P3: a `debug_assert!` that the source high half equals the canonical kernel high half would
    /// catch a future violation, but there is no independent handle to the boot L4 reachable here
    /// without new infrastructure (the global kernel mapper sits behind a lock the caller already
    /// holds; `Cr3::read()` is the source itself, so comparing it to itself proves nothing).
    /// Deferred rather than build a stored-boot-CR3 global.
    pub fn new(fa: &mut impl FrameAllocator<Size4KiB>, phys_offset: u64) -> Option<AddressSpace> {
        let frame = fa.allocate_frame()?;
        let (kernel_l4_frame, _) = Cr3::read();

        // SAFETY: both frames are reachable through the physical-memory map; the kernel L4 is
        // read-only here and the new frame is exclusively ours until it becomes a page table.
        let kernel_l4 = unsafe {
            &*((phys_offset + kernel_l4_frame.start_address().as_u64()) as *const PageTable)
        };
        let new_l4 =
            unsafe { &mut *((phys_offset + frame.start_address().as_u64()) as *mut PageTable) };
        new_l4.zero();
        // Share the kernel's high half (slots 256..512) into every process; leave the low half
        // (slots 0..256) private and empty — the process owns it (0x400000 and up).
        for i in KERNEL_L4_START..512 {
            let entry = &kernel_l4[i];
            if entry.flags().contains(PageTableFlags::PRESENT) {
                new_l4[i].set_addr(entry.addr(), entry.flags());
            }
        }
        let space = AddressSpace {
            l4_frame: frame,
            phys_offset,
        };
        // A new address space starts life with a single live thread (its creator). Shared-address-
        // space clones (Cornerstone 2) bump this; the reap path frees the space only at 0.
        as_register(space.cr3());
        Some(space)
    }

    /// This address space's CR3 value (its L4 frame's physical address).
    pub fn cr3(&self) -> u64 {
        self.l4_frame.start_address().as_u64()
    }

    /// Reconstruct an address space from a raw CR3 value (its L4 frame's physical address), to
    /// free it once its owning process has exited.
    pub fn from_cr3(cr3: u64, phys_offset: u64) -> AddressSpace {
        AddressSpace {
            l4_frame: PhysFrame::containing_address(PhysAddr::new(cr3)),
            phys_offset,
        }
    }

    /// Duplicate this address space **copy-on-write** for `fork`: the child gets its own page
    /// tables but *shares* every user data frame with the parent, mapped read-only. The first write
    /// to a shared page (in either process) traps and [`cow_fault`] gives the writer a private copy.
    /// Writable pages are turned read-only + `COW` in both parent and child — so the caller must
    /// flush the TLB afterwards (the parent is the active address space). Returns the child, or
    /// `None` on allocation failure (in which case the parent is left untouched and nothing leaks).
    pub fn fork_cow(
        &mut self,
        fa: &mut (impl FrameAllocator<Size4KiB> + FrameDeallocator<Size4KiB>),
        phys_offset: u64,
    ) -> Option<AddressSpace> {
        let child = AddressSpace::new(fa, phys_offset)?;
        // Snapshot the parent's present low-half roots (all of `[0, KERNEL_L4_START)`) into a small
        // fixed stack array, then drop the borrow before we mutate the tables through the phys map.
        let mut roots: [Option<(usize, PhysFrame, PageTableFlags)>; KERNEL_L4_START] =
            [None; KERNEL_L4_START];
        {
            // SAFETY: the L4 frame is a live table reachable through the physical map.
            let parent_l4 = unsafe {
                &*((phys_offset + self.l4_frame.start_address().as_u64()) as *const PageTable)
            };
            for (i, entry) in parent_l4.iter().enumerate().take(KERNEL_L4_START) {
                if entry.flags().contains(PageTableFlags::PRESENT) {
                    if let Ok(l3) = entry.frame() {
                        roots[i] = Some((i, l3, entry.flags()));
                    }
                }
            }
        }
        // Build each low-half subtree and link it into the child *immediately* — child-only
        // mutation, the parent is not touched. A mid-build allocation failure is then fully
        // recoverable: `child.free` walks the subtrees already linked into the child L4 and unrefs
        // the leaves they share, leaving the parent exactly as it was and nothing leaked. (Linking
        // per slot — rather than collecting built roots and linking in a separate pass — is what
        // keeps every touched frame reachable by `child.free` on the failure path.)
        for &(i, parent_l3, uflags) in roots.iter().flatten() {
            match unsafe { build_cow_child(parent_l3, 3, fa, phys_offset) } {
                None => {
                    // SAFETY: the child owns only the subtrees linked into it so far, plus its L4;
                    // `free` reclaims them (unref-ing the shared leaves). The parent is untouched.
                    unsafe { child.free(fa) };
                    return None;
                }
                Some(child_l3) => {
                    // SAFETY: child L4 is a live table via the phys map; link the built subtree.
                    let child_l4 = unsafe {
                        &mut *((phys_offset + child.l4_frame.start_address().as_u64())
                            as *mut PageTable)
                    };
                    child_l4[i].set_addr(child_l3.start_address(), uflags);
                }
            }
        }
        // Every low-half subtree is built and linked into the child — now, and only now, commit by
        // copy-on-write-protecting the parent's pages too (this cannot fail, so the parent is only
        // ever modified once success is guaranteed).
        for &(_i, parent_l3, _f) in roots.iter().flatten() {
            // SAFETY: the parent subtree is live and private, reachable via the phys map.
            unsafe { mark_parent_cow(parent_l3, 3, phys_offset) };
        }
        Some(child)
    }

    /// Free every frame this address space privately owns — every present low-half slot's page-table
    /// subtree (`L4[0..KERNEL_L4_START]` → L3 → L2 → L1) and the pages under it, plus the L4 table
    /// itself — returning them to the allocator. The shared high-half kernel entries are left
    /// untouched.
    ///
    /// # Safety
    /// The address space must no longer be active (its CR3 loaded on no core) and no thread may
    /// still use it.
    pub unsafe fn free(self, fa: &mut impl FrameDeallocator<Size4KiB>) {
        // Drop this space's live-thread refcount entry: the frame is going back to the allocator and
        // must not carry a stale count into a future address space that recycles it.
        as_unregister(self.cr3());
        let l4 =
            &*((self.phys_offset + self.l4_frame.start_address().as_u64()) as *const PageTable);
        for i in 0..KERNEL_L4_START {
            let entry = &l4[i];
            if entry.flags().contains(PageTableFlags::PRESENT) {
                if let Ok(l3) = entry.frame() {
                    free_table(l3, 3, self.phys_offset, fa);
                }
            }
        }
        fa.deallocate_frame(self.l4_frame);
    }

    /// Run `f` with an `OffsetPageTable` mapping into *this* address space.
    fn with_mapper<R>(&mut self, f: impl FnOnce(&mut OffsetPageTable) -> R) -> R {
        // SAFETY: the L4 frame is a live page table reachable via the physical-memory map, and
        // `self` is borrowed mutably so no other mapper aliases it.
        let l4 = unsafe {
            &mut *((self.phys_offset + self.l4_frame.start_address().as_u64()) as *mut PageTable)
        };
        let mut mapper = unsafe { OffsetPageTable::new(l4, VirtAddr::new(self.phys_offset)) };
        f(&mut mapper)
    }
}

/// A loaded process: its address space plus where to start executing.
pub struct Process {
    pub pid: u64,
    pub entry: u64,
    address_space: AddressSpace,
    stack_top: u64,
    /// `Some(brk)` for a **Linux**-personality process: its Linux bookkeeping (`LINUX_PIDS`, `brk`,
    /// mmap high-water, vfs) is registered at [`spawn`](Self::spawn) time under the *actual*
    /// scheduler tid the leader runs as — NOT the `pid` field, which comes from a separate counter
    /// and equals the scheduler tid only by single-threaded lockstep (a `CLONE_THREAD` child breaks
    /// that lockstep). Keying by the real tid is what lets threads share one process identity. `None`
    /// for a native process (no Linux bookkeeping).
    linux_brk: Option<u64>,
}

impl Process {
    /// Physical address of this process's top-level page table (its CR3 value).
    pub fn cr3(&self) -> u64 {
        self.address_space.l4_frame.start_address().as_u64()
    }

    /// The initial user stack pointer for this process.
    pub fn stack_top(&self) -> u64 {
        self.stack_top
    }

    /// Free this process's address space (its private page tables and pages) back to the
    /// allocator.
    ///
    /// # Safety
    /// The process must not be running (its CR3 not loaded on any core).
    pub unsafe fn free(self, fa: &mut impl FrameDeallocator<Size4KiB>) {
        self.address_space.free(fa);
    }

    /// Hand this process to the scheduler as a preemptible userspace thread on the calling core,
    /// returning its process id. The process's page table + entry are captured; the address space
    /// stays valid after this `Process` value is dropped (its frames are reclaimed only via an
    /// explicit [`AddressSpace::free`] once the process has exited — e.g. by
    /// [`crate::user::run_program`]).
    pub fn spawn(self) -> u64 {
        // Interrupts off across spawn + Linux marking so the leader (queued on this core) cannot be
        // scheduled — and issue a syscall that finds itself unmarked (routed as native, not Linux) —
        // before its Linux identity is registered under its real scheduler tid.
        x86_64::instructions::interrupts::without_interrupts(|| {
            let tid = crate::sched::thread::spawn_user(self.cr3(), self.entry, self.stack_top);
            if let Some(brk) = self.linux_brk {
                crate::linux::mark(tid, brk);
            }
            tid
        })
    }

    /// Like [`Process::spawn`], but place the userspace thread on the core with APIC id
    /// `apic_id`, so processes run in parallel across cores. Returns its process id.
    pub fn spawn_on(self, apic_id: u8) -> u64 {
        let tid =
            crate::sched::thread::spawn_user_on(apic_id, self.cr3(), self.entry, self.stack_top);
        // A Linux process placed on another core registers its Linux identity under its real tid.
        // (Native processes — the only current `spawn_on` users — have `linux_brk == None`.)
        if let Some(brk) = self.linux_brk {
            crate::linux::mark(tid, brk);
        }
        tid
    }

    /// Load an ELF into a fresh, isolated address space, with no command-line arguments (`argc`
    /// is 0). For programs launched with arguments, use [`Process::load_with_args`].
    pub fn load(
        elf: &[u8],
        fa: &mut impl FrameAllocator<Size4KiB>,
        phys_offset: u64,
    ) -> Option<Process> {
        Self::load_with_args(elf, "", fa, phys_offset)
    }

    /// Load an ELF into a fresh, isolated address space and place `args` (a whitespace-separated
    /// command line; `argv[0]` is its first word) on the new stack as SysV `argc`/`argv`.
    pub fn load_with_args(
        elf: &[u8],
        args: &str,
        fa: &mut impl FrameAllocator<Size4KiB>,
        phys_offset: u64,
    ) -> Option<Process> {
        let mut address_space = AddressSpace::new(fa, phys_offset)?;
        let UserImage { entry, stack_top } = address_space
            .with_mapper(|mapper| user::load_elf(elf, mapper, fa, phys_offset, args))?;
        Some(Process {
            pid: NEXT_PID.fetch_add(1, Ordering::Relaxed),
            address_space,
            entry,
            stack_top,
            linux_brk: None,
        })
    }

    /// Load a **static-PIE Linux ELF** into a fresh address space and mark it a Linux-personality
    /// process (its `syscall`s route to the Linux ABI). `argv`/`envp` are its arguments/environment;
    /// `path` becomes `AT_EXECFN`. See [`crate::linux::load`].
    pub fn load_linux(
        elf: &[u8],
        argv: &[&str],
        envp: &[&str],
        path: &str,
        fa: &mut impl FrameAllocator<Size4KiB>,
        phys_offset: u64,
    ) -> Option<Process> {
        let mut address_space = AddressSpace::new(fa, phys_offset)?;
        let (UserImage { entry, stack_top }, brk) = address_space.with_mapper(|mapper| {
            crate::linux::load(elf, mapper, fa, phys_offset, argv, envp, path)
        })?;
        // NB: the Linux bookkeeping (`LINUX_PIDS`/`brk`/mmap/vfs) is registered at `spawn` time,
        // under the *actual* scheduler tid the leader runs as — see `linux_brk` on `Process` and
        // `spawn`. Marking here (under this separately-minted `pid`) would only match the runtime
        // tid by single-threaded lockstep, which a `CLONE_THREAD` child breaks.
        let pid = NEXT_PID.fetch_add(1, Ordering::Relaxed);
        Some(Process {
            pid,
            address_space,
            entry,
            stack_top,
            linux_brk: Some(brk),
        })
    }

    /// Build a fresh address space for a **static-PIE Linux ELF** and return its raw parts
    /// `(cr3, entry, stack_top, brk)` — *without* allocating a pid or touching Linux bookkeeping.
    /// For `execve`, which replaces a running process's image in place (keeping its pid, fds and
    /// cwd) rather than spawning a new process. The returned `cr3` owns the mapped frames; the
    /// caller must eventually free it (via [`AddressSpace::from_cr3`] + [`AddressSpace::free`]).
    pub fn build_linux_image(
        elf: &[u8],
        argv: &[&str],
        envp: &[&str],
        path: &str,
        fa: &mut impl FrameAllocator<Size4KiB>,
        phys_offset: u64,
    ) -> Option<(u64, u64, u64, u64)> {
        let mut address_space = AddressSpace::new(fa, phys_offset)?;
        let (UserImage { entry, stack_top }, brk) = address_space.with_mapper(|mapper| {
            crate::linux::load(elf, mapper, fa, phys_offset, argv, envp, path)
        })?;
        // `AddressSpace` has no `Drop`, so letting it fall out of scope keeps its frames mapped
        // under `cr3` — exactly what we want (the running thread adopts this address space).
        Some((address_space.cr3(), entry, stack_top, brk))
    }

    /// Run the process in ring 3 in its own address space; return its `exit` code.
    ///
    /// Interrupts are disabled for the whole excursion so no preemption happens while CR3 points
    /// at the process's table (the scheduler has no notion of process contexts), and CR3 is
    /// restored to the kernel table before returning.
    pub fn run(&self) -> u64 {
        let irqs_were_on = x86_64::instructions::interrupts::are_enabled();
        x86_64::instructions::interrupts::disable();

        let (kernel_l4, kernel_flags) = Cr3::read();
        // SAFETY: our L4 clones the kernel's high half (slots [256, 512)), so kernel code/data/stack
        // remain mapped after the switch; ring 3 and the syscall handler run against it, then we
        // restore the kernel table below.
        unsafe { Cr3::write(self.address_space.l4_frame, Cr3Flags::empty()) };

        let code = user::run_at(self.entry, self.stack_top);

        // SAFETY: restoring the exact (frame, flags) CR3 held on entry.
        unsafe { Cr3::write(kernel_l4, kernel_flags) };
        if irqs_were_on {
            x86_64::instructions::interrupts::enable();
        }
        code
    }
}
