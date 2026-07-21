//! Kernel heap: a fixed virtual region mapped in by `init_heap`, managed by a linked-list
//! allocator and fronted by per-CPU **magazines** so the hot small-object path avoids the
//! global lock.
//!
//! Each core keeps a small freelist ("magazine") per size class. A small allocation pops from
//! the local magazine — no lock, no cross-core traffic — and a free pushes back to it; only a
//! magazine miss (empty on alloc) or overflow (full on free) touches the shared linked-list
//! heap. Because a size class is a pure function of the `Layout`, a block is always obtained
//! from and returned to the global heap with the *same* canonical class layout, so provenance
//! stays consistent even when a block is freed on a different core than it was allocated on.
//!
//! Magazine access is single-core (each core touches only its own) with interrupts disabled,
//! so it needs no lock; the fast path is gated on [`enable_percpu_caching`], set once every
//! core has installed its per-CPU block, so `this_cpu()` is always valid on that path.

use crate::percpu;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use linked_list_allocator::LockedHeap;
use x86_64::instructions::interrupts;
use x86_64::structures::paging::{
    mapper::MapToError, FrameAllocator, Mapper, Page, PageTableFlags, Size4KiB,
};
use x86_64::VirtAddr;

/// Start of the heap's virtual address range (from [`crate::config`]).
pub const HEAP_START: usize = crate::config::HEAP_START;
/// Heap size in bytes (from [`crate::config`]).
pub const HEAP_SIZE: usize = crate::config::HEAP_SIZE;

/// Size classes (bytes) served by the per-CPU magazines. Powers of two so a class block is
/// aligned to its size and satisfies any layout with `size ≤ class` and `align ≤ class`.
const SIZE_CLASSES: [usize; 5] = [16, 32, 64, 128, 256];
const NUM_CLASSES: usize = SIZE_CLASSES.len();
/// Largest class a magazine holds per core before overflowing back to the global heap.
const MAGAZINE_CAPACITY: usize = 256;

/// The size class index for `layout`, or `None` if it's too big/over-aligned to cache.
fn size_class(layout: Layout) -> Option<usize> {
    let need = layout.size().max(layout.align()).max(1);
    SIZE_CLASSES.iter().position(|&c| c >= need)
}

/// Canonical global-heap layout for class `c`: size == align == the class size, so every
/// block of a class is allocated and freed identically regardless of the caller's layout.
fn class_layout(class: usize) -> Layout {
    let size = SIZE_CLASSES[class];
    // SAFETY: SIZE_CLASSES entries are non-zero powers of two.
    unsafe { Layout::from_size_align_unchecked(size, size) }
}

/// One core's freelist for a single size class: an intrusive singly-linked stack threaded
/// through the free blocks themselves (each free block's first word holds the next pointer).
struct Magazine {
    head: *mut u8,
    count: usize,
}

impl Magazine {
    const EMPTY: Magazine = Magazine {
        head: ptr::null_mut(),
        count: 0,
    };

    /// Pop a cached block, or `None` if empty.
    ///
    /// # Safety
    /// Caller owns this core's magazine and runs with interrupts disabled.
    unsafe fn pop(&mut self) -> Option<*mut u8> {
        if self.head.is_null() {
            return None;
        }
        let block = self.head;
        // The free block's first word is the next pointer.
        self.head = *(block as *mut *mut u8);
        self.count -= 1;
        Some(block)
    }

    /// Push a freed block; returns false if the magazine is full (caller frees it to the heap).
    ///
    /// # Safety
    /// `block` is a valid class-sized block; caller owns this core's magazine with interrupts
    /// disabled.
    unsafe fn push(&mut self, block: *mut u8) -> bool {
        if self.count >= MAGAZINE_CAPACITY {
            return false;
        }
        *(block as *mut *mut u8) = self.head;
        self.head = block;
        self.count += 1;
        true
    }
}

/// A core's per-size-class magazines. Touched only by its owning core (interrupts disabled),
/// so the interior mutability carries no data race.
pub struct CpuMagazines {
    classes: UnsafeCell<[Magazine; NUM_CLASSES]>,
}

// SAFETY: every access is confined to the owning core with interrupts off (see module docs).
unsafe impl Sync for CpuMagazines {}

impl CpuMagazines {
    pub const fn new() -> Self {
        CpuMagazines {
            classes: UnsafeCell::new([Magazine::EMPTY; NUM_CLASSES]),
        }
    }

    /// Raw pointer to the magazine for `class`.
    ///
    /// # Safety
    /// Deref only on the owning core with interrupts disabled. `class` must be in range.
    unsafe fn magazine(&self, class: usize) -> *mut Magazine {
        (self.classes.get() as *mut Magazine).add(class)
    }
}

impl Default for CpuMagazines {
    fn default() -> Self {
        Self::new()
    }
}

/// Set once every core has installed its per-CPU block, after which the magazine fast path may
/// dereference `this_cpu()` freely.
static CACHING_ON: AtomicBool = AtomicBool::new(false);

/// Turn on per-CPU allocation caching. Call once, after all cores are online and installed.
pub fn enable_percpu_caching() {
    CACHING_ON.store(true, Ordering::SeqCst);
}

/// Whether the per-CPU magazine fast path is active.
pub fn caching_enabled() -> bool {
    CACHING_ON.load(Ordering::Relaxed)
}

/// The global heap fronted by per-CPU magazines.
struct MagazineHeap {
    heap: LockedHeap,
}

impl MagazineHeap {
    const fn empty() -> Self {
        MagazineHeap {
            heap: LockedHeap::empty(),
        }
    }
}

unsafe impl GlobalAlloc for MagazineHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if let Some(class) = size_class(layout) {
            if CACHING_ON.load(Ordering::Relaxed) {
                let mag = percpu::this_cpu().magazines.magazine(class);
                if let Some(block) = interrupts::without_interrupts(|| (*mag).pop()) {
                    return block;
                }
            }
            // Miss (or caching not on yet): mint a fresh canonical class block from the heap.
            return self.heap.alloc(class_layout(class));
        }
        self.heap.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(class) = size_class(layout) {
            if CACHING_ON.load(Ordering::Relaxed) {
                let mag = percpu::this_cpu().magazines.magazine(class);
                if interrupts::without_interrupts(|| (*mag).push(ptr)) {
                    return;
                }
            }
            // Magazine full (or caching off): return the block with its canonical class layout.
            self.heap.dealloc(ptr, class_layout(class));
            return;
        }
        self.heap.dealloc(ptr, layout);
    }
}

#[global_allocator]
static ALLOCATOR: MagazineHeap = MagazineHeap::empty();

/// Map the heap region and hand it to the global allocator. Call once, after paging
/// and the frame allocator are up.
///
/// Must run at boot, before the first `AddressSpace::new`: `HEAP_START` occupies a high-half L4
/// slot, and a high-half L4 *slot* first populated after the first process exists would not
/// propagate into the L4 tables already cloned to live processes (see `AddressSpace::new`).
pub fn init_heap(
    mapper: &mut impl Mapper<Size4KiB>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
) -> Result<(), MapToError<Size4KiB>> {
    let page_range = {
        let heap_start = VirtAddr::new(HEAP_START as u64);
        let heap_end = heap_start + HEAP_SIZE as u64 - 1u64;
        let heap_start_page = Page::containing_address(heap_start);
        let heap_end_page = Page::containing_address(heap_end);
        Page::range_inclusive(heap_start_page, heap_end_page)
    };

    for page in page_range {
        let frame = frame_allocator
            .allocate_frame()
            .ok_or(MapToError::FrameAllocationFailed)?;
        let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        // SAFETY: `page` is a fresh page in the dedicated, otherwise-unmapped heap range
        // and `frame` is a unique usable frame, so this mapping cannot alias live memory.
        unsafe {
            mapper.map_to(page, frame, flags, frame_allocator)?.flush();
        }
    }

    // SAFETY: the entire [HEAP_START, HEAP_START + HEAP_SIZE) range was just mapped
    // writable above and is owned solely by this allocator.
    unsafe {
        ALLOCATOR.heap.lock().init(HEAP_START as *mut u8, HEAP_SIZE);
    }

    Ok(())
}

/// Current heap usage as `(used, free, total)` bytes — backs the shell's `mem` command. This
/// reflects the shared heap; blocks parked in per-CPU magazines read as "used".
pub fn heap_stats() -> (usize, usize, usize) {
    let heap = ALLOCATOR.heap.lock();
    (heap.used(), heap.free(), heap.size())
}

#[cfg(test)]
mod tests {
    use super::{class_layout, size_class, SIZE_CLASSES};
    use core::alloc::Layout;

    #[test_case]
    fn size_class_routes_by_size_and_alignment() {
        let of = |size, align| size_class(Layout::from_size_align(size, align).unwrap());
        assert_eq!(of(1, 1), Some(0)); // rounds up to the 16-byte class
        assert_eq!(of(16, 1), Some(0));
        assert_eq!(of(17, 1), Some(1)); // 32
        assert_eq!(of(8, 64), Some(2)); // alignment 64 forces the 64-byte class
        assert_eq!(of(256, 1), Some(4));
        assert_eq!(of(257, 1), None); // too big to cache
        assert_eq!(of(16, 512), None); // over-aligned to cache
    }

    #[test_case]
    fn class_layout_is_canonical_size_equals_align() {
        for (i, &sz) in SIZE_CLASSES.iter().enumerate() {
            let l = class_layout(i);
            assert_eq!(l.size(), sz);
            assert_eq!(l.align(), sz);
        }
    }
}
