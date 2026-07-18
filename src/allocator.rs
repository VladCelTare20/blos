//! Kernel heap: a fixed virtual region mapped in by `init_heap`, managed by a
//! linked-list allocator installed as the global allocator so `Box`, `Vec`, etc. work.

use linked_list_allocator::LockedHeap;
use x86_64::structures::paging::{
    mapper::MapToError, FrameAllocator, Mapper, Page, PageTableFlags, Size4KiB,
};
use x86_64::VirtAddr;

/// Start of the heap's virtual address range (from [`crate::config`]).
pub const HEAP_START: usize = crate::config::HEAP_START;
/// Heap size in bytes (from [`crate::config`]).
pub const HEAP_SIZE: usize = crate::config::HEAP_SIZE;

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();

/// Map the heap region and hand it to the global allocator. Call once, after paging
/// and the frame allocator are up.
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
        ALLOCATOR.lock().init(HEAP_START as *mut u8, HEAP_SIZE);
    }

    Ok(())
}

/// Current heap usage as `(used, free, total)` bytes — backs the shell's `mem` command.
pub fn heap_stats() -> (usize, usize, usize) {
    let heap = ALLOCATOR.lock();
    (heap.used(), heap.free(), heap.size())
}
