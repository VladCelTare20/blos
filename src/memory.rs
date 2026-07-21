//! Virtual memory: the active page table and a frame allocator backed by the
//! bootloader's memory map.
//!
//! The bootloader is built with `map_physical_memory`, so all physical memory is
//! mapped at a fixed virtual offset (`BootInfo::physical_memory_offset`). That lets
//! us reach any page table frame by adding the offset to its physical address.

use bootloader_api::info::{MemoryRegionKind, MemoryRegions};
use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags, PhysFrame, Size4KiB,
};
use x86_64::{registers::control::Cr3, PhysAddr, VirtAddr};

/// The physical-memory mapping offset, published here the moment [`init`] runs so that lock-free
/// consumers (a page-table walk validating a user pointer) can translate physical frame addresses
/// without taking the global memory-manager lock or even requiring [`install_global`]. Sentinel 0
/// means "not yet initialized".
static PHYS_OFFSET: AtomicU64 = AtomicU64::new(0);

/// The physical-memory mapping offset, or 0 if [`init`] has not run. Adding this to a physical
/// address yields a virtual address that reads that physical memory.
pub fn phys_offset() -> u64 {
    PHYS_OFFSET.load(Ordering::Relaxed)
}

/// Build an `OffsetPageTable` over the currently active level-4 table.
///
/// # Safety
/// The caller must guarantee that all physical memory is mapped at
/// `physical_memory_offset` and that this is called exactly once — aliasing the
/// returned `&mut PageTable` would be undefined behaviour.
pub unsafe fn init(physical_memory_offset: VirtAddr) -> OffsetPageTable<'static> {
    PHYS_OFFSET.store(physical_memory_offset.as_u64(), Ordering::Relaxed);
    let level_4_table = active_level_4_table(physical_memory_offset);
    OffsetPageTable::new(level_4_table, physical_memory_offset)
}

/// # Safety
/// Same contract as [`init`]: the physical-memory mapping must be valid and the
/// returned reference must be the unique mutable alias of the active L4 table.
unsafe fn active_level_4_table(physical_memory_offset: VirtAddr) -> &'static mut PageTable {
    let (level_4_table_frame, _) = Cr3::read();
    let phys = level_4_table_frame.start_address();
    let virt = physical_memory_offset + phys.as_u64();
    let page_table_ptr: *mut PageTable = virt.as_mut_ptr();
    &mut *page_table_ptr
}

/// A frame allocator that hands out usable physical frames drawn from the bootloader's memory
/// map. Freed frames (e.g. from an exited process's page tables and pages) are returned to a free
/// list and reused before the bump pointer advances, so process churn no longer leaks memory.
pub struct BootInfoFrameAllocator {
    memory_regions: &'static MemoryRegions,
    /// Index of the usable region currently being handed out.
    region_idx: usize,
    /// Next frame's physical address within that region.
    next_addr: u64,
    /// Frames returned via [`FrameDeallocator`], reused before bumping. Empty until the heap is up
    /// (`Vec::new` doesn't allocate), so it's safe to construct before heap init.
    free_list: alloc::vec::Vec<PhysFrame>,
}

impl BootInfoFrameAllocator {
    /// # Safety
    /// The caller must guarantee that `memory_regions` is valid and that all frames it
    /// marks `Usable` really are unused — otherwise handed-out frames could alias
    /// live memory.
    pub unsafe fn init(memory_regions: &'static MemoryRegions) -> Self {
        BootInfoFrameAllocator {
            memory_regions,
            region_idx: 0,
            next_addr: 0,
            free_list: alloc::vec::Vec::new(),
        }
    }

    /// How many frames have been handed out from the bump region (excluding reuse). A test uses
    /// this to confirm that freeing lets later allocations reuse frames instead of growing.
    pub fn bump_frames_used(&self) -> u64 {
        let mut total = 0u64;
        for (i, region) in self
            .memory_regions
            .iter()
            .filter(|r| r.kind == MemoryRegionKind::Usable)
            .enumerate()
        {
            if i < self.region_idx {
                total += (region.end - region.start) / 4096;
            } else if i == self.region_idx {
                total += (self.next_addr.max(region.start) - region.start) / 4096;
                break;
            }
        }
        total
    }
}

// SAFETY: frames come only from regions the bootloader marked `Usable` or from the free list
// (frames previously handed out and since returned), so no live frame is ever handed out twice.
unsafe impl FrameAllocator<Size4KiB> for BootInfoFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        // Reuse a freed frame first.
        if let Some(frame) = self.free_list.pop() {
            return Some(frame);
        }
        loop {
            let region = self
                .memory_regions
                .iter()
                .filter(|r| r.kind == MemoryRegionKind::Usable)
                .nth(self.region_idx)?;
            let start = region.start;
            let end = region.end;
            if self.next_addr < start {
                self.next_addr = start;
            }
            if self.next_addr + 4096 <= end {
                let frame = PhysFrame::containing_address(PhysAddr::new(self.next_addr));
                self.next_addr += 4096;
                return Some(frame);
            }
            // Region exhausted; advance to the next usable region.
            self.region_idx += 1;
            self.next_addr = 0;
        }
    }
}

impl x86_64::structures::paging::FrameDeallocator<Size4KiB> for BootInfoFrameAllocator {
    /// # Safety
    /// `frame` must be a frame previously handed out by this allocator that is no longer mapped
    /// or otherwise in use — otherwise it could be handed out again while still live.
    unsafe fn deallocate_frame(&mut self, frame: PhysFrame) {
        self.free_list.push(frame);
    }
}

/// The kernel's virtual-memory state, published globally once boot finishes mapping so that
/// later, task-context code (e.g. the shell loading a userspace program) can allocate frames
/// and map pages without threading the mapper and allocator through every call.
pub struct MemoryManager {
    pub mapper: OffsetPageTable<'static>,
    pub frame_allocator: BootInfoFrameAllocator,
    pub phys_offset: u64,
}

// SAFETY: after boot, the single kernel address space is shared by all cores; every access
// goes through the `MEMORY` mutex below, which serializes the `&mut` handoff.
unsafe impl Send for MemoryManager {}

static MEMORY: spin::Mutex<Option<MemoryManager>> = spin::Mutex::new(None);

/// Publish the mapper + frame allocator globally. Call once, after boot-time mapping is done
/// and before any task-context code needs to allocate or map.
pub fn install_global(
    mapper: OffsetPageTable<'static>,
    frame_allocator: BootInfoFrameAllocator,
    phys_offset: u64,
) {
    *MEMORY.lock() = Some(MemoryManager {
        mapper,
        frame_allocator,
        phys_offset,
    });
}

/// Run `f` with the global mapper + frame allocator + physical-memory offset, if installed.
pub fn with_global<R>(
    f: impl FnOnce(&mut OffsetPageTable<'static>, &mut BootInfoFrameAllocator, u64) -> R,
) -> Option<R> {
    let mut guard = MEMORY.lock();
    guard
        .as_mut()
        .map(|m| f(&mut m.mapper, &mut m.frame_allocator, m.phys_offset))
}

/// Run `f` with a mapper over the **currently active** address space (from `CR3`) plus the global
/// frame allocator and physical-memory offset. Use this to map pages into the *running process*
/// during a syscall (`mmap`/`brk`) — unlike [`with_global`], whose mapper is the kernel's own L4.
pub fn with_active_mapper<R>(
    f: impl FnOnce(&mut OffsetPageTable, &mut BootInfoFrameAllocator, u64) -> R,
) -> Option<R> {
    with_global(|_kernel, fa, phys_offset| {
        let (l4_frame, _) = Cr3::read();
        // SAFETY: the active L4 table, reached through the physical-memory map; the global lock
        // (held by `with_global`) serializes access, and the process is single-threaded.
        let table =
            unsafe { &mut *((phys_offset + l4_frame.start_address().as_u64()) as *mut PageTable) };
        let mut active = unsafe { OffsetPageTable::new(table, VirtAddr::new(phys_offset)) };
        f(&mut active, fa, phys_offset)
    })
}

/// Identity-map a physical frame (`phys` → `phys`) as writable and executable — used to
/// keep the AP trampoline reachable at its low physical address once paging turns on.
pub fn identity_map(
    mapper: &mut OffsetPageTable,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys: u64,
) {
    use x86_64::structures::paging::mapper::MapToError;
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(phys));
    let frame = PhysFrame::containing_address(PhysAddr::new(phys));
    let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
    // SAFETY: identity mapping a low frame to itself; the frame is only used by the
    // trampoline. An already-present identical mapping is fine to ignore.
    unsafe {
        match mapper.map_to(page, frame, flags, frame_allocator) {
            Ok(flush) => flush.flush(),
            Err(MapToError::PageAlreadyMapped(_)) => {}
            Err(e) => panic!("identity_map({:#x}) failed: {:?}", phys, e),
        }
    }
}

/// Map a device MMIO frame (`phys`) to a chosen virtual address as writable and
/// uncacheable — used for the Local APIC / IO-APIC register pages.
///
/// MMIO windows sit in the kernel high half; map them at boot, before the first `AddressSpace::new`
/// — a high-half L4 *slot* first populated after the first process exists would not propagate into
/// the L4 tables already cloned to live processes (see `AddressSpace::new`).
pub fn map_mmio(
    mapper: &mut OffsetPageTable,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys: u64,
    virt: u64,
) {
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt));
    let frame = PhysFrame::containing_address(PhysAddr::new(phys));
    let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_CACHE;
    // SAFETY: `phys` is a device MMIO frame (from ACPI) mapped to a fresh, otherwise
    // unused virtual page; MMIO memory is not RAM so no aliasing of kernel data occurs.
    unsafe {
        mapper
            .map_to(page, frame, flags, frame_allocator)
            .expect("MMIO map_to failed")
            .flush();
    }
}

/// Map `page` to the VGA text-buffer frame (0xb8000) as writable — a small,
/// self-contained demonstration/verification of the mapper and frame allocator.
pub fn create_example_mapping(
    page: Page,
    mapper: &mut OffsetPageTable,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
) {
    let frame = PhysFrame::containing_address(PhysAddr::new(0xb8000));
    let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;

    // SAFETY: we map a fresh, caller-chosen page to the well-known VGA frame; the
    // frame is device memory that is safe to alias for text output.
    let map_to_result = unsafe { mapper.map_to(page, frame, flags, frame_allocator) };
    map_to_result.expect("map_to failed").flush();
}
