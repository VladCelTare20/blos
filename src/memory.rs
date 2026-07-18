//! Virtual memory: the active page table and a frame allocator backed by the
//! bootloader's memory map.
//!
//! The bootloader is built with `map_physical_memory`, so all physical memory is
//! mapped at a fixed virtual offset (`BootInfo::physical_memory_offset`). That lets
//! us reach any page table frame by adding the offset to its physical address.

use bootloader::bootinfo::{MemoryMap, MemoryRegionType};
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags, PhysFrame, Size4KiB,
};
use x86_64::{registers::control::Cr3, PhysAddr, VirtAddr};

/// Build an `OffsetPageTable` over the currently active level-4 table.
///
/// # Safety
/// The caller must guarantee that all physical memory is mapped at
/// `physical_memory_offset` and that this is called exactly once — aliasing the
/// returned `&mut PageTable` would be undefined behaviour.
pub unsafe fn init(physical_memory_offset: VirtAddr) -> OffsetPageTable<'static> {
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

/// A frame allocator that hands out usable physical frames drawn from the
/// bootloader's memory map, one at a time.
pub struct BootInfoFrameAllocator {
    memory_map: &'static MemoryMap,
    next: usize,
}

impl BootInfoFrameAllocator {
    /// # Safety
    /// The caller must guarantee that `memory_map` is valid and that all frames it
    /// marks `Usable` really are unused — otherwise handed-out frames could alias
    /// live memory.
    pub unsafe fn init(memory_map: &'static MemoryMap) -> Self {
        BootInfoFrameAllocator {
            memory_map,
            next: 0,
        }
    }

    /// Iterator over the 4 KiB frames in all `Usable` regions of the memory map.
    fn usable_frames(&self) -> impl Iterator<Item = PhysFrame> + '_ {
        self.memory_map
            .iter()
            .filter(|r| r.region_type == MemoryRegionType::Usable)
            .map(|r| r.range.start_addr()..r.range.end_addr())
            .flat_map(|r| r.step_by(4096))
            .map(|addr| PhysFrame::containing_address(PhysAddr::new(addr)))
    }
}

// SAFETY: `usable_frames` only yields frames from regions the bootloader marked
// `Usable`, and `next` advances monotonically, so no frame is ever handed out twice.
unsafe impl FrameAllocator<Size4KiB> for BootInfoFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        let frame = self.usable_frames().nth(self.next);
        self.next += 1;
        frame
    }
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
