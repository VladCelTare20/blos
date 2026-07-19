//! Processes with isolated virtual address spaces.
//!
//! Each process gets its own top-level page table (L4). It copies every *present* entry from
//! the kernel's L4 — so kernel code, the heap, the physical-memory map, and stacks are all
//! reachable from ring 0 — but leaves slot [`user::USER_L4_INDEX`] empty, giving the process a
//! private 512 GiB user region ([`user::DEMO_LOAD_ADDR`]..). Because that slot is untouched by
//! the kernel, two processes can map the *same* user virtual addresses to different frames
//! without colliding: real memory isolation. Running a process switches CR3 to its table,
//! drops to ring 3, and — when the program calls `exit` — switches CR3 back. [`AddressSpace::free`]
//! reclaims a dead process's private frames to the allocator's free list.

use crate::user::{self, UserImage};
use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::registers::control::{Cr3, Cr3Flags};
use x86_64::structures::paging::{
    FrameAllocator, FrameDeallocator, OffsetPageTable, PageTable, PageTableFlags, PhysFrame,
    Size4KiB,
};
use x86_64::{PhysAddr, VirtAddr};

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
                    fa.deallocate_frame(child); // a mapped user page
                }
            }
        }
    }
    fa.deallocate_frame(frame); // the table itself
}

static NEXT_PID: AtomicU64 = AtomicU64::new(1);

/// A process's private address space: a fresh L4 table sharing the kernel's mappings.
pub struct AddressSpace {
    l4_frame: PhysFrame,
    phys_offset: u64,
}

impl AddressSpace {
    /// Create a new address space by cloning the current (kernel) L4's present entries, leaving
    /// the user slot private.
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
        for (i, entry) in kernel_l4.iter().enumerate() {
            // Share every kernel entry; keep the user slot private (empty) for this process.
            if i != user::USER_L4_INDEX && entry.flags().contains(PageTableFlags::PRESENT) {
                new_l4[i].set_addr(entry.addr(), entry.flags());
            }
        }
        Some(AddressSpace {
            l4_frame: frame,
            phys_offset,
        })
    }

    /// Reconstruct an address space from a raw CR3 value (its L4 frame's physical address), to
    /// free it once its owning process has exited.
    pub fn from_cr3(cr3: u64, phys_offset: u64) -> AddressSpace {
        AddressSpace {
            l4_frame: PhysFrame::containing_address(PhysAddr::new(cr3)),
            phys_offset,
        }
    }

    /// Free every frame this address space privately owns — the user region's page-table subtree
    /// (`L4[USER_L4_INDEX]` → L3 → L2 → L1) and the pages under it, plus the L4 table itself —
    /// returning them to the allocator. The shared kernel entries are left untouched.
    ///
    /// # Safety
    /// The address space must no longer be active (its CR3 loaded on no core) and no thread may
    /// still use it.
    pub unsafe fn free(self, fa: &mut impl FrameDeallocator<Size4KiB>) {
        let l4 =
            &*((self.phys_offset + self.l4_frame.start_address().as_u64()) as *const PageTable);
        let entry = &l4[user::USER_L4_INDEX];
        if entry.flags().contains(PageTableFlags::PRESENT) {
            if let Ok(l3) = entry.frame() {
                free_table(l3, 3, self.phys_offset, fa);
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
        crate::sched::thread::spawn_user(self.cr3(), self.entry, self.stack_top)
    }

    /// Like [`Process::spawn`], but place the userspace thread on the core with APIC id
    /// `apic_id`, so processes run in parallel across cores. Returns its process id.
    pub fn spawn_on(self, apic_id: u8) -> u64 {
        crate::sched::thread::spawn_user_on(apic_id, self.cr3(), self.entry, self.stack_top)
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
        })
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
        // SAFETY: our L4 clones every present kernel entry, so kernel code/data/stack remain
        // mapped after the switch; ring 3 and the syscall handler run against it, then we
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
