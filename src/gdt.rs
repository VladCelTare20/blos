//! Global Descriptor Table + Task State Segment.
//!
//! The only reason a modern 64-bit kernel still needs a GDT is to install a TSS,
//! and the only reason we need a TSS is the Interrupt Stack Table: a set of known-good
//! stacks the CPU switches to for critical faults. We reserve one IST entry so the
//! double-fault handler always runs on a fresh stack — this is what turns a kernel
//! stack overflow into a recoverable double fault instead of a triple-fault reboot.

use lazy_static::lazy_static;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;
use x86_64::VirtAddr;

/// IST slot dedicated to the double-fault handler's stack.
pub const DOUBLE_FAULT_IST_INDEX: u16 = 0;

const IST_STACK_SIZE: usize = 4096 * 5;
const PRIV_STACK_SIZE: usize = 4096 * 5;

lazy_static! {
    static ref TSS: TaskStateSegment = {
        let mut tss = TaskStateSegment::new();
        tss.interrupt_stack_table[DOUBLE_FAULT_IST_INDEX as usize] = {
            static mut STACK: [u8; IST_STACK_SIZE] = [0; IST_STACK_SIZE];
            // `&raw const` takes the address without forming a reference to the mutable
            // static (which would trip the `static_mut_refs` lint). The CPU is the only
            // writer of this region, switching to it on a double fault.
            let stack_start = VirtAddr::from_ptr(&raw const STACK);
            stack_start + IST_STACK_SIZE as u64
        };
        // Privilege-stack (RSP0): the CPU switches to it on any ring-3 → ring-0 transition
        // (a syscall via int 0x80, or an interrupt taken while in user mode).
        tss.privilege_stack_table[0] = {
            static mut PRIV: [u8; PRIV_STACK_SIZE] = [0; PRIV_STACK_SIZE];
            VirtAddr::from_ptr(&raw const PRIV) + PRIV_STACK_SIZE as u64
        };
        tss
    };
}

/// GDT segment selectors, including the ring-3 user segments used to enter and leave userspace.
pub struct Selectors {
    pub kernel_code: SegmentSelector,
    pub kernel_data: SegmentSelector,
    pub user_code: SegmentSelector,
    pub user_data: SegmentSelector,
    tss_selector: SegmentSelector,
}

lazy_static! {
    static ref GDT: (GlobalDescriptorTable, Selectors) = {
        let mut gdt = GlobalDescriptorTable::new();
        let kernel_code = gdt.append(Descriptor::kernel_code_segment());
        let kernel_data = gdt.append(Descriptor::kernel_data_segment());
        let user_data = gdt.append(Descriptor::user_data_segment());
        let user_code = gdt.append(Descriptor::user_code_segment());
        let tss_selector = gdt.append(Descriptor::tss_segment(&TSS));
        (
            gdt,
            Selectors {
                kernel_code,
                kernel_data,
                user_code,
                user_data,
                tss_selector,
            },
        )
    };
}

/// The GDT selectors (kernel + user segments).
pub fn selectors() -> &'static Selectors {
    &GDT.1
}

/// Base address of the TSS currently loaded on *this* core, decoded from the task register and
/// the GDT — so RSP0 helpers touch the right per-core TSS without any registration step (the BSP
/// and each AP load their own TSS at boot, before per-CPU state is even installed).
fn current_tss_base() -> u64 {
    let tr: u16;
    let mut gdtr = [0u8; 10]; // 2-byte limit + 8-byte base
                              // SAFETY: `str` reads the task register; `sgdt` stores the GDT pointer into our buffer.
    unsafe {
        core::arch::asm!("str {0:x}", out(reg) tr, options(nomem, nostack, preserves_flags));
        core::arch::asm!("sgdt [{}]", in(reg) gdtr.as_mut_ptr(), options(nostack, preserves_flags));
    }
    let gdt_base = u64::from_le_bytes(gdtr[2..10].try_into().unwrap());
    let desc = (gdt_base + (tr & !0x7) as u64) as *const u8;
    // Decode the 64-bit system-segment (TSS) descriptor's split base field.
    // SAFETY: the task register indexes a valid 16-byte TSS descriptor in the loaded GDT.
    unsafe {
        let d = |i: usize| *desc.add(i) as u64;
        d(2) | (d(3) << 8)
            | (d(4) << 16)
            | (d(7) << 24)
            | (d(8) << 32)
            | (d(9) << 40)
            | (d(10) << 48)
            | (d(11) << 56)
    }
}

/// Byte offset of `privilege_stack_table[0]` (RSP0) within the packed TSS: it follows the
/// 4-byte `reserved_1` field.
const RSP0_OFFSET: u64 = 4;

/// The stack (RSP0) the CPU switches to on a ring-3 → ring-0 transition, on this core.
pub fn privilege_stack() -> VirtAddr {
    // SAFETY: reading RSP0 from this core's live TSS (packed, so an unaligned u64 read).
    let rsp0 = unsafe { ((current_tss_base() + RSP0_OFFSET) as *const u64).read_unaligned() };
    VirtAddr::new(rsp0)
}

/// Set the RSP0 the CPU switches to on the *next* ring-3 → ring-0 transition on this core. Used
/// both to give nested userspace its own syscall stack and, per context switch, to point RSP0 at
/// the incoming userspace thread's kernel stack — so a ring-3 trap always lands on the running
/// thread's own stack, on whichever core it runs.
///
/// RSP0 is consulted only on a privilege-raising transition (never while the kernel runs in ring
/// 0), and each core writes only its own TSS, so there is no concurrent reader.
pub fn set_privilege_stack(top: VirtAddr) {
    // SAFETY: writing RSP0 into this core's live TSS (packed, so an unaligned u64 write).
    unsafe {
        ((current_tss_base() + RSP0_OFFSET) as *mut u64).write_unaligned(top.as_u64());
    }
}

/// Load the GDT and point CS + the TSS register at our descriptors.
pub fn init() {
    use x86_64::instructions::segmentation::{Segment, CS};
    use x86_64::instructions::tables::load_tss;

    GDT.0.load();
    // SAFETY: both selectors index valid entries in the GDT loaded on the line above;
    // reloading CS and the task register with them is the defined boot sequence.
    unsafe {
        CS::set_reg(GDT.1.kernel_code);
        load_tss(GDT.1.tss_selector);
    }
    stash_tss_base_for_syscall();
}

/// Point KERNEL_GS_BASE at this core's TSS base so the `syscall` fast path can reach RSP0 (the
/// kernel stack) through GS after a `swapgs` — see `crate::user::syscall_entry_fast`. KERNEL_GS_BASE
/// is otherwise unused (BlOS keeps the active GS = the per-cpu block in both rings and never swaps
/// elsewhere), so the syscall stub's balanced swapgs pair leaves it untouched. Call after
/// `load_tss` on every core.
fn stash_tss_base_for_syscall() {
    use x86_64::registers::model_specific::KernelGsBase;
    KernelGsBase::write(VirtAddr::new(current_tss_base()));
}

/// Build and load a fresh, heap-allocated GDT + TSS (with its own double-fault IST stack)
/// for an Application Processor. Each core must have its own TSS so their fault stacks
/// never alias. Requires the heap to be up (true by the time APs boot).
pub fn init_ap() {
    use alloc::boxed::Box;
    use x86_64::instructions::segmentation::{Segment, CS, DS, ES, SS};
    use x86_64::instructions::tables::load_tss;

    // `vec!` allocates the stack directly on the heap; `Box::new([0; N])` would first
    // build the whole array as a stack temporary (huge in debug builds) and overflow.
    let ist_stack: &'static mut [u8] = alloc::vec![0u8; IST_STACK_SIZE].leak();
    let stack_end = VirtAddr::from_ptr(ist_stack.as_ptr()) + IST_STACK_SIZE as u64;

    let tss: &'static mut TaskStateSegment = Box::leak(Box::new(TaskStateSegment::new()));
    tss.interrupt_stack_table[DOUBLE_FAULT_IST_INDEX as usize] = stack_end;

    // Same segment layout and order as the BSP's GDT, so the shared user/kernel selectors
    // (`selectors()`) index valid descriptors on every core — otherwise a userspace thread
    // scheduled onto an AP would #GP loading the user data/code segments.
    let gdt: &'static mut GlobalDescriptorTable = Box::leak(Box::new(GlobalDescriptorTable::new()));
    let code_selector = gdt.append(Descriptor::kernel_code_segment());
    let _ = gdt.append(Descriptor::kernel_data_segment());
    let _ = gdt.append(Descriptor::user_data_segment());
    let _ = gdt.append(Descriptor::user_code_segment());
    let tss_selector = gdt.append(Descriptor::tss_segment(tss));

    gdt.load();
    // SAFETY: the selectors index valid entries in the GDT just loaded (leaked to
    // 'static so it outlives this core); reloading CS + the task register is the sequence.
    // The data/stack segments still hold the trampoline GDT's 0x10 selector, which is the
    // TSS in *this* GDT — reset them to null (valid in 64-bit ring 0) so the first iretq
    // doesn't #GP loading SS.
    unsafe {
        CS::set_reg(code_selector);
        SS::set_reg(SegmentSelector(0));
        DS::set_reg(SegmentSelector(0));
        ES::set_reg(SegmentSelector(0));
        load_tss(tss_selector);
    }
    stash_tss_base_for_syscall();
}
