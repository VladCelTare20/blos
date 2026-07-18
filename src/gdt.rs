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

/// The stack (RSP0) the CPU switches to on a ring-3 → ring-0 transition.
pub fn privilege_stack() -> VirtAddr {
    TSS.privilege_stack_table[0]
}

/// Set the RSP0 the CPU switches to on the *next* ring-3 → ring-0 transition. Used to give each
/// level of nested userspace (a program that `spawn`s another) its own kernel syscall stack, so
/// an inner program's syscalls don't clobber an outer one's in-flight stack frame.
///
/// Safe in practice on this single-core, non-preemptible userspace path: RSP0 is consulted only
/// on a ring-3 → ring-0 switch (a syscall — interrupts are masked in ring 3), never while the
/// kernel runs in ring 0, so there is no concurrent reader.
pub fn set_privilege_stack(top: VirtAddr) {
    // SAFETY: the TSS lives in a static; the CPU only reads privilege_stack_table[0] on the next
    // privilege-raising transition, and userspace here is entered from one core at a time.
    unsafe {
        let tss = &*TSS as *const TaskStateSegment as *mut TaskStateSegment;
        (*tss).privilege_stack_table[0] = top;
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

    let gdt: &'static mut GlobalDescriptorTable = Box::leak(Box::new(GlobalDescriptorTable::new()));
    let code_selector = gdt.append(Descriptor::kernel_code_segment());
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
}
