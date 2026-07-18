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
        tss
    };
}

struct Selectors {
    code_selector: SegmentSelector,
    tss_selector: SegmentSelector,
}

lazy_static! {
    static ref GDT: (GlobalDescriptorTable, Selectors) = {
        let mut gdt = GlobalDescriptorTable::new();
        let code_selector = gdt.append(Descriptor::kernel_code_segment());
        let tss_selector = gdt.append(Descriptor::tss_segment(&TSS));
        (
            gdt,
            Selectors {
                code_selector,
                tss_selector,
            },
        )
    };
}

/// Load the GDT and point CS + the TSS register at our descriptors.
pub fn init() {
    use x86_64::instructions::segmentation::{Segment, CS};
    use x86_64::instructions::tables::load_tss;

    GDT.0.load();
    // SAFETY: both selectors index valid entries in the GDT loaded on the line above;
    // reloading CS and the task register with them is the defined boot sequence.
    unsafe {
        CS::set_reg(GDT.1.code_selector);
        load_tss(GDT.1.tss_selector);
    }
}
