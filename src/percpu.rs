//! Per-CPU state, reached in O(1) through the `GS` base.
//!
//! Each core's `GS` base points at its own [`PerCpu`] block; the block's first field is
//! its own address, so [`this_cpu`] is a single `gs:[0]` load. Blocks are allocated once
//! on the BSP (heap, leaked to `'static`) and each core installs its own.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::registers::model_specific::GsBase;
use x86_64::VirtAddr;

/// Upper bound on tracked CPUs (APIC IDs are 8-bit).
pub const MAX_CPUS: usize = 256;

/// Per-core control block. `self_ptr` MUST remain the first field — [`this_cpu`] reads it
/// from `gs:[0]`. Scheduler fields are added in later stages.
#[repr(C)]
pub struct PerCpu {
    self_ptr: u64,
    pub cpu_index: usize,
    pub apic_id: u32,
}

static CPU_BLOCKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Allocate the PerCpu block for `cpu_index` (called on the BSP for every core).
pub fn allocate(cpu_index: usize, apic_id: u32) {
    let block = Box::leak(Box::new(PerCpu {
        self_ptr: 0,
        cpu_index,
        apic_id,
    }));
    block.self_ptr = block as *const PerCpu as u64;
    CPU_BLOCKS[cpu_index].store(block.self_ptr, Ordering::SeqCst);
}

/// Point this core's `GS` base at its PerCpu block. Call once, early, on each core.
pub fn install(cpu_index: usize) {
    let ptr = CPU_BLOCKS[cpu_index].load(Ordering::SeqCst);
    GsBase::write(VirtAddr::new(ptr));
}

/// This core's PerCpu block. Only valid after [`install`] has run on this core.
pub fn this_cpu() -> &'static PerCpu {
    let ptr: u64;
    // SAFETY: after install(), the GS base points at a PerCpu whose first field holds its
    // own address, so gs:[0] is exactly that pointer.
    unsafe {
        core::arch::asm!("mov {}, gs:[0]", out(reg) ptr, options(nostack, preserves_flags));
        &*(ptr as *const PerCpu)
    }
}

#[cfg(test)]
mod tests {
    use super::{allocate, install, this_cpu};

    #[test_case]
    fn percpu_roundtrip_via_gs_base() {
        allocate(0, 42);
        install(0);
        assert_eq!(this_cpu().cpu_index, 0);
        assert_eq!(this_cpu().apic_id, 42);
    }
}
