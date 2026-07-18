//! Per-CPU state, reached in O(1) through the `GS` base.
//!
//! Each core's `GS` base points at its own [`PerCpu`] block; the block's first field is
//! its own address, so [`this_cpu`] is a single `gs:[0]` load. Blocks are allocated once
//! on the BSP (heap, leaked to `'static`) and each core installs its own.

use crate::allocator::CpuMagazines;
use crate::sched::deque::Worker;
use crate::sched::policy::SchedLocal;
use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;
use x86_64::registers::model_specific::GsBase;
use x86_64::VirtAddr;

/// Upper bound on tracked CPUs (APIC IDs are 8-bit).
pub const MAX_CPUS: usize = 256;

/// Per-core control block. `self_ptr` MUST remain the first field — [`this_cpu`] reads it
/// from `gs:[0]`.
#[repr(C)]
pub struct PerCpu {
    self_ptr: u64,
    pub cpu_index: usize,
    pub apic_id: u32,
    /// This core's work-stealing run queue (owner end). Push takes `&self` (lock-free).
    pub run_queue: Worker,
    /// Learned-policy state + counters (mutex-guarded; owner-hot, cross-core only for stats).
    pub local: Mutex<SchedLocal>,
    /// Per-CPU allocation magazines (owner-only, interrupts-off; no lock).
    pub magazines: CpuMagazines,
}

static CPU_BLOCKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Allocate the PerCpu block for `cpu_index` (called on the BSP for every core).
pub fn allocate(cpu_index: usize, apic_id: u32, run_queue: Worker, num_cpus: usize) {
    let block = Box::leak(Box::new(PerCpu {
        self_ptr: 0,
        cpu_index,
        apic_id,
        run_queue,
        local: Mutex::new(SchedLocal::new(cpu_index, num_cpus)),
        magazines: CpuMagazines::new(),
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

/// Look up any core's PerCpu block by index (used to read other cores' stats).
pub fn get(cpu_index: usize) -> Option<&'static PerCpu> {
    let ptr = CPU_BLOCKS.get(cpu_index)?.load(Ordering::SeqCst);
    if ptr == 0 {
        return None;
    }
    // SAFETY: nonzero entries are addresses of leaked-'static PerCpu blocks from allocate().
    Some(unsafe { &*(ptr as *const PerCpu) })
}

/// This core's PerCpu block, or `None` if `install` has not run yet (GS base is 0).
pub fn current() -> Option<&'static PerCpu> {
    if GsBase::read().as_u64() == 0 {
        return None;
    }
    Some(this_cpu())
}

#[cfg(test)]
mod tests {
    use super::{current, install, this_cpu};
    use crate::sched::deque;

    #[test_case]
    fn percpu_roundtrip_via_gs_base() {
        let (worker, _stealer) = deque::new();
        super::allocate(0, 42, worker, 1);
        install(0);
        assert_eq!(this_cpu().cpu_index, 0);
        assert_eq!(this_cpu().apic_id, 42);
        assert!(current().is_some());
    }
}
