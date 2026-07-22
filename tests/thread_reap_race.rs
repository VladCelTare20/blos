//! Integration test: the **reaper-vs-remote-exit seam** for the mid-context-switch reclaim fence
//! (FINAL review FIX 1). A multi-threaded orphan's LAST thread (its group's reaper) exits — going
//! through the crown-jewel context switch — while *this* core hammers [`user::reap_dead`], whose
//! bounded-wait loop spins [`sched::thread::reclaim_finished_all`] across EVERY core precisely while
//! a registered-but-not-yet-off-CPU reaper is mid-exit.
//!
//! FIX 1 publishes the outgoing slot's `RELEASING` marker UNDER the SCHED lock, at the same commit
//! point as `s.current = nxt` — so a cross-core `reclaim_finished_all` that takes the lock can never
//! observe the mid-switch slot as `finished && i != current && RELEASING == NO_SLOT` and recycle it
//! (dropping the reaper's live kernel stack, or freeing the address space whose page tables the
//! reaper is still running on) during the unlocked FXSAVE/CR3/FXRSTOR/`switch()` window. Before the
//! fix that marker was published only AFTER the lock was dropped, leaving that window unfenced.
//!
//! The window is sub-microsecond, so no test can *deterministically* land inside it; this instead
//! MAXIMIZES the overlap — many rapid cycles, each spawning a leader+worker orphan and then hammering
//! `reap_dead` back-to-back (each call itself spins the all-cores sweep up to 20 000 times) while the
//! group's threads exit on whatever cores the balancer placed them — and asserts two survivable
//! outcomes across every cycle:
//!   1. **No crash / use-after-free.** Reclaiming a mid-switch slot would drop a live `Box` or free an
//!      active page table → a panic, triple fault, or corruption. Completing all cycles cleanly is the
//!      pass signal. (This is the interleave that previously had no dedicated coverage.)
//!   2. **No address-space leak.** The shared cr3 is still freed exactly once, by the last thread out,
//!      so the frame bump region stays flat regardless of how the reap raced the exit.
//!
//! FIX 1 is correct-by-construction (the slot is fenced before the lock is dropped); this test is a
//! stress witness for the interleave, not a proof.
#![no_std]
#![no_main]

extern crate alloc;

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, interrupts, memory, percpu, sched, smp};
use blos::{serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

/// A freestanding static ET_EXEC Linux binary: a group leader that `clone`s a worker, signals it,
/// and exits FIRST (thread exit); the worker exits LAST as the group's reaper (see
/// `tests/fixtures/src/thread_leader_first.S`).
static THREAD_LEADER_FIRST: &[u8] = include_bytes!("fixtures/thread_leader_first");

/// Many rapid spawn/exit cycles, each hammering `reap_dead` across the last-thread exit — the more
/// cycles, the more chances for the all-cores reclaim sweep to overlap a remote mid-switch exit.
const CYCLES: usize = 80;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("thread_reap_race::reap_hammer_vs_remote_last_thread_exit...\t");

    blos::init();
    let boot_info: &'static BootInfo = boot_info;
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);

    let num_cpus = acpi.cpu_apic_ids.len();
    let workers = sched::runtime::init(&acpi.cpu_apic_ids, &acpi.numa_affinities);
    for ((index, &apic_id), worker) in acpi.cpu_apic_ids.iter().enumerate().zip(workers) {
        percpu::allocate(index, apic_id as u32, worker, num_cpus);
    }
    let bsp = apic::local::id() as u8;
    let bsp_index = acpi
        .cpu_apic_ids
        .iter()
        .position(|&a| a == bsp)
        .unwrap_or(0);
    percpu::install(bsp_index);
    smp::boot_aps(&acpi, &mut mapper, &mut fa, phys_offset);
    sched::thread::init_current();
    sched::thread::enable_preemption();
    memory::install_global(mapper, fa, phys_offset);

    blos::linux::enable_tap();

    // Establish the per-process frame cost with one cycle first (also seeds the free list on reclaim).
    let base = bump_frames();
    run_one_orphan_hammering_reap();
    let per_process = bump_frames() - base;
    assert!(per_process > 0, "a 2-thread process should consume frames");

    for _ in 0..CYCLES {
        run_one_orphan_hammering_reap();
    }
    let growth = bump_frames() - (base + per_process);

    serial_println!();
    serial_println!(
        "  ran {} reap-hammered leader+worker cycles across {num_cpus} core(s); no UAF/crash; bump grew {growth} frames (one process = {per_process})",
        CYCLES + 1
    );
    assert!(
        growth < per_process,
        "address space leaked under reap-vs-exit racing: {CYCLES} cycles grew the bump region by {growth} (>= one process's {per_process})"
    );

    serial_println!("thread_reap_race::reap_hammer_vs_remote_last_thread_exit...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

/// Frames drawn from the bump region so far (via the installed global allocator).
fn bump_frames() -> u64 {
    memory::with_global(|_m, fa, _| fa.bump_frames_used()).expect("global allocator installed")
}

/// Spawn a leader+worker orphan and hammer `reap_dead` back-to-back until it exits, then a little
/// past — so the all-cores reclaim sweep is continuously running across the last thread's (possibly
/// remote) mid-switch exit. A pre-fix kernel could recycle that mid-switch slot here (UAF); the fixed
/// kernel fences it under the SCHED lock, so the worst case is a harmless skipped-this-pass reclaim.
fn run_one_orphan_hammering_reap() {
    let proc = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            THREAD_LEADER_FIRST,
            &["/bin/thread_leader_first"],
            &["PATH=/bin"],
            "/bin/thread_leader_first",
            fa,
            phys,
        )
    })
    .expect("global allocator installed")
    .expect("load the ET_EXEC Linux fixture");
    let pid = x86_64::instructions::interrupts::without_interrupts(|| {
        let pid = proc.spawn();
        sched::thread::mark_orphan(pid);
        pid
    });
    // Hammer the all-cores reclaim while the group's threads run/exit on whatever cores hold them.
    // `yield_now` lets a co-resident thread make progress; `reap_dead` drives the reclaim sweep whose
    // bounded wait spins precisely while a reaper is mid-exit — the seam FIX 1 fences.
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    while user::process_exit_code(pid).is_none() {
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 60_000,
            "the leader-first 2-thread Linux fixture never exited (out: {:?})",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        user::reap_dead();
        sched::thread::yield_now();
    }
    // Keep hammering a little past the process exit so the last thread's finished slot is reclaimed
    // (queuing + freeing the orphan cr3 exactly once) before the next spawn reuses the frames.
    for _ in 0..12 {
        user::reap_dead();
        sched::thread::yield_now();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
