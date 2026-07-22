//! Integration test: **leader-first thread-exit reclaim** (Node Stage 1, Cornerstone 2 — the address
//! -space-leak regression). Companion to `tests/thread_clone.rs`, which only ever exercises the
//! leader-LAST ordering (there the group leader `exit_group`s after the worker). This test exercises
//! the ordering that masked the leak: the group **LEADER exits FIRST** (a `SYS_exit` *thread* exit)
//! while a worker is still running, and the **worker exits LAST**.
//!
//! The fixture `tests/fixtures/thread_leader_first` (a freestanding static ET_EXEC Linux binary, see
//! `tests/fixtures/src/thread_leader_first.S`) raw-`clone`s a worker with the exact musl-pthread flag
//! set (`0x3D0F00`), signals it via a single **shared** flag (zero futex dependency), then the leader
//! `SYS_exit`s first; the worker spins on the flag, delays so the leader is deterministically first
//! out, writes `WORKER_OK`, and `SYS_exit`s last.
//!
//! Two properties, per cycle:
//!   1. **The worker really runs LAST, after the leader exits.** `WORKER_OK` on the Linux stdout tap
//!      proves the worker (the group's last thread) ran to completion while the leader was already
//!      gone — the leader-first ordering actually happened.
//!   2. **The shared address space is still reclaimed exactly once, at last exit.** Repeatedly running
//!      the program leaves the frame bump region flat. Under the pre-fix reap path this LEAKED: the
//!      leader (the only orphan-marked thread) queued the shared cr3 while the worker was still live,
//!      `reap_dead` saw a live sibling and *permanently dropped* the entry, and the worker's later
//!      last-thread exit re-queued nothing — so the low-half page tables + every user frame leaked
//!      every cycle. Now orphan-ness is tracked per thread group and the cr3 is queued by whichever
//!      thread exits last, so the address space is freed once regardless of exit order.
//!
//! This test FAILS against the buggy `reap_dead` (frame growth from the per-cycle leak) and PASSES
//! after the fix (flat frame count).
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

/// A freestanding static ET_EXEC Linux binary whose group leader exits FIRST (a thread exit) while a
/// cloned worker keeps running and exits LAST (see `tests/fixtures/src/thread_leader_first.S`).
static THREAD_LEADER_FIRST: &[u8] = include_bytes!("fixtures/thread_leader_first");

/// Spawn/exit/reap cycles used to prove the leak is gone: a per-cycle leak would grow the bump region
/// by roughly one address space each time, dwarfing a single process's cost after a few cycles.
const CYCLES: usize = 30;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("thread_reclaim_order::leader_first_exit_reclaims_shared_as...\t");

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

    // One cycle first: it establishes the per-process frame cost and (its `WORKER_OK` on the tap)
    // proves the leader-first ordering actually occurred (the worker ran last, after the leader left).
    let base = bump_frames();
    run_one_orphan();
    let per_process = bump_frames() - base;
    assert!(per_process > 0, "a process should consume frames");

    let out = blos::linux::tap();
    assert!(
        find(&out, b"WORKER_OK"),
        "the worker never proved it ran LAST after the leader exited (out: {:?})",
        core::str::from_utf8(&out).unwrap_or("<binary>")
    );

    // Reclaim: many more leader-first spawn/exit/reap cycles. The shared address space is freed only by
    // the LAST thread out — here the WORKER, not the leader — exactly once, so every cycle reuses the
    // freed frames and the bump pointer barely moves. The pre-fix leak (leader queues the cr3, reap
    // drops it because the worker is still live, worker's exit re-queues nothing) would instead grow
    // the bump region by ~one address space per cycle.
    for _ in 0..CYCLES {
        run_one_orphan();
    }
    let growth = bump_frames() - (base + per_process);

    serial_println!();
    serial_println!(
        "  WORKER_OK (leader exited FIRST, worker ran LAST); one 2-thread process = {per_process} frames; {CYCLES} more leader-first spawn/exit/reap cycles grew the bump region by {growth} frames"
    );
    assert!(
        growth < per_process,
        "shared address space leaked on leader-first exit: {CYCLES} cycles grew the bump region by {growth} (>= one process's {per_process})"
    );

    serial_println!("thread_reclaim_order::leader_first_exit_reclaims_shared_as...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

/// Frames drawn from the bump region so far (via the installed global allocator).
fn bump_frames() -> u64 {
    memory::with_global(|_m, fa, _| fa.bump_frames_used()).expect("global allocator installed")
}

/// Load the `thread_leader_first` fixture as an orphan Linux process, run it (its main/leader thread
/// `clone`s a worker, signals it, then exits FIRST; the worker runs to completion and exits LAST), and
/// reap its shared address space — proving the last-thread `1 -> 0` transition reclaims the cr3 exactly
/// once even though the thread that queued it (the leader) is NOT the last one out. Only the group
/// leader is marked an orphan, exactly as `spawn_orphan` / `sys_spawn_async` do; orphan-ness is tracked
/// per thread group, so the reaper queues the cr3 from whichever thread exits last.
fn run_one_orphan() {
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
    // Spawn + mark orphan atomically w.r.t. this core, so the leader cannot run (and exit, and be
    // recycled) before it is registered as an orphan the reaper reclaims.
    let pid = x86_64::instructions::interrupts::without_interrupts(|| {
        let pid = proc.spawn();
        sched::thread::mark_orphan(pid);
        pid
    });
    // Yield until the WORKER (the group's LAST thread) exits — that is what records the process exit
    // (its `terminate` runs the whole-process teardown as the last thread, `proc_set_exit(tgid)`), and
    // what drops the shared refcount 1 -> 0. The leader's earlier thread-exit does NOT record it.
    //
    // Crucially, `reap_dead` runs on EVERY iteration — i.e. WHILE the worker is still alive (the leader
    // has already exited, so the scheduler has reclaimed the leader's finished slot). This is exactly
    // the window the pre-fix leak needed: the buggy reap sees the leader's queued cr3 with a live
    // sibling (count 1) and PERMANENTLY DROPS it; the worker's later last-thread exit, never
    // orphan-marked, re-queues nothing, so the address space leaks. (The worker's in-fixture busy-delay
    // guarantees this window is wide.) The fixed reap never queues the cr3 until the last thread exits.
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
        sched::thread::yield_now();
        user::reap_dead();
    }
    // ...then drive the scheduler a few more times so it reclaims the worker's finished slot (queuing
    // the orphan group's CR3 exactly once, from the last thread's reap) and reap it before the next
    // spawn, so each cycle reuses frames.
    for _ in 0..8 {
        sched::thread::yield_now();
        user::reap_dead();
    }
}

/// Whether `haystack` contains `needle`.
fn find(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
