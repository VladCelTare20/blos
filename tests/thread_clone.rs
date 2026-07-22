//! Integration test: **clone-as-thread** (`clone(CLONE_VM|CLONE_THREAD|CLONE_SETTLS|…)`, Node
//! Stage 1, Cornerstone 2) — the first time two threads run under one `cr3` on BlOS. Two properties:
//!
//!   1. **A real shared-address-space thread runs (zero futex dependency).** The fixture
//!      `tests/fixtures/thread_min` (a freestanding static ET_EXEC Linux binary, see
//!      `tests/fixtures/src/thread_min.S`) issues a raw `clone` with the exact musl-pthread flag set
//!      (`0x3D0F00`) and a child stack in `.bss`. The child stores a sentinel into a **shared**
//!      global and `exit`s (a *thread* exit); the parent spin-reads that global — no `pthread_join`,
//!      no mutex/condvar, no futex — until it sees the sentinel, then writes `THREAD_OK` and
//!      `exit_group`s. `THREAD_OK` on the Linux stdout tap proves the child actually ran, shared the
//!      parent's memory, and exited as a thread without tearing down the still-running parent.
//!
//!   2. **Last-thread-frees-AS reclaim (no premature free, no leak, no double-free).** Repeatedly
//!      spawning the 2-thread program leaves the frame bump region flat — the shared address space
//!      is registered once (count 1), bumped to 2 by the thread-clone, dropped to 1 by the child's
//!      exit (which must NOT free it) and to 0 by the parent's exit (which frees it exactly once).
//!      Mirrors `tests/reclaim.rs` / `tests/tgid.rs`.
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

/// A freestanding static ET_EXEC Linux binary that `clone`s one thread which sets a shared sentinel;
/// the parent spins on it (no futex) and prints `THREAD_OK` (see `tests/fixtures/src/thread_min.S`).
static THREAD_MIN: &[u8] = include_bytes!("fixtures/thread_min");

/// Spawn/exit/reap cycles used to prove the last-thread-frees-AS reclaim reclaims frames.
const CYCLES: usize = 30;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("thread_clone::shared_address_space_thread_and_reclaim...\t");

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

    // One orphan cycle first: it establishes the per-process frame cost, seeds the free list on
    // reclaim, and (its `THREAD_OK` on the tap) proves a shared-address-space thread actually ran.
    let base = bump_frames();
    run_one_orphan();
    let per_process = bump_frames() - base;
    assert!(per_process > 0, "a process should consume frames");

    // The clone-thread ran, shared memory, and exited without tearing down the parent.
    let out = blos::linux::tap();
    assert!(
        find(&out, b"THREAD_OK"),
        "the cloned thread never proved it ran + shared memory (out: {:?})",
        core::str::from_utf8(&out).unwrap_or("<binary>")
    );

    // Reclaim: many more spawn/exit/reap cycles. The shared address space is freed only by the LAST
    // thread out (count 1 → 0), exactly once — so every cycle reuses the freed frames and the bump
    // pointer barely moves. A premature free (a sibling's exit freeing the AS) or a double-free would
    // corrupt the allocator; a leak would grow the bump region past one process's cost.
    for _ in 0..CYCLES {
        run_one_orphan();
    }
    let growth = bump_frames() - (base + per_process);

    serial_println!();
    serial_println!(
        "  THREAD_OK (shared-AS thread ran); one 2-thread process = {per_process} frames; {CYCLES} more spawn/exit/reap cycles grew the bump region by {growth} frames"
    );
    assert!(
        growth < per_process,
        "shared address spaces not reclaimed once-at-last-exit (leaking): {CYCLES} cycles grew the bump region by {growth} (>= one process's {per_process})"
    );

    serial_println!("thread_clone::shared_address_space_thread_and_reclaim...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

/// Frames drawn from the bump region so far (via the installed global allocator).
fn bump_frames() -> u64 {
    memory::with_global(|_m, fa, _| fa.bump_frames_used()).expect("global allocator installed")
}

/// Load the `thread_min` fixture as an orphan Linux process, run it (its main thread `clone`s a
/// worker, spins on the shared sentinel, exits), and reap its shared address space — the
/// fire-and-forget lifecycle whose last-thread `1 → 0` transition the reaper reclaims. Only the
/// group-leading thread is marked an orphan; the clone child is never an independent process (it
/// shares the group's cr3 and is reclaimed with it), so the cr3 is queued for reclaim exactly once.
fn run_one_orphan() {
    let proc = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            THREAD_MIN,
            &["/bin/thread_min"],
            &["PATH=/bin"],
            "/bin/thread_min",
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
    // Yield until the group's leader exits (its `exit_group` records the exit as the LAST thread and
    // drops the shared refcount to 0)...
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    while user::process_exit_code(pid).is_none() {
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 60_000,
            "the 2-thread Linux fixture never exited (out: {:?})",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        sched::thread::yield_now();
    }
    // ...then drive the scheduler a few more times so it reclaims both finished threads (queuing the
    // orphan group's CR3 exactly once) and reap it before the next spawn, so each cycle reuses frames.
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
