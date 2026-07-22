//! Integration test: **multi-core threads + the per-address-space `mm` lock** (Node Stage 1,
//! Cornerstone 3 — the concurrency-safety cornerstone). This is the first time several threads of one
//! process run on DIFFERENT physical cores AND hammer the memory layer concurrently.
//!
//! The fixture `tests/fixtures/thread_mm` (a freestanding static ET_EXEC Linux binary, see
//! `tests/fixtures/src/thread_mm.S`) raw-`clone`s 3 workers with the exact musl-pthread flag set
//! (`0x3D0F00`) — which Cornerstone 3 places on different, least-loaded cores — and all 4 threads
//! concurrently loop doing anonymous `mmap`s + writing a per-thread sentinel to every page + touching
//! `brk`, then verify every region still holds its own sentinel. A shared atomic counter (`lock inc`,
//! NO futex — Cornerstone 4 does not exist yet) coordinates completion; the leader prints `MM_OK` iff
//! no thread's verifier saw corruption, else `MM_FAIL`.
//!
//! Three properties, each run:
//!   1. **The threads run on DIFFERENT physical cores** (real parallelism — the SMP `SYS_GETCPU`-style
//!      check). [`cores_that_ran_tgid`] reports two-or-more distinct cores stamped by the group.
//!   2. **No cross-core mm corruption.** `MM_OK` (never `MM_FAIL`) on the Linux stdout tap proves the
//!      per-address-space `mm` lock kept concurrent `mmap`/`brk`/fault from racing the shared page
//!      tables — repeated many times, since a race is probabilistic.
//!   3. **Cornerstone 2's FIX-2 holds under REAL multi-core.** The 4-thread group tears down at its
//!      last thread's exit while siblings may still reclaim on other cores; repeated spawn/exit/reap
//!      cycles leave the frame bump region flat (no premature free / UAF, no leak, no double-free).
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

/// A freestanding static ET_EXEC Linux binary: 4 threads (leader + 3 clones) concurrently mmap/write/
/// brk/verify across cores (see `tests/fixtures/src/thread_mm.S`).
static THREAD_MM: &[u8] = include_bytes!("fixtures/thread_mm");

/// Runs of the whole 4-thread program. A cross-core mm race is probabilistic, so run it many times —
/// every run must print `MM_OK` (never `MM_FAIL`) and reclaim its shared address space cleanly.
const RUNS: usize = 12;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("thread_mm::multicore_threads_and_mm_lock...\t");

    blos::init();
    let boot_info: &'static BootInfo = boot_info;
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    x86_64::instructions::interrupts::enable();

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

    // Need at least two application processors so the clone-threads can land off the leader's core.
    let aps: alloc::vec::Vec<u8> = acpi
        .cpu_apic_ids
        .iter()
        .copied()
        .filter(|&a| a != bsp)
        .collect();
    assert!(
        !aps.is_empty(),
        "need at least one application processor for multi-core threads"
    );
    for &ap in &aps {
        // Wait for each AP to bring up its scheduler before placing threads (as `user_smp` does).
        let mut spun = 0u64;
        while sched::thread::runnable_count(ap) == usize::MAX {
            spun += 1;
            assert!(spun < 5_000_000_000, "AP {ap} never started its scheduler");
            core::hint::spin_loop();
        }
    }

    let base = bump_frames();
    // First run establishes the per-process frame cost.
    let cores0 = run_one();
    let mut min_cores = cores0;
    let mut max_cores = cores0;
    let per_process = bump_frames() - base;
    assert!(per_process > 0, "a 4-thread process should consume frames");

    for _ in 1..RUNS {
        let c = run_one();
        min_cores = min_cores.min(c);
        max_cores = max_cores.max(c);
    }
    let growth = bump_frames() - (base + per_process);

    // --- verdicts ---
    let out = blos::linux::tap();
    let oks = count(&out, b"MM_OK");
    let fails = count(&out, b"MM_FAIL");

    serial_println!();
    serial_println!(
        "  {RUNS} runs of a 4-thread process: {oks} x MM_OK, {fails} x MM_FAIL; threads spread across \
         {min_cores}..{max_cores} distinct cores; one process = {per_process} frames; \
         {RUNS} spawn/exit/reap cycles grew the bump region by {growth} frames"
    );

    assert!(
        fails == 0,
        "cross-core mm corruption: {fails} run(s) printed MM_FAIL"
    );
    assert!(
        oks == RUNS,
        "expected {RUNS} clean MM_OK runs, saw {oks} (out: {:?})",
        core::str::from_utf8(&out).unwrap_or("<binary>")
    );
    assert!(
        min_cores >= 2,
        "a process's threads did not run on different physical cores (min {min_cores})"
    );
    assert!(
        growth < per_process,
        "shared address spaces leaked (FIX-2 under multi-core): {RUNS} cycles grew the bump region by \
         {growth} (>= one process's {per_process})"
    );

    serial_println!("thread_mm::multicore_threads_and_mm_lock...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

/// Frames drawn from the bump region so far (via the installed global allocator).
fn bump_frames() -> u64 {
    memory::with_global(|_m, fa, _| fa.bump_frames_used()).expect("global allocator installed")
}

/// Load + run one instance of the 4-thread fixture as an orphan, wait for it to exit, verify its
/// threads ran on multiple cores, then reap its shared address space. Returns the number of distinct
/// physical cores that ran a thread of the group.
fn run_one() -> u32 {
    let proc = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            THREAD_MM,
            &["/bin/thread_mm"],
            &["PATH=/bin"],
            "/bin/thread_mm",
            fa,
            phys,
        )
    })
    .expect("global allocator installed")
    .expect("load the ET_EXEC Linux fixture");
    // Spawn + mark orphan atomically w.r.t. this core, so the leader cannot exit/recycle before it is
    // registered as an orphan the reaper reclaims. The leader spawns on the BSP (this core); its
    // clone-threads are placed on other cores by Cornerstone 3.
    let pid = x86_64::instructions::interrupts::without_interrupts(|| {
        let pid = proc.spawn();
        sched::thread::mark_orphan(pid);
        pid
    });

    // Yield until the group's last thread exits (its `exit_group`/`exit` records the process exit and
    // drops the shared refcount to 0). `reap_dead` runs each iteration so the FIX-2 concurrent-teardown
    // path is exercised while sibling threads may still be finishing on other cores.
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    while user::process_exit_code(pid).is_none() {
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 60_000,
            "the 4-thread mm fixture never exited (out: {:?})",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        sched::thread::yield_now();
        user::reap_dead();
    }

    // The leader waited for all NTHREADS to finish their bodies before exiting, so every thread has run
    // (and stamped its core). Confirm the group ran on ≥2 distinct physical cores (real parallelism).
    let cores = sched::thread::cores_that_ran_tgid(pid).count_ones();

    // Drive the scheduler a few more times so it reclaims every finished thread's slot (queuing the
    // orphan group's CR3 exactly once, from the last thread out) and reap it before the next spawn.
    for _ in 0..8 {
        sched::thread::yield_now();
        user::reap_dead();
    }
    cores
}

/// Number of (non-overlapping) occurrences of `needle` in `haystack`.
fn count(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let mut n = 0;
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            n += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    n
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
