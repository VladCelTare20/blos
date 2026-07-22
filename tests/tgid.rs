//! Integration test: the **tid/tgid identity split + per-address-space live-thread refcount**
//! (Node Stage 1, Cornerstone 1). Two properties, both for a *single-threaded* process — where the
//! whole model must be a pure no-op relative to the pre-thread behaviour:
//!
//!   1. **Identity:** the fixture `tests/fixtures/linux_tgid` (a freestanding static ET_EXEC Linux
//!      binary) calls `getpid()` and `gettid()` and prints `TGID-OK` iff they are equal. A lone
//!      thread is its own thread group, so `tgid == tid`; seeing `TGID-OK` (and never `TGID-FAIL`)
//!      on the Linux stdout tap proves `getpid → tgid` / `gettid → tid` are wired correctly.
//!
//!   2. **Refcount reclaim (1 → 0):** a new address space is registered with a live-thread count of
//!      1; the process's only thread's exit drops it to 0, and only then may the reaper free the
//!      space. We spawn/run/reap the fixture many times as an orphan and confirm the frame bump
//!      region barely grows — proof the count-gated reap path (`user::reap_dead`) still reclaims
//!      each address space with no leak, exactly as before the refcount existed.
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

/// A freestanding static ET_EXEC Linux binary that prints `TGID-OK` iff `getpid() == gettid()`
/// (see `tests/fixtures/src/linux_tgid.S`).
static LINUX_TGID: &[u8] = include_bytes!("fixtures/linux_tgid");

/// Spawn/exit/reap cycles used to prove the refcount-gated reap reclaims frames (like `async_reap`).
const CYCLES: usize = 40;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("tgid::getpid_eq_gettid_and_refcount_reclaim...\t");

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
    // reclaim, and (its `TGID-OK` on the tap) proves the identity split for a single-threaded
    // process. If the refcount reap were broken this same cycle would already leak its address space.
    let base = bump_frames();
    run_one_orphan();
    let per_process = bump_frames() - base;
    assert!(per_process > 0, "a process should consume frames");

    // Identity: getpid() == gettid() for the single-threaded fixture (tgid == tid).
    let out = blos::linux::tap();
    assert!(
        !find(&out, b"TGID-FAIL"),
        "the fixture reported getpid() != gettid(): {:?}",
        core::str::from_utf8(&out).unwrap_or("<binary>")
    );
    assert!(
        find(&out, b"TGID-OK"),
        "the fixture never confirmed getpid() == gettid() (out: {:?})",
        core::str::from_utf8(&out).unwrap_or("<binary>")
    );

    // Refcount reclaim: many more spawn/exit/reap cycles. With the count-gated reap freeing each
    // single-threaded address space at 1 → 0, every cycle reuses the freed frames, so the bump
    // pointer should barely move.
    for _ in 0..CYCLES {
        run_one_orphan();
    }
    let growth = bump_frames() - (base + per_process);

    serial_println!();
    serial_println!(
        "  getpid()==gettid() confirmed; one process = {per_process} frames; {CYCLES} more spawn/exit/reap cycles grew the bump region by {growth} frames"
    );
    assert!(
        growth < per_process,
        "address spaces not reclaimed (refcount reap leaking): {CYCLES} cycles grew the bump region by {growth} (>= one process's {per_process})"
    );

    serial_println!("tgid::getpid_eq_gettid_and_refcount_reclaim...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

/// Frames drawn from the bump region so far (via the installed global allocator).
fn bump_frames() -> u64 {
    memory::with_global(|_m, fa, _| fa.bump_frames_used()).expect("global allocator installed")
}

/// Load the `linux_tgid` fixture as an orphan Linux process, run it to exit, and reap its address
/// space — the fire-and-forget lifecycle whose 1 → 0 refcount transition the reaper reclaims.
fn run_one_orphan() {
    let proc = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            LINUX_TGID,
            &["/bin/tgid"],
            &["PATH=/bin"],
            "/bin/tgid",
            fa,
            phys,
        )
    })
    .expect("global allocator installed")
    .expect("load the ET_EXEC Linux fixture");
    // Spawn + mark orphan atomically w.r.t. this core, so the child cannot run (and exit, and be
    // recycled) before it is registered as an orphan the reaper reclaims.
    let pid = x86_64::instructions::interrupts::without_interrupts(|| {
        let pid = proc.spawn();
        sched::thread::mark_orphan(pid);
        pid
    });
    // Yield until it exits (its `terminate` records the exit and drops the refcount to 0)...
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    while user::process_exit_code(pid).is_none() {
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 60_000,
            "the Linux fixture never exited (out: {:?})",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        sched::thread::yield_now();
    }
    // ...then drive the scheduler a few more times so it reclaims the finished thread (queuing the
    // orphan's CR3) and reap it before the next spawn, so each cycle reuses the same frames.
    for _ in 0..6 {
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
