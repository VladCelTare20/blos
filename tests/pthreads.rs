//! Capstone integration test (Node Stage 1, Cornerstone 5): **BlOS runs an unmodified multi-threaded
//! static-musl program end-to-end** — the proof this whole stage exists to deliver.
//!
//! The fixture `tests/fixtures/pthreads` (built by `userland/build.sh` from `userland/pthreads.rs`) is
//! an ordinary Rust `std` program compiled for `x86_64-unknown-linux-musl` — so its threading *is*
//! musl's pthreads. It spawns N=8 worker threads gated behind a `Condvar`, each of which locks a
//! shared `Mutex<u64>` and increments it M=10_000 times (lock/unlock per iteration), then main
//! `join`s all 8 and asserts the counter is exactly `N*M == 80_000`. That single run exercises the
//! entire pthread chain built across Cornerstones 1–4 at once:
//!
//!   * thread-`clone(CLONE_VM|CLONE_THREAD|CLONE_SETTLS|CLONE_CHILD_CLEARTID|…)` placed cross-core (C2/C3),
//!   * per-thread TLS via `CLONE_SETTLS`/`arch_prctl` (C1/C2) — a `thread_local!` checked per worker,
//!   * the futex-backed `Mutex` **and** `Condvar` (`FUTEX_WAIT`/`FUTEX_WAKE`, C4) under cross-core contention,
//!   * `pthread_join` = a futex-wait on each child's `clear_child_tid` word woken at exit (C1+C4),
//!   * last-thread address-space teardown (C1's refcount) as the 8 workers drain.
//!
//! `PTHREADS_OK counter=80000` on the Linux stdout tap therefore proves correct mutual exclusion with
//! **zero lost updates**: any broken lock, lost futex wakeup, or mm race would yield a *wrong* counter
//! (`PTHREADS_FAIL`) or a hang (caught by the watchdog below). We assert the exact byte string
//! `PTHREADS_OK counter=80000` — a smaller value would be a silent correctness failure.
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

/// A real multi-threaded static-musl program: mutex + condvar + join + TLS (see module comment).
static PTHREADS: &[u8] = include_bytes!("fixtures/pthreads");

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("pthreads::mutex_condvar_join_static_musl_capstone...\t");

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

    // Tap Linux stdout so we can observe the fixture's result line.
    blos::linux::enable_tap();

    let proc = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            PTHREADS,
            &["/bin/pthreads"],
            &["PATH=/bin"],
            "/bin/pthreads",
            fa,
            phys,
        )
    })
    .expect("global allocator installed")
    .expect("load the multi-threaded static-musl pthreads fixture");
    let _pid = proc.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        let out = blos::linux::tap();
        // The exact, correct result: 8 threads × 10_000 increments, no lost updates.
        if find(&out, b"PTHREADS_OK counter=80000") {
            serial_println!(
                "  PTHREADS_OK counter=80000: 8 pthreads × 10_000 mutex-guarded increments, condvar \
                 start-gate, all joined — exact count, no lost updates"
            );
            serial_println!("pthreads::mutex_condvar_join_static_musl_capstone...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        // A wrong counter (or the TLS check failing) is a hard correctness failure, not a timeout.
        assert!(
            !find(&out, b"PTHREADS_FAIL"),
            "the pthreads fixture reported a wrong result — lost updates / broken locking or TLS: {:?}",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 120_000,
            "the pthreads fixture never printed PTHREADS_OK — a hang (lost wakeup / never-released \
             mutex) or a missing pthread-startup syscall (out: {:?})",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        user::reap_dead();
        sched::thread::yield_now();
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
