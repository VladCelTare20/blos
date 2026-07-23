//! Integration test: the **`nanosleep` syscall** backed by the kernel **timer wheel** (Node Stage 2,
//! Task 1). Boots the full SMP runtime and runs an unmodified freestanding static ET_EXEC Linux guest
//! (`tests/fixtures/linux_timer`, from `tests/fixtures/src/linux_timer.S`) that issues a single raw
//! `SYS_nanosleep` of 50 ms and then prints `TIMER_OK` to stdout.
//!
//! The harness measures wall-clock (TSC) and the `TICKS` counter between spawning the guest and
//! seeing `TIMER_OK`. Two properties are proven:
//!   * **Real time elapsed** — before the wheel existed, `SYS_nanosleep` was a no-op that returned
//!     instantly, so `TIMER_OK` appeared with ~0 ms elapsed. With the wheel, ~50 ms elapse (asserted
//!     `>= 40 ms`), and the tick counter advanced (the wheel kept the core ticking to be serviced).
//!   * **Not busy-pegged** — the sleeping thread PARKS (`block_current`), so a co-scheduled kernel
//!     counter thread keeps advancing concurrently. We assert it made substantial progress and that
//!     the whole run finishes well inside the tick budget (no hang / no lost wakeup).
#![no_std]
#![no_main]

extern crate alloc;

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, interrupts, memory, percpu, sched, smp};
use blos::{serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::VirtAddr;

/// A freestanding static ET_EXEC Linux binary: `nanosleep(50ms)` then `write("TIMER_OK\n")`.
static LINUX_TIMER: &[u8] = include_bytes!("fixtures/linux_timer");

/// Advanced by the co-scheduled kernel counter thread — its progress during the guest's sleep proves
/// the sleeper parked (did not busy-peg its core / wedge the system).
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn rdtsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// A never-yielding kernel counter — it must keep advancing while the guest is parked in `nanosleep`.
extern "C" fn counter() -> ! {
    loop {
        COUNTER.fetch_add(1, Ordering::Relaxed);
        core::hint::spin_loop();
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("linux_timer::nanosleep_timer_wheel...\t");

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

    let tsc_hz = apic::tsc_hz();
    assert!(tsc_hz > 0, "TSC not calibrated");

    // A concurrent kernel counter on an application processor — it must keep advancing while the
    // guest sleeps, proving the sleeper parked (rather than busy-pegging / wedging the machine).
    if let Some(ap) = acpi.cpu_apic_ids.iter().copied().find(|&a| a != bsp) {
        sched::thread::spawn_on(ap, counter);
    }

    blos::linux::enable_tap();

    let proc = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            LINUX_TIMER,
            &["/bin/linux_timer"],
            &["PATH=/bin"],
            "/bin/linux_timer",
            fa,
            phys,
        )
    })
    .expect("global allocator installed")
    .expect("load the linux_timer ET_EXEC Linux fixture");

    serial_println!();
    let counter_start = COUNTER.load(Ordering::Relaxed);
    let tsc_start = rdtsc();
    let ticks_start = interrupts::TICKS.load(Ordering::Relaxed);
    let _pid = proc.spawn();

    loop {
        let out = blos::linux::tap();
        if find(&out, b"TIMER_OK") {
            let elapsed_tsc = rdtsc().wrapping_sub(tsc_start);
            let elapsed_ms = elapsed_tsc.saturating_mul(1000) / tsc_hz;
            let elapsed_ticks = interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(ticks_start);
            let counter_progress = COUNTER.load(Ordering::Relaxed).wrapping_sub(counter_start);

            serial_println!(
                "  slept {elapsed_ms} ms  ({elapsed_ticks} ticks)   concurrent counter +{counter_progress}"
            );

            // Real time actually elapsed — a no-op nanosleep would return in ~0 ms.
            assert!(
                elapsed_ms >= 40,
                "nanosleep returned too fast ({elapsed_ms} ms) — the 50 ms sleep did not elapse (no-op?)"
            );
            // Bounded — a hang would blow the tick budget (caught below) but pin the upper bound too.
            assert!(
                elapsed_ms <= 400,
                "nanosleep took far too long ({elapsed_ms} ms) — a stuck wheel / lost wakeup?"
            );
            // The wheel kept the core ticking so it could be serviced within a quantum.
            assert!(
                elapsed_ticks >= 20,
                "too few timer ticks ({elapsed_ticks}) during a 50 ms sleep — wheel not serviced?"
            );
            // The sleeper parked: a concurrent core made lots of progress while it slept.
            assert!(
                counter_progress >= 10_000,
                "concurrent counter barely advanced (+{counter_progress}) — the sleeper pegged the machine?"
            );

            serial_println!("linux_timer::nanosleep_timer_wheel...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(ticks_start)
                < 60_000,
            "the linux_timer fixture never printed TIMER_OK — a lost wakeup or hang (out: {:?})",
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
