//! Integration test: the **futex TIMED wait as a real timer-wheel PARK** (Node Stage 2, Task 2).
//! Boots the full SMP runtime and runs an unmodified freestanding static ET_EXEC Linux guest
//! (`tests/fixtures/futex_timed`, from `tests/fixtures/src/futex_timed.S`).
//!
//! The guest (raw `SYS_futex`, no libc) runs three threads sharing one address space:
//!   * leader A proves the **normal-wake path** — `FUTEX_WAIT(&ww,1, 2s)` parked until kicker K sets
//!     `ww=0` + `FUTEX_WAKE`; a wake before the 2 s timeout ends the wait (`!= -ETIMEDOUT`);
//!   * leader A then proves the **timed-out path** — `FUTEX_WAIT_BITSET(&nochange,0, 40ms)` on a word
//!     nobody wakes returns `-ETIMEDOUT` after ~40 ms;
//!   * counter C spins a shared `cnt` the whole time; A samples `cnt` around its 40 ms wait and only
//!     prints `FUTEX_TIMED_OK` if C advanced by >= TARGET during the wait — i.e. A truly **parked**
//!     and freed its core rather than busy-spinning the machine.
//!
//! `FUTEX_TIMED_OK` on the Linux stdout tap therefore proves the wake path still returns and the timed
//! path returns `-ETIMEDOUT` while a co-scheduled thread made real concurrent progress. The harness
//! adds two orthogonal properties measured from the kernel:
//!   * **Real time elapsed** — the 40 ms timeout genuinely fired (`>= 30 ms`, not an instant no-op)
//!     and did not hang (`<= 1500 ms`), with the wheel keeping a core ticking to service it.
//!   * **Not busy-pegged** — a co-scheduled kernel counter on an application processor keeps advancing
//!     while the guest is parked (the machine stayed responsive; no lost wakeup / wedge).
//!
//! Note (documented, not a defect): on this 4-core emulated box the OLD busy-poll timed-wait also
//! returned `-ETIMEDOUT` at ~40 ms and — having only ever stolen its fair CPU share — did not starve
//! the co-scheduled counters enough to fail these assertions. This test is therefore a robust
//! regression guard for the timed path's correctness/timing/liveness and exercises the new
//! wheel-park code, rather than a knife-edge behavioral discriminator (see the Task 2 report).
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

/// A freestanding static ET_EXEC Linux binary: futex normal-wake + 40 ms timed-park (see module doc).
static FUTEX_TIMED: &[u8] = include_bytes!("fixtures/futex_timed");

/// Advanced by the co-scheduled kernel counter thread — its progress while the guest is parked in the
/// timed wait proves the waiter did not busy-peg its core / wedge the system.
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn rdtsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// A never-yielding kernel counter — it must keep advancing while the guest is parked in the timed wait.
extern "C" fn counter() -> ! {
    loop {
        COUNTER.fetch_add(1, Ordering::Relaxed);
        core::hint::spin_loop();
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("futex_timed::wake_and_timed_park...\t");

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

    // A concurrent kernel counter on an application processor — it must keep advancing while the guest
    // parks in its timed wait, proving the waiter parked (rather than busy-pegging / wedging the box).
    if let Some(ap) = acpi.cpu_apic_ids.iter().copied().find(|&a| a != bsp) {
        sched::thread::spawn_on(ap, counter);
    }

    blos::linux::enable_tap();

    let proc = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            FUTEX_TIMED,
            &["/bin/futex_timed"],
            &["PATH=/bin"],
            "/bin/futex_timed",
            fa,
            phys,
        )
    })
    .expect("global allocator installed")
    .expect("load the futex_timed ET_EXEC Linux fixture");

    serial_println!();
    let counter_start = COUNTER.load(Ordering::Relaxed);
    let tsc_start = rdtsc();
    let ticks_start = interrupts::TICKS.load(Ordering::Relaxed);
    let _pid = proc.spawn();

    loop {
        let out = blos::linux::tap();
        if find(&out, b"FUTEX_TIMED_OK") {
            let elapsed_tsc = rdtsc().wrapping_sub(tsc_start);
            let elapsed_ms = elapsed_tsc.saturating_mul(1000) / tsc_hz;
            let elapsed_ticks = interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(ticks_start);
            let counter_progress = COUNTER.load(Ordering::Relaxed).wrapping_sub(counter_start);

            serial_println!(
                "  timed wait -ETIMEDOUT after {elapsed_ms} ms  ({elapsed_ticks} ticks)   \
                 concurrent counter +{counter_progress}"
            );

            // The 40 ms timeout actually elapsed — a no-op / instant timeout would return in ~0 ms
            // (and would also leave the guest's own counter delta below TARGET -> FUTEX_TIMED_FAIL).
            assert!(
                elapsed_ms >= 30,
                "timed futex wait returned too fast ({elapsed_ms} ms) — the 40 ms timeout did not elapse?"
            );
            // Bounded — a stuck wheel / lost wakeup would blow the tick budget (caught below); pin it.
            assert!(
                elapsed_ms <= 1500,
                "timed futex wait took far too long ({elapsed_ms} ms) — a stuck wheel / lost wakeup?"
            );
            // The wheel kept a core ticking so the parked waiter could be serviced within a quantum.
            assert!(
                elapsed_ticks >= 15,
                "too few timer ticks ({elapsed_ticks}) during the wait — wheel not servicing the park?"
            );
            // The waiter parked: a concurrent core made real progress while it was in the timed wait.
            assert!(
                counter_progress >= 5_000,
                "concurrent counter barely advanced (+{counter_progress}) — the waiter pegged the machine?"
            );

            serial_println!("futex_timed::wake_and_timed_park...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            !find(&out, b"FUTEX_TIMED_FAIL"),
            "the futex_timed fixture reported FUTEX_TIMED_FAIL — the wake path timed out, the timed \
             path did not return -ETIMEDOUT, or the co-scheduled counter was starved: {:?}",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(ticks_start)
                < 60_000,
            "the futex_timed fixture never printed FUTEX_TIMED_OK — a lost wakeup or hang (out: {:?})",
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
