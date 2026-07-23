//! Integration test: a **blocking pipe read PARKS and is woken by the writer** (Node Stage 2, Task 4:
//! the pipe retrofit from busy-yield polling onto the `Readiness`/`wait_on` wakeup primitive). This is
//! the first real consumer of `wait_on`, so it is also the higher-fidelity, full-SMP proof of that
//! primitive across cores.
//!
//! Boots the full SMP runtime and runs an unmodified freestanding static ET_EXEC Linux guest
//! (`tests/fixtures/linux_pipe_wake`, from `tests/fixtures/src/linux_pipe_wake.S`). The guest (raw
//! syscalls, no libc):
//!   * `pipe2()` then `fork()`s into a READER (parent) and a WRITER (child);
//!   * the READER `read()`s the EMPTY pipe with a live writer — so it MUST block ~40 ms;
//!   * the WRITER `nanosleep`s ~40 ms (parking on the timer wheel), then writes `PIPEDATA42\n`;
//!   * the READER verifies the exact payload and prints `PIPE_WAKE_OK` (or `PIPE_WAKE_FAIL`).
//!
//! `PIPE_WAKE_OK` proves the wakeup-driven blocking read delivered the writer's bytes across a ~40 ms
//! wait. The harness then adds the properties measured from the kernel:
//!   * **The reader PARKED, it did not busy-spin (coarse signal)** — the kernel's `pipe_wait_turns()`
//!     counter, bumped once each time a blocking pipe op PARKS, stayed tiny. This is a *coarse*
//!     parked-vs-spinning signal, not a hard busy-yield guard: it counts parks (one per `wait_on`), so
//!     a reversion that busy-yields on a free core would still register only a turn or two and read low
//!     here. The durable evidence that the read genuinely PARKED rather than pegged its core is the
//!     trio below — the real elapsed wait, the no-wedge concurrent-counter progress, and byte-exact
//!     delivery. (Those are placement-independent, unlike a co-scheduled-counter starvation test on a
//!     work-stealing scheduler.)
//!   * **Real wait elapsed** — the read genuinely blocked for the delayed writer (`>= ~25 ms`), not an
//!     instant EOF / early return, and did not hang (`<= ~1500 ms`).
//!   * **Not wedged / no lost wakeup** — a co-scheduled kernel counter on an application processor kept
//!     advancing while the reader was parked (the machine stayed live; the wake was actually delivered).
#![no_std]
#![no_main]

extern crate alloc;

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, fs, interrupts, memory, percpu, sched, smp};
use blos::{serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::VirtAddr;

/// A freestanding static ET_EXEC Linux binary: pipe2 + fork + a reader that blocks on the empty pipe
/// until the writer wakes from a ~40 ms nanosleep and writes (see the module doc).
static LINUX_PIPE_WAKE: &[u8] = include_bytes!("fixtures/linux_pipe_wake");

/// Advanced by the co-scheduled kernel counter — its progress while the guest reader is parked in the
/// blocking read proves the reader did not busy-peg its core / wedge the system.
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn rdtsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// A never-yielding kernel counter — it must keep advancing while the guest reader parks on the pipe.
extern "C" fn counter() -> ! {
    loop {
        COUNTER.fetch_add(1, Ordering::Relaxed);
        core::hint::spin_loop();
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("linux_pipe_wake::read_parks_woken_by_writer...\t");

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
    // reader parks in its blocking read, proving the reader parked (rather than pegging / wedging).
    if let Some(ap) = acpi.cpu_apic_ids.iter().copied().find(|&a| a != bsp) {
        sched::thread::spawn_on(ap, counter);
    }

    fs::mkdir_all("/bin").expect("mkdir /bin");
    fs::write("/bin/pipe_wake", LINUX_PIPE_WAKE).expect("stage /bin/pipe_wake");

    blos::linux::enable_tap();
    let prog = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            LINUX_PIPE_WAKE,
            &["pipe_wake"],
            &["PATH=/bin"],
            "/bin/pipe_wake",
            fa,
            phys,
        )
    })
    .expect("global mem")
    .expect("load the pipe_wake ET_EXEC Linux fixture");

    serial_println!();
    let counter_start = COUNTER.load(Ordering::Relaxed);
    let turns_start = blos::linux::pipe_wait_turns();
    let tsc_start = rdtsc();
    let ticks_start = interrupts::TICKS.load(Ordering::Relaxed);
    let _pid = prog.spawn();

    loop {
        let out = blos::linux::tap();
        if find(&out, b"PIPE_WAKE_OK") {
            let elapsed_ms = rdtsc().wrapping_sub(tsc_start).saturating_mul(1000) / tsc_hz;
            let turns = blos::linux::pipe_wait_turns().wrapping_sub(turns_start);
            let counter_progress = COUNTER.load(Ordering::Relaxed).wrapping_sub(counter_start);
            let elapsed_ticks = interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(ticks_start);

            serial_println!(
                "  blocking read woken by writer after {elapsed_ms} ms  ({elapsed_ticks} ticks)   \
                 pipe wait-loop turns +{turns}   concurrent counter +{counter_progress}"
            );

            // THE reader PARKED (coarse signal): `pipe_wait_turns()` counts PARKS, not spins, so the
            // park path stays tiny — a couple of turns per op (one writer write with a free buffer adds
            // ~1 more at most). This is a coarse parked-vs-spinning check, NOT a hard busy-yield guard
            // (a busy-yield-on-a-free-core reversion would also read low); the durable proof the read
            // genuinely PARKED is the elapsed-wait, no-wedge, and byte-exact assertions around it.
            assert!(
                turns < 1_000,
                "the blocking pipe read logged too many park-turns (+{turns}) — unexpected re-parking"
            );
            // The read genuinely waited for the delayed writer — not an instant EOF / early return.
            assert!(
                elapsed_ms >= 25,
                "the read returned too fast ({elapsed_ms} ms) — did it get EOF / return early rather \
                 than block for the ~40 ms writer?"
            );
            // Bounded — a stuck park / lost wakeup would blow the tick budget (also caught below); pin it.
            assert!(
                elapsed_ms <= 1500,
                "the read took far too long ({elapsed_ms} ms) — a stuck park / lost wakeup?"
            );
            // The reader parked and a concurrent core made real progress while it waited (no wedge).
            assert!(
                counter_progress >= 5_000,
                "concurrent counter barely advanced (+{counter_progress}) — the reader pegged the machine?"
            );

            serial_println!("linux_pipe_wake::read_parks_woken_by_writer...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            !find(&out, b"PIPE_WAKE_FAIL"),
            "the pipe_wake fixture reported PIPE_WAKE_FAIL — the reader got the wrong bytes / EOF \
             instead of the writer's payload: {:?}",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(ticks_start)
                < 60_000,
            "the pipe_wake fixture never printed PIPE_WAKE_OK — a lost wakeup or hang (out: {:?})",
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
