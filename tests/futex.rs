//! Integration test: **the `futex` syscall** (Node Stage 1, Cornerstone 4) — the kernel wait-queue
//! musl's mutex/condvar/`pthread_join` are built on.
//!
//! The fixture `tests/fixtures/futex_pp` (a freestanding static ET_EXEC Linux binary, see
//! `tests/fixtures/src/futex_pp.S`) issues raw `SYS_futex` calls only — no libc. Its two threads
//! (spawned via the Cornerstone-2 thread-`clone`, so they run on different cores) ping-pong a shared
//! 32-bit word `ROUNDS` times through `FUTEX_WAIT`/`FUTEX_WAKE`, the leader then joins the worker
//! (a futex wait on a done-flag) and finally verifies the **timeout** path (`FUTEX_WAIT_BITSET` with
//! a short relative timeout on an unchanging word returns `-ETIMEDOUT`). Only if every one of those
//! succeeds does it print `FUTEX_OK`.
//!
//! `FUTEX_OK` on the Linux stdout tap therefore proves: both wake directions delivered across cores
//! (no lost wakeup), the compare-and-block is race-free, and the relative timeout fires. Before this
//! cornerstone `SYS_futex` was `-ENOSYS`, so `FUTEX_WAIT` returned immediately and the ping-pong spun
//! without ever handing off — the watchdog below is what turns that into a failing (RED) run.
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

/// A raw-`SYS_futex` ping-pong + timeout program (see the module comment / `futex_pp.S`).
static FUTEX_PP: &[u8] = include_bytes!("fixtures/futex_pp");

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("futex::wait_wake_pingpong_and_timeout...\t");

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

    let proc = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            FUTEX_PP,
            &["/bin/futex_pp"],
            &["PATH=/bin"],
            "/bin/futex_pp",
            fa,
            phys,
        )
    })
    .expect("global allocator installed")
    .expect("load the futex_pp ET_EXEC Linux fixture");
    let _pid = proc.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        let out = blos::linux::tap();
        if find(&out, b"FUTEX_OK") {
            serial_println!(
                "  FUTEX_OK: cross-core WAIT/WAKE ping-pong + futex-join + relative-timeout all passed"
            );
            serial_println!("futex::wait_wake_pingpong_and_timeout...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            !find(&out, b"FUTEX_FAIL"),
            "the futex fixture reported FUTEX_FAIL (timeout path did not return -ETIMEDOUT)"
        );
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 60_000,
            "the futex fixture never printed FUTEX_OK — a lost wakeup or hang (out: {:?})",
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
