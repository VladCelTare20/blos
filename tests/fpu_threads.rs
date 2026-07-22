//! Integration test (Node Stage 1, Cornerstone 6): **each thread's FPU/SSE state (XMM registers +
//! MXCSR) survives preemption and context switches.** T5 enabled userspace SSE on every core, but the
//! context switch saved only GP registers + RFLAGS — not XMM/MXCSR. With SSE live and threads
//! time-slicing a core, a thread holding a live `f64` in an XMM register across a timer preemption had
//! it silently clobbered by the sibling scheduled next (the soft-float kernel and the `x86-interrupt`
//! timer handler save no XMM). Cornerstone 6 adds a per-thread FXSAVE/FXRSTOR at the switch site.
//!
//! The fixture `tests/fixtures/fpu_threads` (built by `userland/build.sh` from
//! `userland/fpu_threads.rs`) is an ordinary multi-threaded `std`/musl program: `K = 8` worker threads
//! — deliberately more than QEMU's 4 cores, so several workers share a core and preempt one another —
//! each keep four DISTINCT `f64` accumulators live in XMM across a long loop, then check the exact
//! integer result. With preemption on and the workers spread across cores, a missing FPU save/restore
//! clobbers a live XMM value across a switch and the fixture prints `FPU_FAIL <thread> <got> <want>`.
//! With Cornerstone 6 in place it reliably prints `FPU_OK`.
//!
//! We tap Linux stdout for `FPU_OK`; any `FPU_FAIL` is a hard correctness failure (a clobbered FPU
//! register across a context switch), not a timeout. Because the corruption is probabilistic, the
//! surrounding SDD task runs this several times to confirm reliability.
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

/// A real multi-threaded static-musl program whose threads keep distinct f64 values live in XMM
/// across preemption (see module comment).
static FPU_THREADS: &[u8] = include_bytes!("fixtures/fpu_threads");

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("fpu_threads::xmm_mxcsr_survive_context_switch...\t");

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
            FPU_THREADS,
            &["/bin/fpu_threads"],
            &["PATH=/bin"],
            "/bin/fpu_threads",
            fa,
            phys,
        )
    })
    .expect("global allocator installed")
    .expect("load the multi-threaded static-musl fpu_threads fixture");
    let _pid = proc.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        let out = blos::linux::tap();
        // Every worker's four XMM-resident accumulators survived every preemption/context switch.
        if find(&out, b"FPU_OK") {
            serial_println!(
                "  FPU_OK: 8 threads × 4 XMM-resident f64 accumulators, distinct per thread, all \
                 correct across preemption — per-thread FXSAVE/FXRSTOR holds"
            );
            serial_println!("fpu_threads::xmm_mxcsr_survive_context_switch...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        // A mismatch means a live XMM value was clobbered across a context switch — a hard
        // correctness failure (the exact bug Cornerstone 6 fixes), not a timeout.
        assert!(
            !find(&out, b"FPU_FAIL"),
            "the fpu_threads fixture reported a clobbered FPU register across a context switch \
             (missing per-thread XMM/MXCSR save/restore): {:?}",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 400_000,
            "the fpu_threads fixture never printed FPU_OK — a hang or a never-finishing FP loop \
             (out: {:?})",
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
