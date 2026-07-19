//! Integration test: async tasks and preemptive CPU-bound threads coexist on the same
//! cores. Compute "hog" threads that never yield run on the Application Processors while
//! the async runtime drains a batch of tasks. Both must make progress — proving the timer
//! time-slices the hogs so async work isn't starved (and vice versa).
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, memory, percpu, sched};
use blos::{serial_print, serial_println, smp, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use x86_64::VirtAddr;

static ASYNC_DONE: AtomicUsize = AtomicUsize::new(0);
static THREAD_TICKS: AtomicU64 = AtomicU64::new(0);
const ASYNC_TASKS: usize = 5_000;

/// A CPU-bound thread that never yields cooperatively.
extern "C" fn hog() -> ! {
    loop {
        THREAD_TICKS.fetch_add(1, Ordering::Relaxed);
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("coexist::async_and_compute_threads_both_progress...\t");

    blos::init();
    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset.into_option().unwrap());
    let mut mapper = unsafe { memory::init(phys_mem_offset) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap init failed");
    let acpi = acpi::discover_at(
        boot_info.physical_memory_offset.into_option().unwrap(),
        boot_info.rsdp_addr.into_option(),
    )
    .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut frame_allocator);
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
    smp::boot_aps(
        &acpi,
        &mut mapper,
        &mut frame_allocator,
        boot_info.physical_memory_offset.into_option().unwrap(),
    );

    // Pin a never-yielding compute thread onto each Application Processor. They run their
    // async executors *and* these hogs; preemption keeps both alive.
    for &apic_id in acpi.cpu_apic_ids.iter().filter(|&&a| a != bsp) {
        sched::thread::spawn_on(apic_id, hog);
    }

    // Spawn async tasks; the APs steal + run them between hog time-slices.
    for _ in 0..ASYNC_TASKS {
        sched::runtime::spawn(async {
            ASYNC_DONE.fetch_add(1, Ordering::Relaxed);
        });
    }

    // The deadline is a spin count, i.e. GUEST-instruction-relative — deliberately not the
    // LAPIC tick count. A QEMU timer tracks host wall-clock (under KVM, and under TCG without
    // -icount), so a tick-based deadline races the throttled guest and fails spuriously when
    // the host is busy. A spin count instead throttles in lockstep with the APs' progress
    // (every vCPU slows together), so the pass/fail decision depends only on guest behavior.
    // Budget is huge: a healthy run exits in a fraction of it; it only elapses on a real hang.
    const DEADLINE_SPINS: u64 = 5_000_000_000;
    let mut spun: u64 = 0;
    loop {
        let done = ASYNC_DONE.load(Ordering::Relaxed);
        let thread_progress = THREAD_TICKS.load(Ordering::Relaxed);
        if done >= ASYNC_TASKS && thread_progress > 100_000 {
            // Async work finished AND the never-yielding threads advanced a lot →
            // preemptive coexistence works.
            serial_println!("[ok] (async {done}, thread_ticks {thread_progress})");
            exit_qemu(QemuExitCode::Success);
        }
        spun += 1;
        if spun >= DEADLINE_SPINS {
            panic!(
                "coexistence failed: async={done}/{ASYNC_TASKS}, thread_ticks={thread_progress}"
            );
        }
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
