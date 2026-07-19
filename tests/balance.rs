//! Integration test: placement load-balancing spreads compute threads across cores. Spawning
//! many threads via `spawn_thread_balanced` must not pile them on one core — each lands on the
//! least-loaded core, so collectively they run on several. Each thread records which core it
//! ran on; the union must cover more than one. (The BSP runs the test, not an executor, so its
//! scheduler is absent and it is correctly skipped as a placement target.)
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, memory, percpu, sched};
use blos::{serial_print, serial_println, smp, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use x86_64::VirtAddr;

static CORES_SEEN: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicUsize = AtomicUsize::new(0);
const NUM_THREADS: usize = 16;

extern "C" fn worker() -> ! {
    for _ in 0..2000 {
        CORES_SEEN.fetch_or(1u64 << apic::local::id(), Ordering::Relaxed);
        for _ in 0..400 {
            core::hint::spin_loop();
        }
    }
    DONE.fetch_add(1, Ordering::Relaxed);
    sched::thread::exit();
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("balance::threads_spread_across_cores...\t");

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

    for _ in 0..NUM_THREADS {
        sched::runtime::spawn_thread_balanced(worker);
    }

    let mut spun: u64 = 0;
    const DEADLINE_SPINS: u64 = 20_000_000_000;
    while DONE.load(Ordering::Relaxed) < NUM_THREADS {
        spun += 1;
        assert!(
            spun < DEADLINE_SPINS,
            "balance stalled: done={}/{NUM_THREADS}",
            DONE.load(Ordering::Relaxed)
        );
        core::hint::spin_loop();
    }

    // Liveness: the executor cores bumped their heartbeats while running the workload.
    let max_beats = (0..num_cpus)
        .map(sched::runtime::heartbeat)
        .max()
        .unwrap_or(0);
    assert!(max_beats > 0, "no core reported a liveness heartbeat");

    let cores = CORES_SEEN.load(Ordering::Relaxed);
    let distinct = cores.count_ones();
    serial_println!();
    serial_println!("  {NUM_THREADS} threads ran on {distinct} core(s) (mask {cores:#06b})");
    assert!(
        distinct >= 2,
        "balanced spawn piled all threads on one core (mask {cores:#b})"
    );

    serial_println!("balance::threads_spread_across_cores...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
