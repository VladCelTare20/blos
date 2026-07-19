//! Integration test: live thread migration actually moves running threads and they keep
//! running correctly. All compute threads are spawned onto ONE Application Processor (so
//! placement can't spread them); the only way they end up on other cores is idle cores
//! live-migrating them off the overloaded one. Each thread records which core it runs on and
//! keeps a private running sum it verifies every iteration — if a migration ever resumed a
//! thread with a corrupt context, that check (or a crash) would catch it.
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
const NUM_THREADS: usize = 12;
const ITERS: u64 = 4000;

extern "C" fn worker() -> ! {
    // A private accumulator kept in locals/callee-saved regs across yields and migrations;
    // its value is fully determined by the loop, so any context corruption would break it.
    let mut sum: u64 = 0;
    for i in 0..ITERS {
        CORES_SEEN.fetch_or(1u64 << apic::local::id(), Ordering::Relaxed);
        sum = sum.wrapping_add(i).wrapping_mul(2_654_435_761);
        for _ in 0..300 {
            core::hint::spin_loop();
        }
        assert_eq!(
            sum,
            expected_sum(i + 1),
            "thread state corrupted across a migration"
        );
    }
    DONE.fetch_add(1, Ordering::Relaxed);
    sched::thread::exit();
}

/// The closed-form value of `worker`'s accumulator after `n` iterations (same recurrence).
fn expected_sum(n: u64) -> u64 {
    let mut sum: u64 = 0;
    for i in 0..n {
        sum = sum.wrapping_add(i).wrapping_mul(2_654_435_761);
    }
    sum
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("migrate::threads_migrate_off_overloaded_core...\t");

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

    // Pile every thread onto a single AP; only migration can spread them.
    let target = acpi
        .cpu_apic_ids
        .iter()
        .copied()
        .find(|&a| a != bsp)
        .expect("need at least one AP");
    for _ in 0..NUM_THREADS {
        sched::thread::spawn_on(target, worker);
    }

    let mut spun: u64 = 0;
    const DEADLINE_SPINS: u64 = 40_000_000_000;
    while DONE.load(Ordering::Relaxed) < NUM_THREADS {
        spun += 1;
        assert!(
            spun < DEADLINE_SPINS,
            "migrate stalled: done={}/{NUM_THREADS}",
            DONE.load(Ordering::Relaxed)
        );
        core::hint::spin_loop();
    }

    let cores = CORES_SEEN.load(Ordering::Relaxed);
    let distinct = cores.count_ones();
    serial_println!();
    serial_println!(
        "  {NUM_THREADS} threads (all spawned on apic {target}) ran on {distinct} core(s) (mask {cores:#06b})"
    );
    assert!(
        distinct >= 2,
        "no thread migrated off the overloaded core (mask {cores:#b})"
    );

    serial_println!("migrate::threads_migrate_off_overloaded_core...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
