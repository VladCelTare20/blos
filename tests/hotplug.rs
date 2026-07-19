//! Integration test: CPU hotplug. Offline a core and its work must keep making progress
//! (compute threads migrate to peers, async queue drains to the injector), the core parks
//! (its liveness heartbeat freezes), and it stops being a scheduling target. Online it again
//! and it resumes (heartbeat advances). Worker threads run throughout and are only stopped at
//! the end.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, memory, percpu, sched};
use blos::{serial_print, serial_println, smp, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use x86_64::VirtAddr;

static PROGRESS: AtomicU64 = AtomicU64::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
static DONE: AtomicUsize = AtomicUsize::new(0);
const NUM_WORKERS: usize = 8;

fn rdtsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Busy-wait ~`ms` milliseconds of wall-clock.
fn delay_ms(ms: u64) {
    let span = apic::tsc_hz() / 1000 * ms;
    let start = rdtsc();
    while rdtsc().wrapping_sub(start) < span {
        core::hint::spin_loop();
    }
}

extern "C" fn worker() -> ! {
    while !STOP.load(Ordering::Relaxed) {
        PROGRESS.fetch_add(1, Ordering::Relaxed);
        for _ in 0..200 {
            core::hint::spin_loop();
        }
    }
    DONE.fetch_add(1, Ordering::Relaxed);
    sched::thread::exit();
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("hotplug::offline_drains_then_online_resumes...\t");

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

    // Spread workers across the online cores, then let them run.
    for _ in 0..NUM_WORKERS {
        sched::runtime::spawn_thread_balanced(worker);
    }
    delay_ms(30);
    let p1 = PROGRESS.load(Ordering::Relaxed);
    assert!(p1 > 0, "workers made no progress");

    // Offline an AP.
    let ap = (0..num_cpus).find(|&i| i != bsp_index).expect("need an AP");
    assert!(sched::runtime::offline(ap), "offline() failed");
    assert!(
        !sched::runtime::is_online(ap),
        "core still online after offline"
    );

    // Work must keep progressing (its threads migrated off the offlined core)...
    delay_ms(30);
    let p2 = PROGRESS.load(Ordering::Relaxed);
    assert!(
        p2 > p1,
        "progress stalled after offlining a core ({p1} → {p2})"
    );

    // ...and the offlined core must be parked (heartbeat frozen).
    let hb = sched::runtime::heartbeat(ap);
    delay_ms(20);
    assert_eq!(
        sched::runtime::heartbeat(ap),
        hb,
        "offlined core is still running its scheduler loop"
    );

    // Bring it back online; it must resume (heartbeat advances again).
    sched::runtime::online(ap);
    assert!(
        sched::runtime::is_online(ap),
        "core not online after online()"
    );
    let hb2 = sched::runtime::heartbeat(ap);
    delay_ms(20);
    assert!(
        sched::runtime::heartbeat(ap) > hb2,
        "core did not resume its scheduler loop after online()"
    );

    serial_println!();
    serial_println!("  offlined + re-onlined cpu{ap}; progress {p1} → {p2} (uninterrupted)");

    // Stop the workers and drain them.
    STOP.store(true, Ordering::Relaxed);
    let mut spun: u64 = 0;
    while DONE.load(Ordering::Relaxed) < NUM_WORKERS && spun < 20_000_000_000 {
        spun += 1;
        core::hint::spin_loop();
    }
    assert_eq!(
        DONE.load(Ordering::Relaxed),
        NUM_WORKERS,
        "not all workers finished"
    );

    serial_println!("hotplug::offline_drains_then_online_resumes...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
