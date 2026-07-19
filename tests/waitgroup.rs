//! Integration test: a reporter task that awaits a `WaitGroup` is woken across cores by the
//! last worker to finish — the exact path the `bench` command relies on (no busy-polling).
//! N worker tasks each signal the group; a single reporter parks in `wait().await` and must
//! be re-scheduled when the group completes. Runs under QEMU `-smp 4`.
#![no_std]
#![no_main]

use blos::sched::wait_group::WaitGroup;
use blos::{acpi, allocator, apic, exit_qemu, memory, percpu, sched, serial_print, serial_println};
use blos::{smp, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use x86_64::VirtAddr;

static WORKERS_DONE: AtomicUsize = AtomicUsize::new(0);
static REPORTED: AtomicBool = AtomicBool::new(false);
const N: usize = 10_000;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("waitgroup::reporter_woken_after_all_workers...\t");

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
    let bsp = apic::local::id();
    let bsp_index = acpi
        .cpu_apic_ids
        .iter()
        .position(|&a| a as u32 == bsp)
        .unwrap_or(0);
    percpu::install(bsp_index);
    smp::boot_aps(
        &acpi,
        &mut mapper,
        &mut frame_allocator,
        boot_info.physical_memory_offset.into_option().unwrap(),
    );

    let wg = alloc::sync::Arc::new(WaitGroup::new(N));

    // Reporter: parks in wait().await until the last worker wakes it, then records the count
    // it observed. If the wake path were broken it would sleep forever and the test would
    // hit the bounded spin below with REPORTED still false.
    {
        let wg = wg.clone();
        sched::runtime::spawn(async move {
            wg.wait().await;
            assert!(wg.is_complete(), "reporter woke before completion");
            assert_eq!(
                WORKERS_DONE.load(Ordering::SeqCst),
                N,
                "not all workers ran"
            );
            REPORTED.store(true, Ordering::SeqCst);
        });
    }

    // Workers: the APs drain them via work-stealing; each signals the group.
    for _ in 0..N {
        let wg = wg.clone();
        sched::runtime::spawn(async move {
            WORKERS_DONE.fetch_add(1, Ordering::SeqCst);
            wg.done();
        });
    }

    let mut spun = 0u64;
    while !REPORTED.load(Ordering::SeqCst) && spun < 500_000_000 {
        core::hint::spin_loop();
        spun += 1;
    }
    assert!(
        REPORTED.load(Ordering::SeqCst),
        "reporter never woke: workers_done={}/{N}",
        WORKERS_DONE.load(Ordering::SeqCst)
    );

    serial_println!("[ok]");
    exit_qemu(QemuExitCode::Success);
}

extern crate alloc;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
