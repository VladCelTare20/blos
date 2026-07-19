//! Integration test: the multi-core work-stealing runtime runs every spawned task exactly
//! once. All tasks are pushed from the BSP; the Application Processors drain them by
//! stealing + the injector. Runs under QEMU `-smp 4`.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, memory, percpu, sched, serial_print, serial_println};
use blos::{smp, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicUsize, Ordering};
use x86_64::VirtAddr;

static COMPLETED: AtomicUsize = AtomicUsize::new(0);
const N: usize = 20_000;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("scheduler::all_tasks_run_exactly_once...\t");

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

    // Spawn N trivial tasks from this core; the APs drain them via work-stealing.
    for _ in 0..N {
        sched::runtime::spawn(async {
            COMPLETED.fetch_add(1, Ordering::SeqCst);
        });
    }

    // Wait (bounded) for the other cores to finish. Exactly N completions means no task
    // was lost and none ran twice.
    let mut spun = 0u64;
    while COMPLETED.load(Ordering::SeqCst) < N && spun < 500_000_000 {
        core::hint::spin_loop();
        spun += 1;
    }
    let done = COMPLETED.load(Ordering::SeqCst);
    assert_eq!(done, N, "expected {N} completions, got {done}");

    serial_println!("[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
