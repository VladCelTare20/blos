//! Integration test: the filesystem is safe under concurrent multi-core access. Many async
//! tasks, spread across the cores, each create their own directory and file, write unique
//! content, and read it back — all against the one shared filesystem. If its locking were
//! wrong, the directory tree would corrupt and a read would come back wrong or missing.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use blos::{acpi, allocator, apic, exit_qemu, fs, memory, percpu, sched};
use blos::{serial_print, serial_println, smp, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicUsize, Ordering};
use x86_64::VirtAddr;

static DONE: AtomicUsize = AtomicUsize::new(0);
static OK: AtomicUsize = AtomicUsize::new(0);
const NUM_TASKS: usize = 200;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("fs_concurrent::many_cores_one_filesystem...\t");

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

    fs::mkdir("/work").expect("mkdir /work");

    // Each task independently builds its own subtree and verifies it, all concurrently.
    for id in 0..NUM_TASKS {
        sched::runtime::spawn(async move {
            let dir = format!("/work/task{id}");
            let file = format!("{dir}/data");
            let content = format!("payload-{id}-{id}", id = id);
            let good = fs::mkdir(&dir).is_ok()
                && fs::write(&file, content.as_bytes()).is_ok()
                && fs::read(&file)
                    .map(|b| b == content.as_bytes())
                    .unwrap_or(false)
                && fs::stat(&dir)
                    .map(|m| m.kind == fs::FileKind::Dir)
                    .unwrap_or(false);
            if good {
                OK.fetch_add(1, Ordering::Relaxed);
            }
            DONE.fetch_add(1, Ordering::Relaxed);
        });
    }

    let mut spun: u64 = 0;
    const DEADLINE: u64 = 20_000_000_000;
    while DONE.load(Ordering::Relaxed) < NUM_TASKS {
        spun += 1;
        assert!(
            spun < DEADLINE,
            "fs stalled: done={}/{NUM_TASKS}",
            DONE.load(Ordering::Relaxed)
        );
        core::hint::spin_loop();
    }

    let ok = OK.load(Ordering::Relaxed);
    // The root now holds exactly the NUM_TASKS task directories.
    let listed = fs::list("/work").expect("list /work").len();
    serial_println!();
    serial_println!("  {ok}/{NUM_TASKS} tasks verified their subtree; /work has {listed} entries");
    assert_eq!(
        ok, NUM_TASKS,
        "some tasks saw a corrupt/missing filesystem entry"
    );
    assert_eq!(
        listed, NUM_TASKS,
        "directory tree lost or gained entries under contention"
    );

    serial_println!("fs_concurrent::many_cores_one_filesystem...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
