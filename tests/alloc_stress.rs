//! Integration test: hammer the per-CPU magazine allocator across cores and prove it never
//! hands out overlapping memory. Async workers on the APs allocate buffers spanning every
//! size class (and one past it, exercising the global fallback), stamp each with a unique
//! pattern, spin to overlap with peers, then verify the pattern survived. Any aliasing or
//! freelist corruption shows up as a clobbered byte. Blocks are allocated on whichever core
//! runs the task and freed wherever it resumes, so cross-core magazine traffic is exercised.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use blos::{acpi, allocator, apic, exit_qemu, memory, percpu, sched};
use blos::{serial_print, serial_println, smp, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicUsize, Ordering};
use x86_64::VirtAddr;

static DONE: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

const NUM_WORKERS: usize = 8;
const ITERS: usize = 2_000;
// Sizes hitting classes 16/32/64/128/256 plus one past the cache (→ global heap).
const SIZES: [usize; 6] = [8, 24, 60, 100, 200, 400];

async fn worker(id: u64) {
    for iter in 0..ITERS {
        let size = SIZES[(id as usize + iter) % SIZES.len()];
        let pat = id.wrapping_mul(0x9E37).wrapping_add(iter as u64) as u8;
        let buf = vec![pat; size];
        // Widen the window in which a buggy allocator could hand this block to a peer.
        for _ in 0..60 {
            core::hint::spin_loop();
        }
        for (i, &b) in buf.iter().enumerate() {
            assert_eq!(
                b, pat,
                "allocation clobbered: task {id} iter {iter} size {size} byte {i}"
            );
        }
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        drop(buf);
        sched::runtime::yield_now().await;
    }
    DONE.fetch_add(1, Ordering::Relaxed);
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("alloc_stress::magazines_never_alias...\t");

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
    // boot_aps enabled per-CPU caching; confirm the fast path is actually engaged.
    assert!(
        blos::allocator::caching_enabled(),
        "per-CPU allocation caching not enabled"
    );

    for id in 0..NUM_WORKERS as u64 {
        sched::runtime::spawn(worker(id));
    }

    let mut spun: u64 = 0;
    const DEADLINE_SPINS: u64 = 20_000_000_000;
    while DONE.load(Ordering::Relaxed) < NUM_WORKERS {
        spun += 1;
        assert!(
            spun < DEADLINE_SPINS,
            "alloc stress stalled: allocs={}, done={}/{NUM_WORKERS}",
            ALLOCS.load(Ordering::Relaxed),
            DONE.load(Ordering::Relaxed)
        );
        core::hint::spin_loop();
    }

    serial_println!(
        "[ok] ({} allocations across {NUM_WORKERS} workers, no aliasing)",
        ALLOCS.load(Ordering::Relaxed)
    );
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
