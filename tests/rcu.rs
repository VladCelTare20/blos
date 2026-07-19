//! Integration test: RCU actually protects readers. Async reader tasks on the APs repeatedly
//! enter read sections and dereference a shared pointer; the BSP writer publishes new versions
//! and, after `synchronize()`, marks the old one reclaimed. If a grace period ever ended while
//! a reader still held the old version, that reader would observe the "reclaimed" flag — a
//! use-after-free in disguise. Versions are leaked (not freed) so detection is robust, not UB.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use blos::{acpi, allocator, apic, exit_qemu, memory, percpu, rcu, sched};
use blos::{serial_print, serial_println, smp, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use x86_64::VirtAddr;

/// A versioned datum. `reclaimed` is set only after a grace period says no reader holds it.
struct Version {
    id: u64,
    reclaimed: AtomicBool,
}

static PTR: AtomicPtr<Version> = AtomicPtr::new(core::ptr::null_mut());
static READERS_DONE: AtomicUsize = AtomicUsize::new(0);
static TOTAL_READS: AtomicUsize = AtomicUsize::new(0);

const NUM_READERS: usize = 6;
const READER_ITERS: usize = 3_000;

fn publish(id: u64) -> *mut Version {
    Box::into_raw(Box::new(Version {
        id,
        reclaimed: AtomicBool::new(false),
    }))
}

/// One reader pass: dereference the current version inside a read section and assert it is
/// never reclaimed while we hold it — twice, around a spin that widens the race window.
async fn reader() {
    for _ in 0..READER_ITERS {
        {
            let _guard = rcu::read_lock();
            let p = PTR.load(Ordering::Acquire);
            if !p.is_null() {
                // SAFETY: inside the read section the version cannot be reclaimed (that is
                // exactly RCU's guarantee, which this test checks); it is never freed anyway.
                let v = unsafe { &*p };
                assert!(
                    !v.reclaimed.load(Ordering::Acquire),
                    "reader saw reclaimed version {} on entry",
                    v.id
                );
                for _ in 0..300 {
                    core::hint::spin_loop();
                }
                assert!(
                    !v.reclaimed.load(Ordering::Acquire),
                    "version {} reclaimed while reader held it",
                    v.id
                );
                TOTAL_READS.fetch_add(1, Ordering::Relaxed);
            }
        }
        sched::runtime::yield_now().await;
    }
    READERS_DONE.fetch_add(1, Ordering::Relaxed);
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("rcu::readers_never_see_reclaimed...\t");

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

    PTR.store(publish(0), Ordering::Release);
    for _ in 0..NUM_READERS {
        sched::runtime::spawn(reader());
    }

    // Writer: churn versions on the BSP. After a grace period, mark the old one reclaimed —
    // which must never be observed inside a reader's section. Leak old versions so a broken
    // reader reads a genuine "reclaimed" flag rather than freed memory.
    let mut next_id: u64 = 1;
    let mut writes: u64 = 0;
    let mut spun: u64 = 0;
    const DEADLINE_SPINS: u64 = 20_000_000_000;
    while READERS_DONE.load(Ordering::Relaxed) < NUM_READERS {
        let fresh = publish(next_id);
        next_id += 1;
        let old = PTR.swap(fresh, Ordering::Release);
        rcu::synchronize();
        if !old.is_null() {
            // SAFETY: the grace period guarantees no reader still references `old`.
            unsafe { &*old }.reclaimed.store(true, Ordering::Release);
        }
        writes += 1;
        spun += 1;
        if spun >= DEADLINE_SPINS {
            panic!(
                "rcu test stalled: writes={writes}, reads={}, done={}/{NUM_READERS}",
                TOTAL_READS.load(Ordering::Relaxed),
                READERS_DONE.load(Ordering::Relaxed)
            );
        }
    }

    serial_println!(
        "[ok] ({} reads, {writes} versions reclaimed across {NUM_READERS} readers)",
        TOTAL_READS.load(Ordering::Relaxed)
    );
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
