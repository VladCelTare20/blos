//! Integration test: timer-driven preemption. A "hog" thread spins forever and never
//! yields; a "worker" thread increments a counter. Only real preemption (the LAPIC timer
//! forcing a context switch) lets the worker make progress despite the hog.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, interrupts, memory, sched};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::VirtAddr;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Pure CPU hog: never yields, never cooperates. Only preemption can take the core back.
extern "C" fn hog() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Makes progress only when it is scheduled.
extern "C" fn worker() -> ! {
    loop {
        COUNTER.fetch_add(1, Ordering::Relaxed);
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("preempt::non_yielding_thread_is_time_sliced...\t");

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

    // Round-robin over [main, hog, worker], preempted by the LAPIC timer.
    sched::thread::init_current();
    sched::thread::spawn(hog);
    sched::thread::spawn(worker);
    sched::thread::enable_preemption();

    let counter_start = COUNTER.load(Ordering::Relaxed);
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        if COUNTER.load(Ordering::Relaxed).wrapping_sub(counter_start) > 5000 {
            // The worker advanced despite the hog never yielding → preemption works.
            serial_println!("[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        if interrupts::TICKS
            .load(Ordering::Relaxed)
            .wrapping_sub(tick_start)
            > 3000
        {
            panic!("worker made no progress: preemption failed (hog monopolized the core)");
        }
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
