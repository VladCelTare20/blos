//! Integration test: the hardlockup watchdog detects a core wedged with interrupts masked and
//! breaks into it with an NMI. A thread disables interrupts and spins forever — the LAPIC timer
//! can't preempt it, so that core's liveness heartbeat freezes while it is not parked. The BSP
//! runs watchdog passes; after a few stalls it must flag the core and NMI it. The NMI (which
//! fires even with interrupts masked) is the only thing that can reach the spinning thread,
//! which watches its own NMI counter to know it was rescued.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, interrupts, memory, percpu, sched, watchdog};
use blos::{serial_print, serial_println, smp, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};
use x86_64::VirtAddr;

static RESCUED: AtomicBool = AtomicBool::new(false);

fn rdtsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Wedge this core: mask interrupts and spin until an NMI is observed. Only a non-maskable
/// interrupt can end this loop — a normal timer IRQ is masked out.
extern "C" fn wedged() -> ! {
    let apic = apic::local::id() as usize;
    x86_64::instructions::interrupts::disable();
    while interrupts::NMI_COUNT[apic].load(Ordering::SeqCst) == 0 {
        core::hint::spin_loop();
    }
    x86_64::instructions::interrupts::enable();
    RESCUED.store(true, Ordering::SeqCst);
    sched::thread::exit();
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("watchdog::nmi_breaks_into_wedged_core...\t");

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

    // Wedge an AP (it may migrate first; whichever core ends up running it will hang).
    let target = acpi
        .cpu_apic_ids
        .iter()
        .copied()
        .find(|&a| a != bsp)
        .expect("need at least one AP");
    sched::thread::spawn_on(target, wedged);

    // Watchdog driver: a pass every ~10 ms until the wedged core is rescued.
    let step = (apic::tsc_hz() / 100).max(1);
    let mut detected: Option<usize> = None;
    let mut passes: u64 = 0;
    const MAX_PASSES: u64 = 2000; // ~20 s ceiling
    while !RESCUED.load(Ordering::SeqCst) && passes < MAX_PASSES {
        let t = rdtsc();
        while rdtsc().wrapping_sub(t) < step {
            core::hint::spin_loop();
        }
        if let Some(cpu) = watchdog::scan(&acpi.cpu_apic_ids) {
            detected = Some(cpu);
        }
        passes += 1;
    }

    let hung = detected.expect("watchdog never flagged the wedged core");
    let hung_apic = acpi.cpu_apic_ids[hung];
    serial_println!();
    serial_println!(
        "  detected hung cpu{hung} (apic {hung_apic}) after {passes} passes; NMI'd it at rip {:#x}",
        interrupts::NMI_LAST_RIP[hung_apic as usize].load(Ordering::Relaxed)
    );
    assert!(
        RESCUED.load(Ordering::SeqCst),
        "NMI did not break the wedged core loose"
    );

    serial_println!("watchdog::nmi_breaks_into_wedged_core...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
