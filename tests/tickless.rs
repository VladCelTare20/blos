//! Integration test: idle cores take no timer interrupts (tickless), and the tick resumes the
//! moment a core is given a compute thread to preempt. Proves the TSC-deadline timer is armed
//! only when there is preemption work, not on a fixed 1 kHz period.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, interrupts, memory, percpu, sched};
use blos::{serial_print, serial_println, smp, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

fn rdtsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Global timer-tick delta accumulated over roughly `tsc_span` TSC cycles of busy-waiting.
fn ticks_over(tsc_span: u64) -> u64 {
    let start_ticks = interrupts::TICKS.load(Ordering::Relaxed);
    let start_tsc = rdtsc();
    while rdtsc().wrapping_sub(start_tsc) < tsc_span {
        core::hint::spin_loop();
    }
    interrupts::TICKS
        .load(Ordering::Relaxed)
        .wrapping_sub(start_ticks)
}

/// A never-yielding compute thread — its presence must make its core start ticking again.
extern "C" fn hog() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("tickless::idle_cores_stop_ticking...\t");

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

    let tsc_hz = apic::tsc_hz();
    assert!(tsc_hz > 0, "TSC not calibrated");
    let window = tsc_hz / 10; // ~100 ms of wall-clock per measurement

    // Let the APs (and the now-preemption-enabled BSP) settle into idle/parked.
    let _ = ticks_over(window);

    // IDLE: no compute threads anywhere. A free-running 1 kHz timer on ≥4 cores would rack up
    // hundreds of ticks over ~100 ms; tickless should produce almost none.
    let idle = ticks_over(window);

    // ACTIVE: give one AP a never-yielding hog. That core must re-arm its timer and tick to
    // preempt the hog against its executor.
    let target = acpi.cpu_apic_ids.iter().copied().find(|&a| a != bsp);
    if let Some(ap) = target {
        sched::thread::spawn_on(ap, hog);
    }
    let active = ticks_over(window);

    serial_println!();
    serial_println!(
        "  backend: {}   idle window: {idle} ticks   active window: {active} ticks",
        if apic::in_tsc_deadline_mode() {
            "tsc-deadline"
        } else {
            "lapic-oneshot"
        }
    );

    assert!(
        idle < 40,
        "idle core kept ticking ({idle}) — not tickless (a 1kHz timer would be ~100/core)"
    );
    if target.is_some() {
        assert!(
            active > idle + 10,
            "tick did not resume for a compute thread (idle={idle}, active={active})"
        );
    }

    serial_println!("tickless::idle_cores_stop_ticking...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
