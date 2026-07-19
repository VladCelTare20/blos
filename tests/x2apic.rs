//! Integration test: the local APIC selects x2APIC (MSR) mode when the CPU supports it, and
//! the whole SMP bring-up path — INIT/SIPI plus wake IPIs — works through it. QEMU's default
//! CPU exposes x2APIC, so this genuinely exercises the MSR ICR path; on a CPU without it the
//! test still passes via the xAPIC fallback. Runs under `-smp 4`.
#![no_std]
#![no_main]

use blos::QemuExitCode;
use blos::{acpi, allocator, apic, exit_qemu, memory, percpu, serial_print, serial_println, smp};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("x2apic::mode_selected_and_ipis_work...\t");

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

    // If the CPU advertises x2APIC, `apic::init` must have switched into it (not silently
    // stayed on xAPIC MMIO); otherwise the fallback is correct.
    let supported = apic::local::cpu_supports_x2apic();
    let active = apic::local::in_x2apic_mode();
    assert_eq!(
        supported, active,
        "x2APIC support={supported} but active={active} (mode selection wrong)"
    );

    let num_cpus = acpi.cpu_apic_ids.len();
    let workers = blos::sched::runtime::init(&acpi.cpu_apic_ids, &acpi.numa_affinities);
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

    // AP bring-up drives INIT-SIPI-SIPI through the active mode's ICR; all cores coming
    // online proves that IPI path works.
    smp::boot_aps(
        &acpi,
        &mut mapper,
        &mut frame_allocator,
        boot_info.physical_memory_offset.into_option().unwrap(),
    );
    let online = smp::CPUS_ONLINE.load(Ordering::SeqCst);
    assert_eq!(
        online,
        num_cpus,
        "only {online}/{num_cpus} cores online via {} ICR",
        if active { "x2APIC" } else { "xAPIC" }
    );

    serial_println!(
        "[ok] ({} mode, {online} cores)",
        if active { "x2APIC" } else { "xAPIC" }
    );
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
