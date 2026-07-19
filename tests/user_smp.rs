//! Integration test: **userspace runs in parallel across physical cores**. Two ring-3 processes,
//! each in its own address space, are placed on two different application processors. Each spins
//! in ring 3, asks the kernel which CPU it is on (`SYS_GETCPU`), and exits with that APIC id.
//!
//! This is the whole stack at once: SMP bring-up, per-process page tables, preemptive scheduling,
//! and per-core privilege stacks. A userspace thread on an AP could not even survive its first
//! syscall or timer tick unless RSP0 is maintained per core — so both processes reporting their
//! own (distinct, non-boot) core proves genuine parallel userspace.
#![no_std]
#![no_main]

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, interrupts, memory, percpu, sched, smp, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

const SPIN_ITERS: u64 = 8_000_000;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("user_smp::processes_run_on_separate_cores...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    x86_64::instructions::interrupts::enable();

    // Bring up the full multi-core runtime.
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
    smp::boot_aps(&acpi, &mut mapper, &mut fa, phys_offset);
    sched::thread::enable_preemption();

    // Publish the memory manager so processes can be loaded, then pick two application
    // processors (any core that isn't the one running this test).
    memory::install_global(mapper, fa, phys_offset);
    let aps: alloc::vec::Vec<u8> = acpi
        .cpu_apic_ids
        .iter()
        .copied()
        .filter(|&a| a != bsp)
        .take(2)
        .collect();
    assert!(aps.len() == 2, "need at least two application processors");

    // Load a spinner into its own address space and place it on each AP.
    let base = user::DEMO_LOAD_ADDR;
    for &ap in &aps {
        // Make sure the target AP has come up and initialised its scheduler before placing work.
        let mut spun = 0u64;
        while sched::thread::runnable_count(ap) == usize::MAX {
            spun += 1;
            assert!(spun < 5_000_000_000, "AP {ap} never started its scheduler");
            core::hint::spin_loop();
        }
        let proc = memory::with_global(|_m, fa, phys| {
            Process::load(&user::demo_spin_getcpu(base, SPIN_ITERS), fa, phys)
        })
        .expect("global mem")
        .expect("load spinner");
        proc.spawn_on(ap);
    }

    // Wait until each AP's user process has exited reporting its own core.
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        if aps
            .iter()
            .all(|&ap| user::last_user_exit_on(ap) == ap as u64)
        {
            serial_println!();
            serial_println!(
                "  process on core {} exited '{}', process on core {} exited '{}' — parallel userspace",
                aps[0],
                user::last_user_exit_on(aps[0]),
                aps[1],
                user::last_user_exit_on(aps[1]),
            );
            serial_println!("user_smp::processes_run_on_separate_cores...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        if interrupts::TICKS
            .load(Ordering::Relaxed)
            .wrapping_sub(tick_start)
            > 30_000
        {
            panic!(
                "user processes did not both finish on their cores: {:?}",
                aps.iter()
                    .map(|&a| user::last_user_exit_on(a))
                    .collect::<alloc::vec::Vec<_>>()
            );
        }
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}

extern crate alloc;
