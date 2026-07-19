//! Integration test: **ephemeral client ports + per-process socket ownership**. `/bin/nettest`
//! opens two TCP connections to the local httpd at once (each on its own ephemeral source port)
//! and then deliberately leaks both sockets. When it exits, the kernel must reclaim those
//! sockets — so both fetches succeeding proves ephemeral ports, and the socket table returning to
//! empty proves ownership cleanup.
#![no_std]
#![no_main]

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, fs, memory, net, percpu, sched, smp, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("socket_life::ephemeral_ports_and_cleanup...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    assert!(net::init(&mut mapper, &mut fa, phys_offset), "no NIC");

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
    sched::thread::init_current(); // the BSP runs `run_program`, which spawns on this core
    sched::thread::enable_preemption();

    memory::install_global(mapper, fa, phys_offset);
    blos::userland::install();
    fs::mkdir_all("/tmp").expect("mkdir /tmp");

    // Server on an application processor.
    let ap = acpi
        .cpu_apic_ids
        .iter()
        .copied()
        .find(|&a| a != bsp)
        .expect("need an AP");
    let mut spun = 0u64;
    while sched::thread::runnable_count(ap) == usize::MAX {
        spun += 1;
        assert!(spun < 5_000_000_000, "AP never scheduled");
        core::hint::spin_loop();
    }
    let httpd = memory::with_global(|_m, fa, phys| Process::load(blos::userland::HTTPD, fa, phys))
        .expect("mem")
        .expect("load httpd");
    httpd.spawn_on(ap);

    serial_println!();
    let before = net::socket::open_count();
    // Run the client (leaks its sockets) to completion via the kernel shell mechanism.
    let code = user::run_program("/bin/nettest", "nettest").expect("run nettest");
    assert_eq!(code, 0, "nettest exit");

    // Both connections used distinct ephemeral ports and completed.
    let ok = fs::read("/tmp/net_ok").expect("nettest did not report success");
    assert_eq!(ok, b"2", "both concurrent fetches should have succeeded");

    // The leaked sockets must have been reclaimed when nettest exited.
    let after = net::socket::open_count();
    assert_eq!(
        after, before,
        "leaked sockets not reclaimed on exit ({before} -> {after})"
    );

    serial_println!("  nettest opened 2 connections (ephemeral ports) and leaked them; sockets reclaimed on exit");
    serial_println!("socket_life::ephemeral_ports_and_cleanup...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
