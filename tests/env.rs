//! Integration test: **environment variables**. The harness sets `HOME` in the (kernel-context)
//! parent environment, then runs `/bin/envtest`, which must see `HOME` **inherited**, do a set/get
//! roundtrip on its own variable, and read an unset one as absent — exiting 0 only if all hold.
//! Afterwards we confirm from the kernel side that the child's own `setenv` did **not** leak back
//! into the parent's environment (each process has its own, dropped on exit).
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, env, exit_qemu, memory, percpu, sched, smp, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("env::variables_inherit_and_isolate...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);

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
    sched::thread::init_current();
    sched::thread::enable_preemption();
    memory::install_global(mapper, fa, phys_offset);
    blos::userland::install();

    // Set HOME in the parent (kernel-thread) environment; run_program's child will inherit it.
    let parent = sched::thread::current_user_pid();
    env::set_var(parent, "HOME", "/root");

    serial_println!();
    let code = user::run_program("/bin/envtest", "envtest").expect("run envtest");
    assert_eq!(code, 0, "envtest failed at step {code}");

    // The child set X=hello in its own environment; that must not have leaked into the parent's.
    assert!(
        env::get_var(parent, "X").is_none(),
        "a child's setenv leaked into the parent environment"
    );
    // The parent still has its own HOME.
    assert_eq!(env::get_var(parent, "HOME").as_deref(), Some("/root"));

    serial_println!("  HOME inherited by the child; child's own vars stayed isolated");
    serial_println!("env::variables_inherit_and_isolate...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
