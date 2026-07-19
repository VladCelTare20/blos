//! Integration test: the **file-metadata + rename syscalls**. Runs `/bin/fileops`, which creates a
//! file, `stat`s it (size + kind), `stat`s a directory, `rename`s the file, and checks the old name
//! is gone while the new one keeps the bytes — exiting 0 only if every step behaved. We then confirm
//! from the kernel side that the renamed file really lives at its new path with its contents intact.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, fs, memory, percpu, sched, smp, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("fileops::stat_and_rename...\t");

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

    serial_println!();
    let code = user::run_program("/bin/fileops", "fileops").expect("run fileops");
    assert_eq!(code, 0, "fileops failed at step {code}");

    // The file was renamed a.txt -> b.txt inside /tmp/fo; confirm the result on disk.
    assert!(!fs::exists("/tmp/fo/a.txt"), "old name survived the rename");
    let contents = fs::read("/tmp/fo/b.txt").expect("renamed file missing");
    assert_eq!(contents, b"hello world", "renamed file lost its contents");

    serial_println!("  stat (size/kind) + rename (move, overwrite, guards) all correct");
    serial_println!("fileops::stat_and_rename...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
