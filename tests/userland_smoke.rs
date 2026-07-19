//! Smoke test: the kernel loads and runs a *real Rust program* (compiled by the userland crate
//! to a static ELF) in ring 3. Validates that the ELF loader handles a genuine multi-segment
//! toolchain output, and that the rt syscall shim reaches the kernel.
#![no_std]
#![no_main]

use blos::process::Process;
use blos::QemuExitCode;
use blos::{acpi, allocator, apic, exit_qemu, memory, serial_print, serial_println, user};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("userland::runs_a_real_rust_program...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    // The program calls getcpu(), so the LAPIC must be up (as it is in a real boot).
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);

    let proc = Process::load(blos::userland::HELLO, &mut fa, phys_offset).expect("load hello ELF");
    serial_println!();
    serial_print!("  program output: ");
    let code = proc.run();
    assert_eq!(code, 0, "hello should exit 0");
    let _ = user::last_user_exit();

    serial_println!("userland::runs_a_real_rust_program...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
