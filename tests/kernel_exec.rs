//! Integration test: the kernel can run a userspace program with arguments to completion and get
//! its result — the mechanism the in-kernel shell uses to launch `/bin` programs. We run
//! `/bin/write /tmp/k kernelrun` directly via `user::run_program` and confirm the file it created,
//! and that an unknown program reports not-found.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, fs, memory, sched, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("kernel_exec::run_program_with_args...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    x86_64::instructions::interrupts::enable();

    memory::install_global(mapper, fa, phys_offset);
    blos::userland::install();
    fs::mkdir_all("/tmp").expect("mkdir /tmp");

    sched::thread::init_current();
    sched::thread::enable_preemption();

    // Run a real program with arguments, exactly as the in-kernel shell does.
    let code = user::run_program("/bin/write", "write /tmp/k kernelrun").expect("run write");
    assert_eq!(code, 0, "write exit code");
    let contents = fs::read("/tmp/k").expect("program did not create /tmp/k");
    assert_eq!(contents, b"kernelrun", "argv did not reach the program");

    // A program that does not exist reports not-found (None), not a hang or crash.
    assert!(
        user::run_program("/bin/does_not_exist", "does_not_exist").is_none(),
        "missing program should report not-found"
    );

    serial_println!();
    serial_println!(
        "  kernel ran `/bin/write /tmp/k kernelrun`; file = {:?}",
        core::str::from_utf8(&contents).unwrap_or("?")
    );
    serial_println!("kernel_exec::run_program_with_args...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
