//! Integration test: **copy-on-write `fork`**. `/bin/forktest` forks; the child and parent each
//! write a distinct value to the same writable global and to their stacks, then verify each sees
//! only its own write (the address space was duplicated with isolation) and that the parent
//! collects the child's real exit code. The program exits 0 only if every invariant holds.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, memory, sched, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("fork::copy_on_write_isolation...\t");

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

    sched::thread::init_current();
    sched::thread::enable_preemption();

    serial_println!();
    let code = user::run_program("/bin/forktest", "forktest").expect("run forktest");
    assert_eq!(
        code, 0,
        "forktest failed (102=global leaked, 103=stack leaked, 104=wrong child code, 101=child)"
    );

    serial_println!("  /bin/forktest: fork duplicated the address space copy-on-write, isolated");
    serial_println!("fork::copy_on_write_isolation...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
