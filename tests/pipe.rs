//! Integration test: **pipes**. `/bin/pipetest` creates a pipe, forks, and streams bytes from the
//! child's write end to the parent's read end — which sees EOF once the writer closes. This is the
//! primitive the shell connects pipeline stages with (`ls | grep`). It exits 0 only if the exact
//! bytes arrive and EOF is observed.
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
    serial_print!("pipe::bytes_flow_through_a_pipe_across_fork...\t");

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
    let code = user::run_program("/bin/pipetest", "pipetest").expect("run pipetest");
    assert_eq!(
        code, 0,
        "pipetest failed (1=pipe, 2=wrong bytes) — pipe data did not flow correctly"
    );

    serial_println!("  /bin/pipetest: a pipe carried bytes child -> parent, with EOF on close");
    serial_println!("pipe::bytes_flow_through_a_pipe_across_fork...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
