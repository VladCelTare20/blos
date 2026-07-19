//! Integration test: **argv via the SysV stack**. The kernel lays a process's `argc`/`argv` on its
//! stack at load time (no `SYS_ARGS` syscall); a program's naked `_start` hands them to the runtime
//! and `args()` reads them back. We run `/bin/argvtest alpha beta gamma`, which checks `argc == 4`,
//! every `argv[i]`, and that an out-of-range index is `None`; it exits 0 only if all hold.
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
    serial_print!("argv::sysv_stack_carries_argc_argv...\t");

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
    let code =
        user::run_program("/bin/argvtest", "argvtest alpha beta gamma").expect("run argvtest");
    assert_eq!(
        code, 0,
        "argvtest reported an argv mismatch (1=argc, 10+i=argv[i], 2=out-of-range not None)"
    );

    serial_println!("  /bin/argvtest saw argc=4 and argv alpha/beta/gamma from its stack");
    serial_println!("argv::sysv_stack_carries_argc_argv...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
