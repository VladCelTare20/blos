//! Integration test: the **`syscall`/`sysret` fast path**. The userland runtime issues every
//! syscall through the `syscall` instruction (not `int 0x80`), entering the kernel at LSTAR,
//! switching to the TSS's RSP0 stack via `swapgs`, and returning with `sysretq`. `/bin/sysct`
//! hammers that boundary 2000 times, checking after each call that the return value is delivered
//! and that its callee-saved registers survive; it exits 0 only if every round-trip was clean.
//! Getting a real, nonzero pid back also proves `SYS_GETPID` now reports the true pid.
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
    serial_print!("fast_syscall::syscall_sysret_round_trips...\t");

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
    let code = user::run_program("/bin/sysct", "sysct").expect("run sysct");
    assert_eq!(
        code, 0,
        "sysct reported a fast-path failure (1=pid 0, 2=bad return value, 3=clobbered register)"
    );

    serial_println!("  /bin/sysct made 2000 `syscall`s: return values and registers all intact");
    serial_println!("fast_syscall::syscall_sysret_round_trips...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
