//! Integration test: **file descriptors** — the Unix I/O layer. `/bin/fdtest` exercises
//! open/write/lseek/read/close, `O_APPEND`, `dup2` stdout redirection (the mechanism shell `>`
//! is built on), and descriptor inheritance across `fork`. It exits 0 only if every step holds.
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
    serial_print!("fd::descriptors_open_read_write_dup_inherit...\t");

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

    serial_println!();
    let code = user::run_program("/bin/fdtest", "fdtest").expect("run fdtest");
    assert_eq!(
        code, 0,
        "fdtest reported a failure at step {code} (see /bin/fdtest for the codes)"
    );

    // The redirected write really went to the file (not the console).
    let redir = fs::read("/tmp/fdredir.txt").expect("redirect file missing");
    assert_eq!(
        redir, b"redirected",
        "dup2 stdout redirection did not land in the file"
    );

    serial_println!(
        "  /bin/fdtest: open/read/write/lseek/append/dup2-redirect/fork-inherit all ok"
    );
    serial_println!("fd::descriptors_open_read_write_dup_inherit...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
