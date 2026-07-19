//! Integration test: userspace reaches real kernel services through syscalls.
//!
//! Two ring-3 programs, each in its own address space, use the filesystem syscalls:
//!  - a reader `SYS_READFILE`s a kernel-seeded file into a user buffer and prints it;
//!  - a round-tripper `SYS_WRITEFILE`s data to a new path, `SYS_READFILE`s it back, and prints
//!    it — after which the kernel confirms the file the *user program* created really exists
//!    with the right contents.
#![no_std]
#![no_main]

use blos::process::Process;
use blos::{allocator, exit_qemu, fs, memory, serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");

    let base = user::DEMO_LOAD_ADDR;

    // --- readfile: a program reads a kernel-seeded file ---
    serial_print!("syscalls::userspace_reads_a_file...\t");
    const MOTD: &[u8] = b"BlOS: userspace read this file through a syscall.\n";
    fs::mkdir_all("/etc").expect("mkdir /etc");
    fs::write("/etc/motd", MOTD).expect("seed motd");

    let reader = Process::load(
        &user::demo_readfile(base, b"/etc/motd"),
        &mut fa,
        phys_offset,
    )
    .expect("load reader");
    serial_println!();
    serial_print!("  /etc/motd via ring 3: ");
    let rc = reader.run();
    assert_eq!(rc, 0, "reader exit code");
    serial_println!("syscalls::userspace_reads_a_file...\t[ok]");

    // --- writefile + readfile: a program creates a file the kernel then verifies ---
    serial_print!("syscalls::userspace_writes_a_file...\t");
    const DATA: &[u8] = b"written from ring 3 via SYS_WRITEFILE";
    fs::mkdir_all("/tmp").expect("mkdir /tmp");
    assert!(!fs::exists("/tmp/out.txt"), "file must not pre-exist");

    let writer = Process::load(
        &user::demo_writeread(base, b"/tmp/out.txt", DATA),
        &mut fa,
        phys_offset,
    )
    .expect("load writer");
    serial_println!();
    serial_print!("  /tmp/out.txt round trip via ring 3: ");
    let wc = writer.run();
    assert_eq!(wc, 0, "writer exit code");

    // The kernel confirms the user program's write actually landed in the filesystem.
    let on_disk = fs::read("/tmp/out.txt").expect("user program did not create the file");
    assert_eq!(on_disk, DATA, "file contents written by the user program");
    serial_println!("  kernel confirms /tmp/out.txt = {} bytes", on_disk.len());
    serial_println!("syscalls::userspace_writes_a_file...\t[ok]");

    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
