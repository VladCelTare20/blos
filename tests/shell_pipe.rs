//! Integration test: the **shell wires up pipes and redirection**. We run `/bin/sh -c "<cmd>"` for
//! three cases and check the files they produce: a pipeline into a redirect (`echo | cat >`), a
//! plain output redirect (`echo >`), and an input+output redirect (`cat < >`). This proves the
//! shell connects stages with pipes and points descriptors at files — a real Unix CLI.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, fs, memory, sched, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn run(cmd: &str) {
    let code = user::run_program("/bin/sh", cmd).expect("run sh");
    assert_eq!(code, 0, "sh -c failed for: {cmd}");
}

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("shell_pipe::pipelines_and_redirection...\t");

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

    // 1. Pipeline into a redirect: echo's stdout flows through cat into a file.
    run("sh -c echo hello | cat > /tmp/p_pipe");
    assert_eq!(
        fs::read("/tmp/p_pipe").as_deref(),
        Ok(&b"hello\n"[..]),
        "pipeline `echo hello | cat > file` produced the wrong file"
    );

    // 2. Plain output redirect.
    run("sh -c echo direct > /tmp/p_out");
    assert_eq!(
        fs::read("/tmp/p_out").as_deref(),
        Ok(&b"direct\n"[..]),
        "redirect `echo direct > file` produced the wrong file"
    );

    // 3. Input + output redirect: cat copies one file to another via stdin/stdout.
    run("sh -c cat < /tmp/p_out > /tmp/p_copy");
    assert_eq!(
        fs::read("/tmp/p_copy").as_deref(),
        Ok(&b"direct\n"[..]),
        "redirect `cat < in > out` produced the wrong file"
    );

    serial_println!("  sh ran a pipeline + 3 redirections; every file matched");
    serial_println!("shell_pipe::pipelines_and_redirection...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
