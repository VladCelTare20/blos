//! Integration test: the **userspace shell** driving real programs from console input. We feed
//! synthetic keystrokes (as the keyboard IRQ would), run `/bin/sh` as a ring-3 process, and let
//! it read a command line, resolve it, and `spawn`/`wait` a program. The command runs `mkfile`,
//! which writes a file through a syscall — so a file appearing on the filesystem proves the whole
//! chain: keyboard → readline → shell → spawn → child program → filesystem.
#![no_std]
#![no_main]

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, fs, interrupts, memory, sched, task, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

/// Scancode-set-1 make code for a lowercase letter / a few symbols we type in the test.
fn scancode_for(c: u8) -> u8 {
    match c {
        b'a' => 0x1E,
        b'b' => 0x30,
        b'c' => 0x2E,
        b'd' => 0x20,
        b'e' => 0x12,
        b'f' => 0x21,
        b'g' => 0x22,
        b'h' => 0x23,
        b'i' => 0x17,
        b'j' => 0x24,
        b'k' => 0x25,
        b'l' => 0x26,
        b'm' => 0x32,
        b'n' => 0x31,
        b'o' => 0x18,
        b'p' => 0x19,
        b'q' => 0x10,
        b'r' => 0x13,
        b's' => 0x1F,
        b't' => 0x14,
        b'u' => 0x16,
        b'v' => 0x2F,
        b'w' => 0x11,
        b'x' => 0x2D,
        b'y' => 0x15,
        b'z' => 0x2C,
        b'/' => 0x35,
        b' ' => 0x39,
        b'\n' => 0x1C,
        _ => 0,
    }
}

fn type_str(s: &str) {
    for &b in s.as_bytes() {
        let sc = scancode_for(b);
        if sc != 0 {
            task::keyboard::inject_scancode(sc);
        }
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("user_shell::shell_runs_a_program_from_input...\t");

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
    blos::userland::install(); // /bin/sh, /bin/hello, /bin/mkfile
    fs::mkdir_all("/tmp").expect("mkdir /tmp");
    assert!(!fs::exists("/tmp/proof"), "proof file must not pre-exist");

    // Feed the shell a command that runs mkfile, then exit.
    type_str("mkfile\n");
    type_str("exit\n");

    let sh = memory::with_global(|_m, fa, phys| Process::load(blos::userland::SH, fa, phys))
        .expect("global mem")
        .expect("load /bin/sh");

    sched::thread::init_current();
    let sh_pid = sh.spawn();
    sched::thread::enable_preemption();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        if user::process_exit_code(sh_pid).is_some() {
            // The shell exited; the command it ran must have created the file.
            let proof = fs::read("/tmp/proof").expect("shell did not run mkfile");
            assert!(
                proof.starts_with(b"written by userspace mkfile"),
                "unexpected proof contents"
            );
            serial_println!(
                "  shell read a command from input and ran mkfile; /tmp/proof = {} bytes",
                proof.len()
            );
            serial_println!("user_shell::shell_runs_a_program_from_input...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        if interrupts::TICKS
            .load(Ordering::Relaxed)
            .wrapping_sub(tick_start)
            > 20_000
        {
            panic!("shell never finished: interactive pipeline failed");
        }
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
