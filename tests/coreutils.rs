//! Integration test: **command-line arguments + coreutils**. The shell runs several real
//! programs with arguments typed at the console — `echo`, `ls`, `cat`, and `write`. The chain is
//! verified where it lands a side effect: `write /tmp/note verified` must parse three argv words,
//! reach `/bin/write`, and create the file with the given text. `echo`/`ls`/`cat` run for their
//! console output (visible in the serial log).
#![no_std]
#![no_main]

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, fs, interrupts, memory, sched, task, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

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
        b'0' => 0x0B,
        b'1' => 0x02,
        b'2' => 0x03,
        b'3' => 0x04,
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
    serial_print!("coreutils::shell_runs_programs_with_args...\t");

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
    fs::mkdir_all("/etc").expect("mkdir /etc");
    fs::write("/etc/motd", b"BlOS motd, catted from userspace\n").expect("seed motd");

    // A little session: run coreutils with arguments, ending with a verifiable `write`.
    serial_println!();
    for line in [
        "echo hello world\n",
        "ls /bin\n",
        "cat /etc/motd\n",
        "write /tmp/note verified\n",
        "exit\n",
    ] {
        type_str(line);
    }

    let sh = memory::with_global(|_m, fa, phys| Process::load(blos::userland::SH, fa, phys))
        .expect("global mem")
        .expect("load /bin/sh");
    sched::thread::init_current();
    let sh_pid = sh.spawn();
    sched::thread::enable_preemption();

    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        if user::process_exit_code(sh_pid).is_some() {
            // The `write /tmp/note verified` command must have created the file.
            let note = fs::read("/tmp/note").expect("write did not create /tmp/note");
            assert_eq!(
                note, b"verified",
                "argv did not reach the write program intact"
            );
            serial_println!(
                "  ran echo/ls/cat with args; `write /tmp/note verified` produced {:?}",
                core::str::from_utf8(&note).unwrap_or("?")
            );
            serial_println!("coreutils::shell_runs_programs_with_args...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        if interrupts::TICKS
            .load(Ordering::Relaxed)
            .wrapping_sub(tick_start)
            > 30_000
        {
            panic!("shell session did not complete");
        }
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
