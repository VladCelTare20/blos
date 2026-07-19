//! Integration test: the shell's **interactive line editor** — history recall, in-line editing, and
//! Tab completion — driven by synthetic keystrokes (as the keyboard IRQ delivers them). We run
//! `/bin/sh` and feed it three lines that only produce the right files if editing worked:
//!
//!   1. `write /tmp/a x`  ⏎                       → /tmp/a = "x"
//!   2. ↑ (recall line 1), ⌫⌫⌫, `b x` ⏎           → /tmp/b = "x"   (history + Backspace editing)
//!   3. `wr` ⇥ (→ `write `), `/tmp/c y` ⏎         → /tmp/c = "y"   (Tab completion of a command)
//!   4. `exit` ⏎
//!
//! If history recall, Backspace, or Tab completion misbehaved, the corresponding file would be
//! missing or wrong — so asserting on the three files proves the whole editor.
#![no_std]
#![no_main]

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, fs, interrupts, memory, sched, task, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

/// Scancode-set-1 make code for the characters this test types.
fn scancode_for(c: u8) -> u8 {
    match c {
        b'a' => 0x1E,
        b'b' => 0x30,
        b'c' => 0x2E,
        b'e' => 0x12,
        b'i' => 0x17,
        b'm' => 0x32,
        b'p' => 0x19,
        b'r' => 0x13,
        b't' => 0x14,
        b'w' => 0x11,
        b'x' => 0x2D,
        b'y' => 0x15,
        b'/' => 0x35,
        b' ' => 0x39,
        b'\n' => 0x1C,
        _ => 0,
    }
}

fn type_str(s: &str) {
    for &b in s.as_bytes() {
        let sc = scancode_for(b);
        assert!(sc != 0, "no scancode for {:?}", b as char);
        task::keyboard::inject_scancode(sc);
    }
}

fn key_up() {
    task::keyboard::inject_scancode(0xE0); // extended-key prefix
    task::keyboard::inject_scancode(0x48); // up arrow
}
fn backspace() {
    task::keyboard::inject_scancode(0x0E);
}
fn tab() {
    task::keyboard::inject_scancode(0x0F);
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("lineedit::history_editing_and_tab_completion...\t");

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

    // Queue the whole interactive session up front (well under the scancode-queue capacity).
    type_str("write /tmp/a x\n");
    key_up(); // recall "write /tmp/a x"
    backspace();
    backspace();
    backspace(); // → "write /tmp/"
    type_str("b x\n"); // → "write /tmp/b x"
    type_str("wr");
    tab(); // → "write "
    type_str("/tmp/c y\n"); // → "write /tmp/c y"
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
            assert_eq!(
                fs::read("/tmp/a").as_deref(),
                Ok(&b"x"[..]),
                "line 1 (plain) failed"
            );
            assert_eq!(
                fs::read("/tmp/b").as_deref(),
                Ok(&b"x"[..]),
                "line 2 (history recall + Backspace) failed"
            );
            assert_eq!(
                fs::read("/tmp/c").as_deref(),
                Ok(&b"y"[..]),
                "line 3 (Tab completion) failed"
            );
            serial_println!("  history recall, in-line editing, and Tab completion all worked");
            serial_println!("lineedit::history_editing_and_tab_completion...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 20_000,
            "shell never finished: interactive editing failed"
        );
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
