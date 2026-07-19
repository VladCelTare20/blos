//! Integration test: the **full-screen text editor**. We feed `/bin/edit` a synthetic keystroke
//! session — type two lines, move the cursor *up* one line, insert a character, then Esc→save —
//! and confirm the saved file has exactly the bytes those edits imply. Getting `aaaz\nbbb` (not,
//! say, `aaa\nbbbz`) proves newline handling, Up-arrow line navigation, insert-at-cursor, and the
//! save path all work together.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, fs, memory, percpu, sched, smp, task, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

fn scancode_for(c: u8) -> u8 {
    match c {
        b'a' => 0x1E,
        b'b' => 0x30,
        b's' => 0x1F,
        b'z' => 0x2C,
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
    task::keyboard::inject_scancode(0xE0);
    task::keyboard::inject_scancode(0x48);
}
fn key_esc() {
    task::keyboard::inject_scancode(0x01);
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("edit::type_navigate_insert_and_save...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);

    let num_cpus = acpi.cpu_apic_ids.len();
    let workers = sched::runtime::init(&acpi.cpu_apic_ids, &acpi.numa_affinities);
    for ((index, &apic_id), worker) in acpi.cpu_apic_ids.iter().enumerate().zip(workers) {
        percpu::allocate(index, apic_id as u32, worker, num_cpus);
    }
    let bsp = apic::local::id() as u8;
    let bsp_index = acpi
        .cpu_apic_ids
        .iter()
        .position(|&a| a == bsp)
        .unwrap_or(0);
    percpu::install(bsp_index);
    smp::boot_aps(&acpi, &mut mapper, &mut fa, phys_offset);
    sched::thread::init_current();
    sched::thread::enable_preemption();
    memory::install_global(mapper, fa, phys_offset);
    blos::userland::install();
    fs::mkdir_all("/tmp").expect("mkdir /tmp");

    // Type "aaa", Enter, "bbb"  → buffer "aaa\nbbb", cursor on line 2.
    // Up-arrow → cursor to the end of line 1; insert 'z' → "aaaz\nbbb". Esc, then 's' saves & quits.
    type_str("aaa\nbbb");
    key_up();
    type_str("z");
    key_esc();
    type_str("s");

    serial_println!();
    let code = user::run_program("/bin/edit", "edit /tmp/doc").expect("run edit");
    assert_eq!(code, 0, "edit did not exit cleanly");

    let saved = fs::read("/tmp/doc").expect("edit did not save the file");
    assert_eq!(
        saved, b"aaaz\nbbb",
        "editor produced the wrong bytes (navigation/insert/save)"
    );

    serial_println!(
        "  typed two lines, moved up, inserted, and saved: {:?}",
        "aaaz\\nbbb"
    );
    serial_println!("edit::type_navigate_insert_and_save...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
