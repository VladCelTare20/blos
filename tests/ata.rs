//! Integration test: the ATA PIO driver reads the boot medium and does a write/read roundtrip
//! on a scratch disk (primary slave, attached via Cargo.toml test-args).
#![no_std]
#![no_main]

use blos::ata::{self, SECTOR_SIZE};
use blos::{exit_qemu, serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(_boot_info: &'static mut BootInfo) -> ! {
    serial_print!("ata::read_boot_and_scratch_roundtrip...\t");
    blos::init();

    // Read sector 0 of the boot disk (drive 0) — a real read returns non-empty data.
    let mut sector0 = [0u8; SECTOR_SIZE];
    ata::read_sector(0, 0, &mut sector0).expect("read drive 0 sector 0");
    assert!(
        sector0.iter().any(|&b| b != 0),
        "boot sector read back all zeros"
    );
    let boot_sig = sector0[510] == 0x55 && sector0[511] == 0xAA;

    // The scratch disk (drive 1) must be present, and survive a write/read roundtrip.
    assert!(ata::present(1), "scratch disk (drive 1) not attached");
    let mut pattern = [0u8; SECTOR_SIZE];
    for (i, b) in pattern.iter_mut().enumerate() {
        *b = (i as u8) ^ 0xA5;
    }
    ata::write_sector(1, 100, &pattern).expect("write sector 100");
    let mut back = [0u8; SECTOR_SIZE];
    ata::read_sector(1, 100, &mut back).expect("read sector 100");
    assert_eq!(back, pattern, "sector 100 roundtrip mismatch");

    // Writing a different sector must not disturb sector 100 (real LBA addressing).
    ata::write_sector(1, 4000, &[0x77; SECTOR_SIZE]).expect("write sector 4000");
    ata::read_sector(1, 100, &mut back).expect("re-read sector 100");
    assert_eq!(back, pattern, "sector 100 clobbered by an unrelated write");

    serial_println!();
    serial_println!(
        "  drive0 sector0 read ok (boot signature {}); drive1 512-byte roundtrip ok",
        if boot_sig { "present" } else { "absent" }
    );
    serial_println!("ata::read_boot_and_scratch_roundtrip...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
