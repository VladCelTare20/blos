//! Integration test: the **AHCI (SATA) DMA driver**. Boots the kernel with a QEMU `ich9-ahci`
//! controller and one SATA disk on port 0, brings the controller up, and proves real
//! bus-mastering sector transfers:
//!
//!   * a written sector reads back byte-for-byte (DMA out then DMA in),
//!   * distinct sectors are independent (LBA addressing is correct),
//!   * a full-sector pattern survives (all 512 bytes move, not just a prefix).
//!
//! Unlike the `ata` PIO driver, every byte here crosses the bus by DMA: the CPU only builds a
//! command in shared memory and rings the doorbell. Success means the controller, the command
//! list / FIS / PRDT structures, and the physical-memory mapping all agree on addresses.
#![no_std]
#![no_main]

extern crate alloc;

use blos::{ahci, allocator, exit_qemu, memory, serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("ahci::dma_roundtrip...\t");

    blos::init();
    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset.into_option().unwrap());
    let mapper = unsafe { memory::init(phys_mem_offset) };
    let frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    // The driver allocates DMA frames through the global memory manager, exactly as at boot.
    memory::install_global(
        mapper,
        frame_allocator,
        boot_info.physical_memory_offset.into_option().unwrap(),
    );
    memory::with_global(|m, fa, _| allocator::init_heap(m, fa).expect("heap init failed"));

    assert!(
        ahci::init(),
        "no AHCI SATA disk found — controller bring-up failed"
    );
    assert!(ahci::present());

    // Build two distinct full-sector patterns.
    let mut a = [0u8; 512];
    let mut b = [0u8; 512];
    for i in 0..512 {
        a[i] = (i as u8) ^ 0x5A;
        b[i] = (i as u8).wrapping_mul(3).wrapping_add(7);
    }

    // Write each to a different LBA, then read both back — DMA out, DMA in.
    ahci::write_sector(100, &a).expect("write LBA 100");
    ahci::write_sector(4096, &b).expect("write LBA 4096");

    let mut got = [0u8; 512];
    ahci::read_sector(100, &mut got).expect("read LBA 100");
    assert_eq!(got, a, "sector 100 must read back exactly what was written");

    ahci::read_sector(4096, &mut got).expect("read LBA 4096");
    assert_eq!(
        got, b,
        "sector 4096 must read back exactly what was written"
    );

    // Overwriting one sector must not disturb the other.
    ahci::write_sector(100, &b).expect("overwrite LBA 100");
    ahci::read_sector(100, &mut got).expect("re-read LBA 100");
    assert_eq!(got, b, "overwrite must take effect");
    ahci::read_sector(4096, &mut got).expect("re-read LBA 4096");
    assert_eq!(got, b, "the untouched sector must be unchanged");

    serial_println!();
    serial_println!("  AHCI DMA sector read/write verified over a real SATA controller");
    serial_println!("ahci::dma_roundtrip...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
