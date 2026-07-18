//! ATA (IDE) disk driver in PIO mode — read and write 512-byte sectors via the legacy port
//! interface on the primary channel (QEMU's PIIX3 IDE). Drive 0 is the boot medium; drive 1 is
//! a second disk when one is attached. Simple polled PIO: fine for a block device that a real
//! filesystem sits on.

use x86_64::instructions::port::{Port, PortReadOnly, PortWriteOnly};

const IO_BASE: u16 = 0x1F0;
const CTRL_BASE: u16 = 0x3F6;
pub const SECTOR_SIZE: usize = 512;

// Status register bits.
const STAT_ERR: u8 = 0x01;
const STAT_DRQ: u8 = 0x08; // data request ready
const STAT_DF: u8 = 0x20; // drive fault
const STAT_BSY: u8 = 0x80;

const CMD_READ: u8 = 0x20;
const CMD_WRITE: u8 = 0x30;
const CMD_FLUSH: u8 = 0xE7;

/// A disk operation failed (no such drive, error/fault status, or a timeout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskError;

#[inline]
fn reg(off: u16) -> u16 {
    IO_BASE + off
}

fn status() -> u8 {
    // SAFETY: reading the ATA status register has no side effects.
    unsafe { PortReadOnly::<u8>::new(reg(7)).read() }
}

/// Read the alternate-status register a few times (~400 ns) to let a freshly written command
/// register settle before polling.
fn delay() {
    for _ in 0..4 {
        // SAFETY: the alternate status port is read-only with no side effects.
        unsafe {
            let _ = PortReadOnly::<u8>::new(CTRL_BASE).read();
        }
    }
}

/// Spin until BSY clears, returning an error on ERR/DF or after a bounded number of spins.
fn wait_not_busy() -> Result<u8, DiskError> {
    for _ in 0..20_000_000u64 {
        let s = status();
        if s == 0xFF {
            return Err(DiskError); // floating bus — no drive
        }
        if s & STAT_BSY == 0 {
            if s & (STAT_ERR | STAT_DF) != 0 {
                return Err(DiskError);
            }
            return Ok(s);
        }
        core::hint::spin_loop();
    }
    Err(DiskError)
}

/// Select `drive` (0/1) in LBA mode and load the 28-bit `lba` + single-sector count.
///
/// # Safety
/// Programs the ATA task-file ports on the primary channel.
unsafe fn setup(drive: u8, lba: u32) {
    PortWriteOnly::<u8>::new(reg(6)).write(0xE0 | ((drive & 1) << 4) | ((lba >> 24) as u8 & 0x0F));
    delay();
    PortWriteOnly::<u8>::new(reg(2)).write(1); // sector count
    PortWriteOnly::<u8>::new(reg(3)).write(lba as u8);
    PortWriteOnly::<u8>::new(reg(4)).write((lba >> 8) as u8);
    PortWriteOnly::<u8>::new(reg(5)).write((lba >> 16) as u8);
}

/// Read one 512-byte sector at `lba` from `drive` into `buf`.
pub fn read_sector(drive: u8, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), DiskError> {
    wait_not_busy()?;
    // SAFETY: standard ATA PIO read sequence on the primary channel.
    unsafe {
        setup(drive, lba);
        PortWriteOnly::<u8>::new(reg(7)).write(CMD_READ);
        delay();
        let s = wait_not_busy()?;
        if s & STAT_DRQ == 0 {
            return Err(DiskError);
        }
        let mut data: Port<u16> = Port::new(reg(0));
        for i in 0..SECTOR_SIZE / 2 {
            let w = data.read();
            buf[i * 2] = w as u8;
            buf[i * 2 + 1] = (w >> 8) as u8;
        }
    }
    Ok(())
}

/// Write one 512-byte sector `buf` to `lba` on `drive`, then flush the write cache.
pub fn write_sector(drive: u8, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), DiskError> {
    wait_not_busy()?;
    // SAFETY: standard ATA PIO write sequence + cache flush on the primary channel.
    unsafe {
        setup(drive, lba);
        PortWriteOnly::<u8>::new(reg(7)).write(CMD_WRITE);
        delay();
        let s = wait_not_busy()?;
        if s & STAT_DRQ == 0 {
            return Err(DiskError);
        }
        let mut data: Port<u16> = Port::new(reg(0));
        for i in 0..SECTOR_SIZE / 2 {
            data.write((buf[i * 2] as u16) | ((buf[i * 2 + 1] as u16) << 8));
        }
        PortWriteOnly::<u8>::new(reg(7)).write(CMD_FLUSH);
        wait_not_busy()?;
    }
    Ok(())
}

/// Whether a drive responds on the primary channel at `drive` (0/1).
pub fn present(drive: u8) -> bool {
    // SAFETY: selecting a drive and reading status has no lasting effect.
    unsafe {
        PortWriteOnly::<u8>::new(reg(6)).write(0xE0 | ((drive & 1) << 4));
        delay();
    }
    let s = status();
    s != 0xFF && s != 0x00
}
