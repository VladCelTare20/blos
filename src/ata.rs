//! ATA (IDE) disk driver in PIO mode — read and write 512-byte sectors via the legacy port
//! interface. Both IDE channels are supported, addressed by a flat **disk id**:
//!
//! | id | channel   | drive  | typical use                         |
//! |----|-----------|--------|-------------------------------------|
//! | 0  | primary   | master | the boot medium                     |
//! | 1  | primary   | slave  | scratch disk (`blockfs` overlay)    |
//! | 2  | secondary | master | the on-disk filesystem (`diskfs`)   |
//! | 3  | secondary | slave  | spare                               |
//!
//! Simple polled PIO: fine for a block device a real filesystem sits on.

use x86_64::instructions::port::{Port, PortReadOnly, PortWriteOnly};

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

/// The I/O base and control base ports for a disk id's IDE channel.
fn channel(disk: u8) -> (u16, u16) {
    if disk < 2 {
        (0x1F0, 0x3F6) // primary
    } else {
        (0x170, 0x376) // secondary
    }
}

fn status(io: u16) -> u8 {
    // SAFETY: reading the ATA status register has no side effects.
    unsafe { PortReadOnly::<u8>::new(io + 7).read() }
}

/// Read the alternate-status register a few times (~400 ns) to let a freshly written command
/// register settle before polling.
fn settle(ctrl: u16) {
    for _ in 0..4 {
        // SAFETY: the alternate status port is read-only with no side effects.
        unsafe {
            let _ = PortReadOnly::<u8>::new(ctrl).read();
        }
    }
}

/// Spin until BSY clears, returning an error on ERR/DF or after a bounded number of spins.
fn wait_not_busy(io: u16) -> Result<u8, DiskError> {
    for _ in 0..20_000_000u64 {
        let s = status(io);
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

/// Select the drive (master/slave from `disk & 1`) in LBA mode and load the 28-bit `lba` + single
/// sector count.
///
/// # Safety
/// Programs the ATA task-file ports on `disk`'s channel.
unsafe fn setup(io: u16, ctrl: u16, disk: u8, lba: u32) {
    PortWriteOnly::<u8>::new(io + 6).write(0xE0 | ((disk & 1) << 4) | ((lba >> 24) as u8 & 0x0F));
    settle(ctrl);
    PortWriteOnly::<u8>::new(io + 2).write(1); // sector count
    PortWriteOnly::<u8>::new(io + 3).write(lba as u8);
    PortWriteOnly::<u8>::new(io + 4).write((lba >> 8) as u8);
    PortWriteOnly::<u8>::new(io + 5).write((lba >> 16) as u8);
}

/// Read one 512-byte sector at `lba` from `disk` into `buf`.
pub fn read_sector(disk: u8, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), DiskError> {
    let (io, ctrl) = channel(disk);
    wait_not_busy(io)?;
    // SAFETY: standard ATA PIO read sequence on this channel.
    unsafe {
        setup(io, ctrl, disk, lba);
        PortWriteOnly::<u8>::new(io + 7).write(CMD_READ);
        settle(ctrl);
        let s = wait_not_busy(io)?;
        if s & STAT_DRQ == 0 {
            return Err(DiskError);
        }
        let mut data: Port<u16> = Port::new(io);
        for i in 0..SECTOR_SIZE / 2 {
            let w = data.read();
            buf[i * 2] = w as u8;
            buf[i * 2 + 1] = (w >> 8) as u8;
        }
    }
    Ok(())
}

/// Write one 512-byte sector `buf` to `lba` on `disk`, then flush the write cache.
pub fn write_sector(disk: u8, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), DiskError> {
    let (io, ctrl) = channel(disk);
    wait_not_busy(io)?;
    // SAFETY: standard ATA PIO write sequence + cache flush on this channel.
    unsafe {
        setup(io, ctrl, disk, lba);
        PortWriteOnly::<u8>::new(io + 7).write(CMD_WRITE);
        settle(ctrl);
        let s = wait_not_busy(io)?;
        if s & STAT_DRQ == 0 {
            return Err(DiskError);
        }
        let mut data: Port<u16> = Port::new(io);
        for i in 0..SECTOR_SIZE / 2 {
            data.write((buf[i * 2] as u16) | ((buf[i * 2 + 1] as u16) << 8));
        }
        PortWriteOnly::<u8>::new(io + 7).write(CMD_FLUSH);
        wait_not_busy(io)?;
    }
    Ok(())
}

/// Whether a drive responds at disk id `disk`.
pub fn present(disk: u8) -> bool {
    let (io, ctrl) = channel(disk);
    // SAFETY: selecting a drive and reading status has no lasting effect.
    unsafe {
        PortWriteOnly::<u8>::new(io + 6).write(0xE0 | ((disk & 1) << 4));
        settle(ctrl);
    }
    let s = status(io);
    s != 0xFF && s != 0x00
}
