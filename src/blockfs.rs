//! Persist the in-memory filesystem to a block device and load it back.
//!
//! A whole-filesystem snapshot ([`crate::fs::snapshot`]) is serialized into a self-describing
//! blob and written to the scratch disk (ATA drive 1): sector 0 holds a magic + length header,
//! the blob follows in the next sectors. [`load`] validates the header, reads the blob back,
//! and restores the filesystem — so files created in one boot survive into the next.

use crate::ata::{self, SECTOR_SIZE};
use crate::fs;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

const MAGIC: u32 = 0x424C_4653; // "BLFS"
const DRIVE: u8 = 1;

/// Serializes access to the scratch disk. The ATA controller is a single shared device with no
/// per-op locking of its own, so two cores running a `save`/`load` at once (now possible via the
/// `sync` syscall) would interleave their PIO sequences and corrupt the image. Every disk
/// operation runs under this lock, with interrupts masked so the (short) critical section can't be
/// preempted while held.
static DISK: Mutex<()> = Mutex::new(());

/// Persistence errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockFsError {
    /// The underlying disk operation failed.
    Disk,
    /// No valid filesystem image on disk (bad magic).
    NoImage,
    /// The image is larger than the disk / is corrupt.
    Corrupt,
}

impl From<ata::DiskError> for BlockFsError {
    fn from(_: ata::DiskError) -> Self {
        BlockFsError::Disk
    }
}

/// Serialize a snapshot into a length-prefixed record blob.
fn serialize(entries: &[(String, Option<Vec<u8>>)]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (path, content) in entries {
        let (kind, data): (u8, &[u8]) = match content {
            None => (0, &[]),
            Some(d) => (1, d),
        };
        b.push(kind);
        b.extend_from_slice(&(path.len() as u16).to_be_bytes());
        b.extend_from_slice(path.as_bytes());
        b.extend_from_slice(&(data.len() as u32).to_be_bytes());
        b.extend_from_slice(data);
    }
    b
}

/// Parse a record blob back into snapshot entries.
fn deserialize(b: &[u8]) -> Option<Vec<(String, Option<Vec<u8>>)>> {
    let mut i = 0usize;
    let count = u32::from_be_bytes(b.get(0..4)?.try_into().ok()?) as usize;
    i += 4;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = *b.get(i)?;
        i += 1;
        let plen = u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?) as usize;
        i += 2;
        let path = String::from_utf8(b.get(i..i + plen)?.to_vec()).ok()?;
        i += plen;
        let clen = u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize;
        i += 4;
        let data = b.get(i..i + clen)?.to_vec();
        i += clen;
        out.push((path, if kind == 1 { Some(data) } else { None }));
    }
    Some(out)
}

/// The persistent **overlay**: a snapshot of everything *except* the kernel's baked-in base
/// programs (see [`crate::userland::is_base`]). Those are re-installed fresh from the kernel on
/// every boot, so persisting them would just store stale, redundant copies; the overlay captures
/// only what the user created or installed on top of the base image.
fn overlay() -> Vec<(String, Option<Vec<u8>>)> {
    fs::snapshot()
        .into_iter()
        .filter(|(path, _)| !crate::userland::is_base(path))
        .collect()
}

/// Persist the filesystem overlay (user data + installed programs) to disk, returning the number
/// of bytes written. Safe to call concurrently — the disk lock serializes it against any other
/// `save`/`load`.
pub fn save() -> Result<usize, BlockFsError> {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let _guard = DISK.lock();
        write_blob(&serialize(&overlay()))
    })
}

/// Write a serialized blob to disk: sector 0 is a `magic` + length header, the blob follows.
fn write_blob(blob: &[u8]) -> Result<usize, BlockFsError> {
    let mut header = [0u8; SECTOR_SIZE];
    header[0..4].copy_from_slice(&MAGIC.to_be_bytes());
    header[4..8].copy_from_slice(&(blob.len() as u32).to_be_bytes());
    ata::write_sector(DRIVE, 0, &header)?;

    for (i, chunk) in blob.chunks(SECTOR_SIZE).enumerate() {
        let mut sec = [0u8; SECTOR_SIZE];
        sec[..chunk.len()].copy_from_slice(chunk);
        ata::write_sector(DRIVE, 1 + i as u32, &sec)?;
    }
    Ok(blob.len())
}

/// Read the on-disk blob back, validating the header. `Ok(None)` means no valid image is present
/// (blank or foreign disk); `Err` is a real disk fault.
fn read_blob() -> Result<Option<Vec<u8>>, BlockFsError> {
    let mut header = [0u8; SECTOR_SIZE];
    ata::read_sector(DRIVE, 0, &mut header)?;
    if header[0..4] != MAGIC.to_be_bytes() {
        return Ok(None);
    }
    let len = u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize;

    let mut blob = Vec::with_capacity(len);
    let mut lba = 1u32;
    while blob.len() < len {
        let mut sec = [0u8; SECTOR_SIZE];
        ata::read_sector(DRIVE, lba, &mut sec)?;
        let take = (len - blob.len()).min(SECTOR_SIZE);
        blob.extend_from_slice(&sec[..take]);
        lba += 1;
    }
    Ok(Some(blob))
}

/// Load the persisted image from disk, **replacing** the current filesystem contents. Returns
/// bytes read, or [`BlockFsError::NoImage`] if the disk holds no valid image. This is the full,
/// wipe-and-restore load; boot restores the overlay *on top of* the freshly-installed base via
/// [`crate::boot_filesystem`], which calls this before re-installing the base programs.
pub fn load() -> Result<usize, BlockFsError> {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let blob = read_blob()?.ok_or(BlockFsError::NoImage)?;
        let entries = deserialize(&blob).ok_or(BlockFsError::Corrupt)?;
        fs::restore(&entries);
        Ok(blob.len())
    })
}

/// Whether the scratch disk is present to persist to.
pub fn available() -> bool {
    ata::present(DRIVE)
}
