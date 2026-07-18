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

const MAGIC: u32 = 0x424C_4653; // "BLFS"
const DRIVE: u8 = 1;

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

/// Persist the current filesystem to disk. Returns the number of bytes written.
pub fn save() -> Result<usize, BlockFsError> {
    let snapshot = fs::snapshot();
    let blob = serialize(&snapshot);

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

/// Load the filesystem from disk, replacing the current contents. Returns bytes read.
pub fn load() -> Result<usize, BlockFsError> {
    let mut header = [0u8; SECTOR_SIZE];
    ata::read_sector(DRIVE, 0, &mut header)?;
    if header[0..4] != MAGIC.to_be_bytes() {
        return Err(BlockFsError::NoImage);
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

    let entries = deserialize(&blob).ok_or(BlockFsError::Corrupt)?;
    fs::restore(&entries);
    Ok(len)
}

/// Whether the scratch disk is present to persist to.
pub fn available() -> bool {
    ata::present(DRIVE)
}
