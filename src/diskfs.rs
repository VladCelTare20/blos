//! **A real on-disk filesystem** (as opposed to the snapshot-based [`crate::blockfs`]): inodes,
//! block/inode bitmaps, and directories, laid out on a dedicated ATA disk (id 2). This is durable,
//! growable storage — files and directories live in allocated blocks and survive a remount without
//! re-serializing the whole tree. A journal area is reserved up front; write-ahead logging for
//! crash-consistency is layered on top of these operations next.
//!
//! On-disk layout (4 KiB blocks):
//! ```text
//!   0            superblock
//!   1 .. J       journal (write-ahead log)
//!   J            inode bitmap (1 block)
//!   J+1          data-block bitmap (1 block)
//!   J+2 .. D     inode table (INODE_COUNT inodes, 32 per block)
//!   D  ..        data blocks
//! ```

use crate::ata::{self, SECTOR_SIZE};
use spin::Mutex;
use x86_64::instructions::interrupts::without_interrupts;

/// Filesystem block size (a multiple of the 512-byte sector).
pub const BLOCK_SIZE: usize = 4096;
const SECTORS_PER_BLOCK: u32 = (BLOCK_SIZE / SECTOR_SIZE) as u32;

/// The ATA disk id the filesystem lives on (secondary master).
pub const DISK: u8 = 2;

/// Errors from filesystem operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsError {
    /// The underlying disk operation failed.
    Disk,
    /// No valid filesystem on the disk (bad superblock magic).
    NotFormatted,
    /// The disk (or inode table) is out of space.
    NoSpace,
    /// A path component does not exist.
    NotFound,
    /// A path component that must be a directory is a file (or vice versa).
    NotADirectory,
    /// The target already exists.
    AlreadyExists,
    /// A directory that must be empty is not.
    NotEmpty,
    /// A malformed path.
    InvalidPath,
}

impl From<ata::DiskError> for FsError {
    fn from(_: ata::DiskError) -> Self {
        FsError::Disk
    }
}

/// Read filesystem block `block` into `buf`.
pub(crate) fn read_block(block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), FsError> {
    for i in 0..SECTORS_PER_BLOCK {
        let mut sec = [0u8; SECTOR_SIZE];
        ata::read_sector(DISK, block * SECTORS_PER_BLOCK + i, &mut sec)?;
        buf[i as usize * SECTOR_SIZE..(i as usize + 1) * SECTOR_SIZE].copy_from_slice(&sec);
    }
    Ok(())
}

/// Write `buf` to filesystem block `block`.
pub(crate) fn write_block(block: u32, buf: &[u8; BLOCK_SIZE]) -> Result<(), FsError> {
    for i in 0..SECTORS_PER_BLOCK {
        let mut sec = [0u8; SECTOR_SIZE];
        sec.copy_from_slice(&buf[i as usize * SECTOR_SIZE..(i as usize + 1) * SECTOR_SIZE]);
        ata::write_sector(DISK, block * SECTORS_PER_BLOCK + i, &sec)?;
    }
    Ok(())
}

/// Whether the on-disk filesystem's disk is attached.
pub fn available() -> bool {
    ata::present(DISK)
}

// --- little-endian field helpers for the packed on-disk structures ---

fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}
fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

// --- superblock ---

const SB_MAGIC: u32 = 0x4246_5331; // "BFS1"
const INODE_SIZE: usize = 128;
const INODES_PER_BLOCK: u32 = (BLOCK_SIZE / INODE_SIZE) as u32; // 32
const INODE_COUNT: u32 = 1024;
const JOURNAL_BLOCKS: u32 = 32;

/// The filesystem's on-disk geometry (block 0). Cached in memory while mounted.
#[derive(Clone, Copy)]
pub struct Superblock {
    pub total_blocks: u32,
    journal_start: u32,
    journal_blocks: u32,
    inode_bitmap: u32,
    data_bitmap: u32,
    inode_table: u32,
    inode_count: u32,
    data_start: u32,
    pub data_blocks: u32,
    root_inode: u32,
}

impl Superblock {
    /// Compute a fresh layout for a disk of `total_blocks` 4 KiB blocks.
    fn layout(total_blocks: u32) -> Superblock {
        let journal_start = 1;
        let inode_bitmap = journal_start + JOURNAL_BLOCKS;
        let data_bitmap = inode_bitmap + 1;
        let inode_table = data_bitmap + 1;
        let inode_table_blocks = INODE_COUNT / INODES_PER_BLOCK;
        let data_start = inode_table + inode_table_blocks;
        Superblock {
            total_blocks,
            journal_start,
            journal_blocks: JOURNAL_BLOCKS,
            inode_bitmap,
            data_bitmap,
            inode_table,
            inode_count: INODE_COUNT,
            data_start,
            data_blocks: total_blocks - data_start,
            root_inode: 0,
        }
    }

    fn write(&self) -> Result<(), FsError> {
        let mut b = [0u8; BLOCK_SIZE];
        put_u32(&mut b, 0, SB_MAGIC);
        put_u32(&mut b, 4, 1); // format version
        put_u32(&mut b, 8, self.total_blocks);
        put_u32(&mut b, 12, self.journal_start);
        put_u32(&mut b, 16, self.journal_blocks);
        put_u32(&mut b, 20, self.inode_bitmap);
        put_u32(&mut b, 24, self.data_bitmap);
        put_u32(&mut b, 28, self.inode_table);
        put_u32(&mut b, 32, self.inode_count);
        put_u32(&mut b, 36, self.data_start);
        put_u32(&mut b, 40, self.data_blocks);
        put_u32(&mut b, 44, self.root_inode);
        write_block(0, &b)
    }

    fn load() -> Result<Superblock, FsError> {
        let mut b = [0u8; BLOCK_SIZE];
        read_block(0, &mut b)?;
        if get_u32(&b, 0) != SB_MAGIC {
            return Err(FsError::NotFormatted);
        }
        Ok(Superblock {
            total_blocks: get_u32(&b, 8),
            journal_start: get_u32(&b, 12),
            journal_blocks: get_u32(&b, 16),
            inode_bitmap: get_u32(&b, 20),
            data_bitmap: get_u32(&b, 24),
            inode_table: get_u32(&b, 28),
            inode_count: get_u32(&b, 32),
            data_start: get_u32(&b, 36),
            data_blocks: get_u32(&b, 40),
            root_inode: get_u32(&b, 44),
        })
    }
}

/// The mounted filesystem: its cached superblock. `None` until [`mount`] or [`format`]. Every
/// public operation runs under this lock with interrupts masked, serializing disk access (the ATA
/// controller is a single stateful device) — the same discipline as [`crate::blockfs`].
static MOUNT: Mutex<Option<Superblock>> = Mutex::new(None);

/// Run `f` with the filesystem locked (interrupts off) and its superblock.
fn with_fs<R>(f: impl FnOnce(&Superblock) -> Result<R, FsError>) -> Result<R, FsError> {
    without_interrupts(|| {
        let guard = MOUNT.lock();
        let sb = guard.as_ref().ok_or(FsError::NotFormatted)?;
        f(sb)
    })
}

// --- bitmap allocation ---

/// Set the first clear bit below `max` in the bitmap at `bitmap_block`, returning its index.
fn alloc_bit(bitmap_block: u32, max: u32) -> Result<Option<u32>, FsError> {
    let mut b = [0u8; BLOCK_SIZE];
    read_block(bitmap_block, &mut b)?;
    for i in 0..max as usize {
        if b[i / 8] & (1 << (i % 8)) == 0 {
            b[i / 8] |= 1 << (i % 8);
            write_block(bitmap_block, &b)?;
            return Ok(Some(i as u32));
        }
    }
    Ok(None)
}

/// Clear bit `index` in the bitmap at `bitmap_block`.
fn free_bit(bitmap_block: u32, index: u32) -> Result<(), FsError> {
    let mut b = [0u8; BLOCK_SIZE];
    read_block(bitmap_block, &mut b)?;
    b[index as usize / 8] &= !(1 << (index % 8));
    write_block(bitmap_block, &b)
}

/// Allocate a zeroed data block, returning its absolute block number.
fn alloc_block(sb: &Superblock) -> Result<u32, FsError> {
    let idx = alloc_bit(sb.data_bitmap, sb.data_blocks)?.ok_or(FsError::NoSpace)?;
    let block = sb.data_start + idx;
    write_block(block, &[0u8; BLOCK_SIZE])?; // hand out a clean block
    Ok(block)
}

fn free_block(sb: &Superblock, block: u32) -> Result<(), FsError> {
    free_bit(sb.data_bitmap, block - sb.data_start)
}

/// Allocate an inode number.
fn alloc_inode(sb: &Superblock) -> Result<u32, FsError> {
    alloc_bit(sb.inode_bitmap, sb.inode_count)?.ok_or(FsError::NoSpace)
}

fn free_inode(sb: &Superblock, ino: u32) -> Result<(), FsError> {
    free_bit(sb.inode_bitmap, ino)
}

/// Format disk id 2 as a fresh, empty filesystem (an empty root directory) and mount it. Returns
/// the number of data blocks available.
pub fn format() -> Result<u32, FsError> {
    without_interrupts(|| {
        // Detect the disk size by probing for the highest readable block would be ideal; the QEMU
        // image is a known 8 MiB, so use that (2048 blocks).
        let total_blocks = 2048;
        let sb = Superblock::layout(total_blocks);
        // Zero the metadata region (bitmaps + inode table), then write the superblock.
        for blk in sb.inode_bitmap..sb.data_start {
            write_block(blk, &[0u8; BLOCK_SIZE])?;
        }
        sb.write()?;
        // Root inode (inode 0): an empty directory. Mark inode 0 used in the bitmap.
        let mut ibm = [0u8; BLOCK_SIZE];
        read_block(sb.inode_bitmap, &mut ibm)?;
        ibm[0] |= 1;
        write_block(sb.inode_bitmap, &ibm)?;
        let root = Inode::new_dir();
        write_inode(&sb, sb.root_inode, &root)?;
        *MOUNT.lock() = Some(sb);
        Ok(sb.data_blocks)
    })
}

/// Mount the on-disk filesystem (read + validate its superblock). After this, the file operations
/// work. Returns `NotFormatted` if the disk holds no valid filesystem.
pub fn mount() -> Result<(), FsError> {
    without_interrupts(|| {
        let sb = Superblock::load()?;
        *MOUNT.lock() = Some(sb);
        Ok(())
    })
}

// --- inodes ---

const KIND_FILE: u32 = 1;
const KIND_DIR: u32 = 2;
const DIRECT: usize = 12;
const PTRS_PER_BLOCK: u32 = (BLOCK_SIZE / 4) as u32; // 1024
/// The largest file the layout addresses: 12 direct + one single-indirect block of pointers.
const MAX_FILE_BLOCKS: u32 = DIRECT as u32 + PTRS_PER_BLOCK;

/// What a directory entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
}

/// An on-disk inode (128 bytes): its kind, size, link count, and block map (12 direct pointers +
/// one single-indirect block).
#[derive(Clone, Copy)]
struct Inode {
    kind: u32,
    size: u32,
    nlink: u32,
    blocks: u32,
    direct: [u32; DIRECT],
    indirect: u32,
}

impl Inode {
    fn empty(kind: u32) -> Inode {
        Inode {
            kind,
            size: 0,
            nlink: 1,
            blocks: 0,
            direct: [0; DIRECT],
            indirect: 0,
        }
    }
    fn new_dir() -> Inode {
        Inode::empty(KIND_DIR)
    }

    fn from_bytes(b: &[u8]) -> Inode {
        let mut direct = [0u32; DIRECT];
        for (i, d) in direct.iter_mut().enumerate() {
            *d = get_u32(b, 16 + i * 4);
        }
        Inode {
            kind: get_u32(b, 0),
            size: get_u32(b, 4),
            nlink: get_u32(b, 8),
            blocks: get_u32(b, 12),
            direct,
            indirect: get_u32(b, 64),
        }
    }
    fn encode(&self, b: &mut [u8]) {
        put_u32(b, 0, self.kind);
        put_u32(b, 4, self.size);
        put_u32(b, 8, self.nlink);
        put_u32(b, 12, self.blocks);
        for (i, &d) in self.direct.iter().enumerate() {
            put_u32(b, 16 + i * 4, d);
        }
        put_u32(b, 64, self.indirect);
    }
}

fn read_inode(sb: &Superblock, ino: u32) -> Result<Inode, FsError> {
    let blk = sb.inode_table + ino / INODES_PER_BLOCK;
    let off = (ino % INODES_PER_BLOCK) as usize * INODE_SIZE;
    let mut b = [0u8; BLOCK_SIZE];
    read_block(blk, &mut b)?;
    Ok(Inode::from_bytes(&b[off..off + INODE_SIZE]))
}

fn write_inode(sb: &Superblock, ino: u32, inode: &Inode) -> Result<(), FsError> {
    let blk = sb.inode_table + ino / INODES_PER_BLOCK;
    let off = (ino % INODES_PER_BLOCK) as usize * INODE_SIZE;
    let mut b = [0u8; BLOCK_SIZE];
    read_block(blk, &mut b)?; // read-modify-write: preserve the other 31 inodes in the block
    inode.encode(&mut b[off..off + INODE_SIZE]);
    write_block(blk, &b)
}

/// Map a file's logical block index to its physical block, allocating the block (and the indirect
/// block, if needed) when `alloc` is set — updating `inode`'s block map. Returns `None` for a hole
/// (only when `!alloc`) or a logical index beyond the maximum file size.
fn bmap(
    sb: &Superblock,
    inode: &mut Inode,
    logical: u32,
    alloc: bool,
) -> Result<Option<u32>, FsError> {
    if (logical as usize) < DIRECT {
        let mut p = inode.direct[logical as usize];
        if p == 0 {
            if !alloc {
                return Ok(None);
            }
            p = alloc_block(sb)?;
            inode.direct[logical as usize] = p;
            inode.blocks += 1;
        }
        return Ok(Some(p));
    }
    let idx = logical - DIRECT as u32;
    if idx >= PTRS_PER_BLOCK {
        return Ok(None); // beyond the addressable size
    }
    if inode.indirect == 0 {
        if !alloc {
            return Ok(None);
        }
        inode.indirect = alloc_block(sb)?;
        inode.blocks += 1;
    }
    let mut ib = [0u8; BLOCK_SIZE];
    read_block(inode.indirect, &mut ib)?;
    let mut p = get_u32(&ib, idx as usize * 4);
    if p == 0 {
        if !alloc {
            return Ok(None);
        }
        p = alloc_block(sb)?;
        put_u32(&mut ib, idx as usize * 4, p);
        write_block(inode.indirect, &ib)?;
        inode.blocks += 1;
    }
    Ok(Some(p))
}

/// Read up to `out.len()` bytes from `inode` at `offset`; returns the number read (bounded by the
/// file size).
fn read_data(
    sb: &Superblock,
    inode: &Inode,
    offset: usize,
    out: &mut [u8],
) -> Result<usize, FsError> {
    if offset >= inode.size as usize {
        return Ok(0);
    }
    let end = (offset + out.len()).min(inode.size as usize);
    let mut pos = offset;
    let mut done = 0;
    while pos < end {
        let lblk = (pos / BLOCK_SIZE) as u32;
        let boff = pos % BLOCK_SIZE;
        let n = (BLOCK_SIZE - boff).min(end - pos);
        let mut probe = *inode; // bmap needs &mut; with alloc=false it doesn't change anything
        if let Some(phys) = bmap(sb, &mut probe, lblk, false)? {
            let mut blk = [0u8; BLOCK_SIZE];
            read_block(phys, &mut blk)?;
            out[done..done + n].copy_from_slice(&blk[boff..boff + n]);
        }
        // a hole reads as the zeros already in `out`
        pos += n;
        done += n;
    }
    Ok(done)
}

/// Write `data` into `inode` at `offset`, allocating blocks and growing the size as needed.
fn write_data(
    sb: &Superblock,
    inode: &mut Inode,
    offset: usize,
    data: &[u8],
) -> Result<(), FsError> {
    let mut pos = offset;
    let mut done = 0;
    while done < data.len() {
        let lblk = (pos / BLOCK_SIZE) as u32;
        let boff = pos % BLOCK_SIZE;
        let n = (BLOCK_SIZE - boff).min(data.len() - done);
        let phys = bmap(sb, inode, lblk, true)?.ok_or(FsError::NoSpace)?;
        let mut blk = [0u8; BLOCK_SIZE];
        if boff != 0 || n != BLOCK_SIZE {
            read_block(phys, &mut blk)?; // partial block: preserve the bytes we don't overwrite
        }
        blk[boff..boff + n].copy_from_slice(&data[done..done + n]);
        write_block(phys, &blk)?;
        pos += n;
        done += n;
    }
    if pos as u32 > inode.size {
        inode.size = pos as u32;
    }
    Ok(())
}

/// Free every data block (and the indirect block) an inode references.
fn free_data(sb: &Superblock, inode: &Inode) -> Result<(), FsError> {
    for &p in &inode.direct {
        if p != 0 {
            free_block(sb, p)?;
        }
    }
    if inode.indirect != 0 {
        let mut ib = [0u8; BLOCK_SIZE];
        read_block(inode.indirect, &mut ib)?;
        for i in 0..PTRS_PER_BLOCK as usize {
            let p = get_u32(&ib, i * 4);
            if p != 0 {
                free_block(sb, p)?;
            }
        }
        free_block(sb, inode.indirect)?;
    }
    Ok(())
}

// --- directories (a directory's data is an array of 32-byte entries) ---
//   [inode: u32][name_len: u8][name: 27 bytes]   name_len == 0 marks a free slot.

const DIRENT_SIZE: usize = 32;

/// Load a directory's whole entry table.
fn read_dir_data(sb: &Superblock, dir: &Inode) -> Result<alloc::vec::Vec<u8>, FsError> {
    let mut data = alloc::vec![0u8; dir.size as usize];
    read_data(sb, dir, 0, &mut data)?;
    Ok(data)
}

fn dir_lookup(sb: &Superblock, dir: &Inode, name: &str) -> Result<Option<u32>, FsError> {
    let data = read_dir_data(sb, dir)?;
    for ent in data.as_chunks::<DIRENT_SIZE>().0 {
        let nl = ent[4] as usize;
        if nl > 0 && nl <= 27 && &ent[5..5 + nl] == name.as_bytes() {
            return Ok(Some(get_u32(ent, 0)));
        }
    }
    Ok(None)
}

/// Add `name -> ino` to `dir`, reusing a free slot or appending. Updates `dir` (size/blocks).
fn dir_add(sb: &Superblock, dir: &mut Inode, name: &str, ino: u32) -> Result<(), FsError> {
    if name.is_empty() || name.len() > 27 {
        return Err(FsError::InvalidPath);
    }
    let mut ent = [0u8; DIRENT_SIZE];
    put_u32(&mut ent, 0, ino);
    ent[4] = name.len() as u8;
    ent[5..5 + name.len()].copy_from_slice(name.as_bytes());

    let data = read_dir_data(sb, dir)?;
    let offset = data
        .as_chunks::<DIRENT_SIZE>()
        .0
        .iter()
        .position(|e| e[4] == 0)
        .map(|i| i * DIRENT_SIZE)
        .unwrap_or(dir.size as usize);
    write_data(sb, dir, offset, &ent)
}

/// Remove `name` from `dir` (mark its slot free). Returns whether it was found.
fn dir_remove(sb: &Superblock, dir: &mut Inode, name: &str) -> Result<bool, FsError> {
    let data = read_dir_data(sb, dir)?;
    for (i, ent) in data.as_chunks::<DIRENT_SIZE>().0.iter().enumerate() {
        let nl = ent[4] as usize;
        if nl > 0 && nl <= 27 && &ent[5..5 + nl] == name.as_bytes() {
            let mut cleared = [0u8; DIRENT_SIZE];
            cleared.copy_from_slice(ent);
            cleared[4] = 0;
            write_data(sb, dir, i * DIRENT_SIZE, &cleared)?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `dir` has no live entries.
fn dir_is_empty(sb: &Superblock, dir: &Inode) -> Result<bool, FsError> {
    let data = read_dir_data(sb, dir)?;
    Ok(data.as_chunks::<DIRENT_SIZE>().0.iter().all(|e| e[4] == 0))
}

// --- path resolution + the public API ---

/// Split `path` into `(parent, name)`, or `None` for the root / a trailing-slash-only path.
fn split_parent(path: &str) -> Option<(&str, &str)> {
    let trimmed = path.trim_end_matches('/');
    let idx = trimmed.rfind('/')?;
    let name = &trimmed[idx + 1..];
    if name.is_empty() {
        return None;
    }
    Some((if idx == 0 { "/" } else { &trimmed[..idx] }, name))
}

/// Resolve an absolute path to its inode number.
fn resolve(sb: &Superblock, path: &str) -> Result<u32, FsError> {
    let mut ino = sb.root_inode;
    for comp in path.split('/').filter(|c| !c.is_empty()) {
        let inode = read_inode(sb, ino)?;
        if inode.kind != KIND_DIR {
            return Err(FsError::NotADirectory);
        }
        ino = dir_lookup(sb, &inode, comp)?.ok_or(FsError::NotFound)?;
    }
    Ok(ino)
}

/// Create a new inode of `kind` named `name` under directory inode `parent_ino`.
fn create_entry(sb: &Superblock, parent_ino: u32, name: &str, kind: u32) -> Result<u32, FsError> {
    let mut parent = read_inode(sb, parent_ino)?;
    if parent.kind != KIND_DIR {
        return Err(FsError::NotADirectory);
    }
    if dir_lookup(sb, &parent, name)?.is_some() {
        return Err(FsError::AlreadyExists);
    }
    let ino = alloc_inode(sb)?;
    write_inode(sb, ino, &Inode::empty(kind))?;
    dir_add(sb, &mut parent, name, ino)?;
    write_inode(sb, parent_ino, &parent)?;
    Ok(ino)
}

/// Create a directory at `path` (its parent must already exist).
pub fn mkdir(path: &str) -> Result<(), FsError> {
    with_fs(|sb| {
        let (parent, name) = split_parent(path).ok_or(FsError::InvalidPath)?;
        let parent_ino = resolve(sb, parent)?;
        create_entry(sb, parent_ino, name, KIND_DIR)?;
        Ok(())
    })
}

/// Write (create or overwrite) the file at `path`.
pub fn write(path: &str, data: &[u8]) -> Result<(), FsError> {
    if data.len() > MAX_FILE_BLOCKS as usize * BLOCK_SIZE {
        return Err(FsError::NoSpace);
    }
    with_fs(|sb| {
        let (parent, name) = split_parent(path).ok_or(FsError::InvalidPath)?;
        let parent_ino = resolve(sb, parent)?;
        let parent = read_inode(sb, parent_ino)?;
        let ino = match dir_lookup(sb, &parent, name)? {
            Some(ino) => {
                // Overwrite: free the old contents first.
                let old = read_inode(sb, ino)?;
                if old.kind != KIND_FILE {
                    return Err(FsError::NotADirectory);
                }
                free_data(sb, &old)?;
                write_inode(sb, ino, &Inode::empty(KIND_FILE))?;
                ino
            }
            None => create_entry(sb, parent_ino, name, KIND_FILE)?,
        };
        let mut inode = read_inode(sb, ino)?;
        write_data(sb, &mut inode, 0, data)?;
        write_inode(sb, ino, &inode)?;
        Ok(())
    })
}

/// Read the whole file at `path`.
pub fn read(path: &str) -> Result<alloc::vec::Vec<u8>, FsError> {
    with_fs(|sb| {
        let inode = read_inode(sb, resolve(sb, path)?)?;
        if inode.kind != KIND_FILE {
            return Err(FsError::NotADirectory);
        }
        let mut data = alloc::vec![0u8; inode.size as usize];
        read_data(sb, &inode, 0, &mut data)?;
        Ok(data)
    })
}

/// Metadata for the object at `path`: its kind and size in bytes.
pub fn stat(path: &str) -> Result<(Kind, usize), FsError> {
    with_fs(|sb| {
        let inode = read_inode(sb, resolve(sb, path)?)?;
        let kind = if inode.kind == KIND_DIR {
            Kind::Dir
        } else {
            Kind::File
        };
        Ok((kind, inode.size as usize))
    })
}

/// Whether anything exists at `path`.
pub fn exists(path: &str) -> bool {
    with_fs(|sb| resolve(sb, path).map(|_| ())).is_ok()
}

/// List directory `path` as `(name, kind)` pairs.
pub fn readdir(path: &str) -> Result<alloc::vec::Vec<(alloc::string::String, Kind)>, FsError> {
    with_fs(|sb| {
        let dir = read_inode(sb, resolve(sb, path)?)?;
        if dir.kind != KIND_DIR {
            return Err(FsError::NotADirectory);
        }
        let data = read_dir_data(sb, &dir)?;
        let mut out = alloc::vec::Vec::new();
        for ent in data.as_chunks::<DIRENT_SIZE>().0 {
            let nl = ent[4] as usize;
            if nl == 0 || nl > 27 {
                continue;
            }
            let name = alloc::string::String::from_utf8_lossy(&ent[5..5 + nl]).into_owned();
            let child = read_inode(sb, get_u32(ent, 0))?;
            let kind = if child.kind == KIND_DIR {
                Kind::Dir
            } else {
                Kind::File
            };
            out.push((name, kind));
        }
        Ok(out)
    })
}

/// Remove the file or empty directory at `path`, freeing its inode and blocks.
pub fn unlink(path: &str) -> Result<(), FsError> {
    with_fs(|sb| {
        let (parent, name) = split_parent(path).ok_or(FsError::InvalidPath)?;
        let parent_ino = resolve(sb, parent)?;
        let mut parent = read_inode(sb, parent_ino)?;
        let ino = dir_lookup(sb, &parent, name)?.ok_or(FsError::NotFound)?;
        let inode = read_inode(sb, ino)?;
        if inode.kind == KIND_DIR && !dir_is_empty(sb, &inode)? {
            return Err(FsError::NotEmpty);
        }
        free_data(sb, &inode)?;
        free_inode(sb, ino)?;
        dir_remove(sb, &mut parent, name)?;
        write_inode(sb, parent_ino, &parent)?;
        Ok(())
    })
}
