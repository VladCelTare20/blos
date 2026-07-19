//! **A real on-disk filesystem** (as opposed to the snapshot-based [`crate::blockfs`]): inodes,
//! block/inode bitmaps, directories, and a **write-ahead journal** for crash-consistency, laid out
//! on a dedicated ATA disk (id 2). This is durable, growable storage — files and directories live
//! in allocated blocks and survive a remount without re-serializing the whole tree.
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
//!
//! **Crash-consistency.** Every mutating operation runs inside a [`Tx`] — an in-memory overlay of
//! the blocks it changes (so it reads its own writes) — and is committed atomically: the changed
//! blocks are written to the journal followed by a commit record, and only then applied to their
//! real homes. A crash after the commit record is durable is *replayed* on the next [`mount`]; a
//! crash before it is discarded. So a power failure mid-operation leaves the filesystem in either
//! its old or its new state, never a torn one.

use crate::ata::{self, SECTOR_SIZE};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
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
    /// The disk (or inode table, or journal) is out of space.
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

// --- raw block device ---

/// Read filesystem block `block` into `buf`.
fn read_block(block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), FsError> {
    for i in 0..SECTORS_PER_BLOCK {
        let mut sec = [0u8; SECTOR_SIZE];
        ata::read_sector(DISK, block * SECTORS_PER_BLOCK + i, &mut sec)?;
        buf[i as usize * SECTOR_SIZE..(i as usize + 1) * SECTOR_SIZE].copy_from_slice(&sec);
    }
    Ok(())
}

/// Write `buf` to filesystem block `block`.
fn write_block(block: u32, buf: &[u8; BLOCK_SIZE]) -> Result<(), FsError> {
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

// --- transaction + write-ahead journal ---

const J_MAGIC: u32 = 0x4A4F_5552; // "JOUR" — journal descriptor
const J_COMMIT: u32 = 0x434F_4D4D; // "COMM" — commit record
/// Monotonic transaction sequence for this boot; pairs a descriptor with its commit record.
static SEQ: AtomicU32 = AtomicU32::new(1);

/// Where [`Tx::commit`] should stop, for testing the crash-recovery path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPoint {
    /// Commit fully (the normal path).
    None,
    /// Stop after writing the journal descriptor + data, before the commit record (an uncommitted
    /// transaction — must be *discarded* on the next mount).
    BeforeCommitRecord,
    /// Stop after the commit record, before applying the changes (a committed transaction — must be
    /// *replayed* on the next mount).
    AfterCommitRecord,
}

static CRASH: Mutex<CrashPoint> = Mutex::new(CrashPoint::None);

/// Inject a crash point into the next commit (tests only).
pub fn set_crash_point(p: CrashPoint) {
    *CRASH.lock() = p;
}

/// A filesystem transaction: an in-memory overlay of the blocks an operation changes. Reads consult
/// the overlay first (read-your-writes), and [`commit`](Tx::commit) flushes it to disk atomically
/// through the journal. Boxed blocks keep the (potentially large) overlay off the stack.
struct Tx {
    writes: BTreeMap<u32, Box<[u8; BLOCK_SIZE]>>,
}

impl Tx {
    fn new() -> Tx {
        Tx {
            writes: BTreeMap::new(),
        }
    }

    /// The current contents of `block`: the pending write if any, else what's on disk.
    fn read(&self, block: u32) -> Result<Box<[u8; BLOCK_SIZE]>, FsError> {
        if let Some(b) = self.writes.get(&block) {
            return Ok(b.clone());
        }
        let mut buf = Box::new([0u8; BLOCK_SIZE]);
        read_block(block, &mut buf)?;
        Ok(buf)
    }

    /// Stage a write to `block` (applied to disk only at [`commit`](Tx::commit)).
    fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) {
        self.writes.insert(block, Box::new(*data));
    }

    /// Commit atomically via the journal: stage the changed blocks + a commit record in the log,
    /// then apply them to their real homes and invalidate the log.
    fn commit(&self, sb: &Superblock) -> Result<(), FsError> {
        let count = self.writes.len();
        if count == 0 {
            return Ok(());
        }
        if count as u32 > sb.journal_blocks - 2 {
            return Err(FsError::NoSpace); // one atomic operation must fit the journal
        }
        let crash = *CRASH.lock();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);

        // 1. Write the changed blocks into the journal, and build the descriptor listing their real
        //    target block numbers (in the same order).
        let mut desc = [0u8; BLOCK_SIZE];
        put_u32(&mut desc, 0, J_MAGIC);
        put_u32(&mut desc, 4, seq);
        put_u32(&mut desc, 8, count as u32);
        for (i, (&target, data)) in self.writes.iter().enumerate() {
            put_u32(&mut desc, 12 + i * 4, target);
            write_block(sb.journal_start + 1 + i as u32, data)?;
        }
        write_block(sb.journal_start, &desc)?;
        if crash == CrashPoint::BeforeCommitRecord {
            return Ok(()); // simulated power failure: no commit record → discarded on mount
        }

        // 2. The commit record makes the transaction durable.
        let mut commit = [0u8; BLOCK_SIZE];
        put_u32(&mut commit, 0, J_COMMIT);
        put_u32(&mut commit, 4, seq);
        write_block(sb.journal_start + 1 + count as u32, &commit)?;
        if crash == CrashPoint::AfterCommitRecord {
            return Ok(()); // simulated power failure: committed but not applied → replayed on mount
        }

        // 3. Check-point: apply the changes to their real homes, then invalidate the log.
        for (&target, data) in self.writes.iter() {
            write_block(target, data)?;
        }
        invalidate_journal(sb, count as u32)
    }
}

/// Clear the journal descriptor + commit record so nothing is replayed. (Zeroing the commit record
/// too means a stale one can never be mistaken for a later transaction's.)
fn invalidate_journal(sb: &Superblock, count: u32) -> Result<(), FsError> {
    write_block(sb.journal_start, &[0u8; BLOCK_SIZE])?;
    write_block(sb.journal_start + 1 + count, &[0u8; BLOCK_SIZE])
}

/// Replay a committed-but-unapplied transaction, or discard an uncommitted one. Run at mount time.
fn journal_recover(sb: &Superblock) -> Result<(), FsError> {
    let mut desc = [0u8; BLOCK_SIZE];
    read_block(sb.journal_start, &mut desc)?;
    if get_u32(&desc, 0) != J_MAGIC {
        return Ok(()); // no pending transaction
    }
    let seq = get_u32(&desc, 4);
    let count = get_u32(&desc, 8);
    if count > sb.journal_blocks - 2 {
        return invalidate_journal(sb, 0); // corrupt descriptor
    }
    // A matching commit record means the transaction was durable → replay it; otherwise discard.
    let mut commit = [0u8; BLOCK_SIZE];
    read_block(sb.journal_start + 1 + count, &mut commit)?;
    if get_u32(&commit, 0) == J_COMMIT && get_u32(&commit, 4) == seq {
        for i in 0..count {
            let target = get_u32(&desc, 12 + i as usize * 4);
            let mut data = [0u8; BLOCK_SIZE];
            read_block(sb.journal_start + 1 + i, &mut data)?;
            write_block(target, &data)?;
        }
    }
    invalidate_journal(sb, count)
}

// --- superblock ---

const SB_MAGIC: u32 = 0x4246_5331; // "BFS1"
const INODE_SIZE: usize = 128;
const INODES_PER_BLOCK: u32 = (BLOCK_SIZE / INODE_SIZE) as u32; // 32
const INODE_COUNT: u32 = 1024;
/// 256 blocks (1 MiB) of journal, bounding a single atomic operation to ~254 changed blocks.
const JOURNAL_BLOCKS: u32 = 256;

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
/// operation runs under this lock with interrupts masked, serializing access to the single ATA
/// controller — the same discipline as [`crate::blockfs`].
static MOUNT: Mutex<Option<Superblock>> = Mutex::new(None);

/// Run `f` with the filesystem locked (interrupts off) and its superblock.
fn with_fs<R>(f: impl FnOnce(&Superblock) -> Result<R, FsError>) -> Result<R, FsError> {
    without_interrupts(|| {
        let guard = MOUNT.lock();
        let sb = guard.as_ref().ok_or(FsError::NotFormatted)?;
        f(sb)
    })
}

// --- bitmap allocation (all through the transaction) ---

/// Set the first clear bit below `max` in the bitmap at `bitmap_block`, returning its index.
fn alloc_bit(tx: &mut Tx, bitmap_block: u32, max: u32) -> Result<Option<u32>, FsError> {
    let mut b = tx.read(bitmap_block)?;
    for i in 0..max as usize {
        if b[i / 8] & (1 << (i % 8)) == 0 {
            b[i / 8] |= 1 << (i % 8);
            tx.write(bitmap_block, &b);
            return Ok(Some(i as u32));
        }
    }
    Ok(None)
}

fn free_bit(tx: &mut Tx, bitmap_block: u32, index: u32) -> Result<(), FsError> {
    let mut b = tx.read(bitmap_block)?;
    b[index as usize / 8] &= !(1 << (index % 8));
    tx.write(bitmap_block, &b);
    Ok(())
}

/// Allocate a zeroed data block, returning its absolute block number.
fn alloc_block(tx: &mut Tx, sb: &Superblock) -> Result<u32, FsError> {
    let idx = alloc_bit(tx, sb.data_bitmap, sb.data_blocks)?.ok_or(FsError::NoSpace)?;
    let block = sb.data_start + idx;
    tx.write(block, &[0u8; BLOCK_SIZE]); // hand out a clean block
    Ok(block)
}

fn free_block(tx: &mut Tx, sb: &Superblock, block: u32) -> Result<(), FsError> {
    free_bit(tx, sb.data_bitmap, block - sb.data_start)
}

fn alloc_inode(tx: &mut Tx, sb: &Superblock) -> Result<u32, FsError> {
    alloc_bit(tx, sb.inode_bitmap, sb.inode_count)?.ok_or(FsError::NoSpace)
}

fn free_inode(tx: &mut Tx, sb: &Superblock, ino: u32) -> Result<(), FsError> {
    free_bit(tx, sb.inode_bitmap, ino)
}

/// Format disk id 2 as a fresh, empty filesystem (an empty root directory) and mount it. Returns
/// the number of data blocks available. Writes directly (not journaled): a format is a clean slate.
pub fn format() -> Result<u32, FsError> {
    without_interrupts(|| {
        // The QEMU image is a known 8 MiB (2048 blocks).
        let total_blocks = 2048;
        let sb = Superblock::layout(total_blocks);
        // Invalidate any old journal, then zero the metadata region and write the superblock.
        write_block(sb.journal_start, &[0u8; BLOCK_SIZE])?;
        for blk in sb.inode_bitmap..sb.data_start {
            write_block(blk, &[0u8; BLOCK_SIZE])?;
        }
        sb.write()?;
        // Mark inode 0 (the root) used and write it as an empty directory.
        let mut ibm = [0u8; BLOCK_SIZE];
        read_block(sb.inode_bitmap, &mut ibm)?;
        ibm[0] |= 1;
        write_block(sb.inode_bitmap, &ibm)?;
        let mut it = [0u8; BLOCK_SIZE];
        Inode::new_dir().encode(&mut it[0..INODE_SIZE]);
        write_block(sb.inode_table, &it)?;
        *MOUNT.lock() = Some(sb);
        Ok(sb.data_blocks)
    })
}

/// Mount the on-disk filesystem: validate its superblock and recover any interrupted transaction
/// from the journal. Returns `NotFormatted` if the disk holds no valid filesystem.
pub fn mount() -> Result<(), FsError> {
    without_interrupts(|| {
        let sb = Superblock::load()?;
        journal_recover(&sb)?;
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

fn read_inode(tx: &Tx, sb: &Superblock, ino: u32) -> Result<Inode, FsError> {
    let blk = sb.inode_table + ino / INODES_PER_BLOCK;
    let off = (ino % INODES_PER_BLOCK) as usize * INODE_SIZE;
    let b = tx.read(blk)?;
    Ok(Inode::from_bytes(&b[off..off + INODE_SIZE]))
}

fn write_inode(tx: &mut Tx, sb: &Superblock, ino: u32, inode: &Inode) -> Result<(), FsError> {
    let blk = sb.inode_table + ino / INODES_PER_BLOCK;
    let off = (ino % INODES_PER_BLOCK) as usize * INODE_SIZE;
    let mut b = tx.read(blk)?; // read-modify-write: preserve the other 31 inodes in the block
    inode.encode(&mut b[off..off + INODE_SIZE]);
    tx.write(blk, &b);
    Ok(())
}

/// Map a file's logical block index to its physical block, allocating the block (and the indirect
/// block, if needed) when `alloc` is set — updating `inode`'s block map. Returns `None` for a hole
/// (only when `!alloc`) or a logical index beyond the maximum file size.
fn bmap(
    tx: &mut Tx,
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
            p = alloc_block(tx, sb)?;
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
        inode.indirect = alloc_block(tx, sb)?;
        inode.blocks += 1;
    }
    let mut ib = tx.read(inode.indirect)?;
    let mut p = get_u32(&ib[..], idx as usize * 4);
    if p == 0 {
        if !alloc {
            return Ok(None);
        }
        p = alloc_block(tx, sb)?;
        put_u32(&mut ib[..], idx as usize * 4, p);
        tx.write(inode.indirect, &ib);
        inode.blocks += 1;
    }
    Ok(Some(p))
}

/// Read up to `out.len()` bytes from `inode` at `offset`; returns the number read (bounded by the
/// file size).
fn read_data(
    tx: &mut Tx,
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
        let mut probe = *inode; // bmap needs &mut; with alloc=false nothing changes
        if let Some(phys) = bmap(tx, sb, &mut probe, lblk, false)? {
            let blk = tx.read(phys)?;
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
    tx: &mut Tx,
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
        let phys = bmap(tx, sb, inode, lblk, true)?.ok_or(FsError::NoSpace)?;
        let mut blk = if boff != 0 || n != BLOCK_SIZE {
            tx.read(phys)? // partial block: preserve the bytes we don't overwrite
        } else {
            Box::new([0u8; BLOCK_SIZE])
        };
        blk[boff..boff + n].copy_from_slice(&data[done..done + n]);
        tx.write(phys, &blk);
        pos += n;
        done += n;
    }
    if pos as u32 > inode.size {
        inode.size = pos as u32;
    }
    Ok(())
}

/// Free every data block (and the indirect block) an inode references.
fn free_data(tx: &mut Tx, sb: &Superblock, inode: &Inode) -> Result<(), FsError> {
    for &p in &inode.direct {
        if p != 0 {
            free_block(tx, sb, p)?;
        }
    }
    if inode.indirect != 0 {
        let ib = tx.read(inode.indirect)?;
        for i in 0..PTRS_PER_BLOCK as usize {
            let p = get_u32(&ib[..], i * 4);
            if p != 0 {
                free_block(tx, sb, p)?;
            }
        }
        free_block(tx, sb, inode.indirect)?;
    }
    Ok(())
}

// --- directories (a directory's data is an array of 32-byte entries) ---
//   [inode: u32][name_len: u8][name: 27 bytes]   name_len == 0 marks a free slot.

const DIRENT_SIZE: usize = 32;

fn read_dir_data(tx: &mut Tx, sb: &Superblock, dir: &Inode) -> Result<Vec<u8>, FsError> {
    let mut data = alloc::vec![0u8; dir.size as usize];
    read_data(tx, sb, dir, 0, &mut data)?;
    Ok(data)
}

fn dir_lookup(
    tx: &mut Tx,
    sb: &Superblock,
    dir: &Inode,
    name: &str,
) -> Result<Option<u32>, FsError> {
    let data = read_dir_data(tx, sb, dir)?;
    for ent in data.as_chunks::<DIRENT_SIZE>().0 {
        let nl = ent[4] as usize;
        if nl > 0 && nl <= 27 && &ent[5..5 + nl] == name.as_bytes() {
            return Ok(Some(get_u32(ent, 0)));
        }
    }
    Ok(None)
}

/// Add `name -> ino` to `dir`, reusing a free slot or appending. Updates `dir` (size/blocks).
fn dir_add(
    tx: &mut Tx,
    sb: &Superblock,
    dir: &mut Inode,
    name: &str,
    ino: u32,
) -> Result<(), FsError> {
    if name.is_empty() || name.len() > 27 {
        return Err(FsError::InvalidPath);
    }
    let mut ent = [0u8; DIRENT_SIZE];
    put_u32(&mut ent, 0, ino);
    ent[4] = name.len() as u8;
    ent[5..5 + name.len()].copy_from_slice(name.as_bytes());

    let data = read_dir_data(tx, sb, dir)?;
    let offset = data
        .as_chunks::<DIRENT_SIZE>()
        .0
        .iter()
        .position(|e| e[4] == 0)
        .map(|i| i * DIRENT_SIZE)
        .unwrap_or(dir.size as usize);
    write_data(tx, sb, dir, offset, &ent)
}

/// Remove `name` from `dir` (mark its slot free). Returns whether it was found.
fn dir_remove(tx: &mut Tx, sb: &Superblock, dir: &mut Inode, name: &str) -> Result<bool, FsError> {
    let data = read_dir_data(tx, sb, dir)?;
    for (i, ent) in data.as_chunks::<DIRENT_SIZE>().0.iter().enumerate() {
        let nl = ent[4] as usize;
        if nl > 0 && nl <= 27 && &ent[5..5 + nl] == name.as_bytes() {
            let mut cleared = *ent;
            cleared[4] = 0;
            write_data(tx, sb, dir, i * DIRENT_SIZE, &cleared)?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `dir` has no live entries.
fn dir_is_empty(tx: &mut Tx, sb: &Superblock, dir: &Inode) -> Result<bool, FsError> {
    let data = read_dir_data(tx, sb, dir)?;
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
fn resolve(tx: &mut Tx, sb: &Superblock, path: &str) -> Result<u32, FsError> {
    let mut ino = sb.root_inode;
    for comp in path.split('/').filter(|c| !c.is_empty()) {
        let inode = read_inode(tx, sb, ino)?;
        if inode.kind != KIND_DIR {
            return Err(FsError::NotADirectory);
        }
        ino = dir_lookup(tx, sb, &inode, comp)?.ok_or(FsError::NotFound)?;
    }
    Ok(ino)
}

/// Create a new inode of `kind` named `name` under directory inode `parent_ino`.
fn create_entry(
    tx: &mut Tx,
    sb: &Superblock,
    parent_ino: u32,
    name: &str,
    kind: u32,
) -> Result<u32, FsError> {
    let mut parent = read_inode(tx, sb, parent_ino)?;
    if parent.kind != KIND_DIR {
        return Err(FsError::NotADirectory);
    }
    if dir_lookup(tx, sb, &parent, name)?.is_some() {
        return Err(FsError::AlreadyExists);
    }
    let ino = alloc_inode(tx, sb)?;
    write_inode(tx, sb, ino, &Inode::empty(kind))?;
    dir_add(tx, sb, &mut parent, name, ino)?;
    write_inode(tx, sb, parent_ino, &parent)?;
    Ok(ino)
}

/// Create a directory at `path` (its parent must already exist).
pub fn mkdir(path: &str) -> Result<(), FsError> {
    with_fs(|sb| {
        let (parent, name) = split_parent(path).ok_or(FsError::InvalidPath)?;
        let mut tx = Tx::new();
        let parent_ino = resolve(&mut tx, sb, parent)?;
        create_entry(&mut tx, sb, parent_ino, name, KIND_DIR)?;
        tx.commit(sb)
    })
}

/// Write (create or overwrite) the file at `path`.
pub fn write(path: &str, data: &[u8]) -> Result<(), FsError> {
    if data.len() > MAX_FILE_BLOCKS as usize * BLOCK_SIZE {
        return Err(FsError::NoSpace);
    }
    with_fs(|sb| {
        let (parent, name) = split_parent(path).ok_or(FsError::InvalidPath)?;
        let mut tx = Tx::new();
        let parent_ino = resolve(&mut tx, sb, parent)?;
        let parent = read_inode(&tx, sb, parent_ino)?;
        let ino = match dir_lookup(&mut tx, sb, &parent, name)? {
            Some(ino) => {
                let old = read_inode(&tx, sb, ino)?;
                if old.kind != KIND_FILE {
                    return Err(FsError::NotADirectory);
                }
                free_data(&mut tx, sb, &old)?; // overwrite: reclaim the old contents
                write_inode(&mut tx, sb, ino, &Inode::empty(KIND_FILE))?;
                ino
            }
            None => create_entry(&mut tx, sb, parent_ino, name, KIND_FILE)?,
        };
        let mut inode = read_inode(&tx, sb, ino)?;
        write_data(&mut tx, sb, &mut inode, 0, data)?;
        write_inode(&mut tx, sb, ino, &inode)?;
        tx.commit(sb)
    })
}

/// Read the whole file at `path`.
pub fn read(path: &str) -> Result<Vec<u8>, FsError> {
    with_fs(|sb| {
        let mut tx = Tx::new();
        let ino = resolve(&mut tx, sb, path)?;
        let inode = read_inode(&tx, sb, ino)?;
        if inode.kind != KIND_FILE {
            return Err(FsError::NotADirectory);
        }
        let mut data = alloc::vec![0u8; inode.size as usize];
        read_data(&mut tx, sb, &inode, 0, &mut data)?;
        Ok(data) // read-only: nothing to commit
    })
}

/// Metadata for the object at `path`: its kind and size in bytes.
pub fn stat(path: &str) -> Result<(Kind, usize), FsError> {
    with_fs(|sb| {
        let mut tx = Tx::new();
        let ino = resolve(&mut tx, sb, path)?;
        let inode = read_inode(&tx, sb, ino)?;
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
    with_fs(|sb| {
        let mut tx = Tx::new();
        resolve(&mut tx, sb, path).map(|_| ())
    })
    .is_ok()
}

/// List directory `path` as `(name, kind)` pairs.
pub fn readdir(path: &str) -> Result<Vec<(String, Kind)>, FsError> {
    with_fs(|sb| {
        let mut tx = Tx::new();
        let ino = resolve(&mut tx, sb, path)?;
        let dir = read_inode(&tx, sb, ino)?;
        if dir.kind != KIND_DIR {
            return Err(FsError::NotADirectory);
        }
        let data = read_dir_data(&mut tx, sb, &dir)?;
        let mut out = Vec::new();
        for ent in data.as_chunks::<DIRENT_SIZE>().0 {
            let nl = ent[4] as usize;
            if nl == 0 || nl > 27 {
                continue;
            }
            let name = String::from_utf8_lossy(&ent[5..5 + nl]).into_owned();
            let child = read_inode(&tx, sb, get_u32(ent, 0))?;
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
        let mut tx = Tx::new();
        let parent_ino = resolve(&mut tx, sb, parent)?;
        let mut parent = read_inode(&tx, sb, parent_ino)?;
        let ino = dir_lookup(&mut tx, sb, &parent, name)?.ok_or(FsError::NotFound)?;
        let inode = read_inode(&tx, sb, ino)?;
        if inode.kind == KIND_DIR && !dir_is_empty(&mut tx, sb, &inode)? {
            return Err(FsError::NotEmpty);
        }
        free_data(&mut tx, sb, &inode)?;
        free_inode(&mut tx, sb, ino)?;
        dir_remove(&mut tx, sb, &mut parent, name)?;
        write_inode(&mut tx, sb, parent_ino, &parent)?;
        tx.commit(sb)
    })
}
