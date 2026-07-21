//! AHCI (Advanced Host Controller Interface) driver — the modern SATA storage controller, in
//! contrast to the legacy port-I/O [`ata`](crate::ata) PIO driver. Where ATA moves each 16-bit
//! word through a CPU port, AHCI is a bus-mastering DMA engine: the CPU builds a command in a
//! shared memory structure, rings a doorbell register, and the controller transfers whole
//! sectors directly to/from RAM. This is how a real machine (and modern QEMU `q35`) talks to a
//! SATA disk.
//!
//! Bring-up follows the AHCI 1.3.1 specification:
//!   1. Find the controller on the PCI bus by class (mass-storage / SATA / AHCI programming
//!      interface), enable bus-mastering, and map its register window (BAR5, the *ABAR*).
//!   2. Put the HBA in AHCI mode (`GHC.AE`), scan `PI` for implemented ports, and pick the first
//!      port reporting a present, active SATA disk (`PxSSTS`/`PxSIG`).
//!   3. Give that port DMA memory for its **command list** (32 slots), its **received-FIS** area,
//!      and one **command table** (a command FIS + a physical-region-descriptor table), then
//!      start the port's command engine.
//!
//! A transfer builds a *Register Host-to-Device FIS* carrying `READ/WRITE DMA EXT` with a 48-bit
//! LBA, points a PRDT entry at a bounce buffer, sets the command-issue bit, and polls for
//! completion. We copy through a driver-owned DMA buffer so callers pass ordinary `&[u8; 512]`
//! slices exactly as they do to [`ata`], keeping the block-device interface uniform.

use crate::memory;
use crate::pci;
use core::sync::atomic::{fence, Ordering};
use spin::Mutex;

pub const SECTOR_SIZE: usize = 512;
/// Sectors per transfer this driver supports in one command (the DMA buffer is one 4 KiB page).
const MAX_SECTORS: u16 = (4096 / SECTOR_SIZE) as u16;

/// Virtual base the controller's ABAR register window is mapped to (distinct from the NIC's;
/// kernel-managed high-band device MMIO cluster, base 0xFFFF_D000_0000_0000).
const ABAR_VIRT: u64 = 0xFFFF_D000_0200_0000;

// --- Generic host-control registers (relative to ABAR). ---
const GHC: u64 = 0x04; // global host control
const PI: u64 = 0x0C; // ports implemented (bitmask)
const GHC_AE: u32 = 1 << 31; // AHCI enable

// --- Per-port registers (relative to the port's base at ABAR + 0x100 + port*0x80). ---
const PX_CLB: u64 = 0x00; // command-list base (low)
const PX_CLBU: u64 = 0x04; // command-list base (high)
const PX_FB: u64 = 0x08; // received-FIS base (low)
const PX_FBU: u64 = 0x0C; // received-FIS base (high)
const PX_IS: u64 = 0x10; // interrupt status
const PX_CMD: u64 = 0x18; // command and status
const PX_TFD: u64 = 0x20; // task-file data (ATA status/error)
const PX_SIG: u64 = 0x24; // signature
const PX_SSTS: u64 = 0x28; // SATA status (SStatus)
const PX_SERR: u64 = 0x30; // SATA error
const PX_CI: u64 = 0x38; // command issue (one bit per slot)

// PxCMD bits.
const CMD_ST: u32 = 1 << 0; // start (command engine)
const CMD_FRE: u32 = 1 << 4; // FIS-receive enable
const CMD_FR: u32 = 1 << 14; // FIS-receive running
const CMD_CR: u32 = 1 << 15; // command-list running

// PxTFD status bits (mirror ATA status).
const TFD_ERR: u32 = 1 << 0;
const TFD_DRQ: u32 = 1 << 3;
const TFD_BSY: u32 = 1 << 7;

// PxIS bits we care about.
const IS_TFES: u32 = 1 << 30; // task-file error

const SIG_SATA: u32 = 0x0000_0101; // signature of a plain SATA disk
const FIS_REG_H2D: u8 = 0x27;
const ATA_READ_DMA_EX: u8 = 0x25;
const ATA_WRITE_DMA_EX: u8 = 0x35;

/// A DMA-capable region: `virt` for the CPU, `phys` for the controller.
#[derive(Clone, Copy)]
struct Dma {
    virt: u64,
    phys: u64,
}

/// Allocate and zero one 4 KiB physical frame reachable through the physical-memory mapping.
fn alloc_dma() -> Option<Dma> {
    memory::with_global(|_mapper, fa, phys_offset| {
        use x86_64::structures::paging::FrameAllocator;
        let frame = fa.allocate_frame()?;
        let phys = frame.start_address().as_u64();
        let virt = phys_offset + phys;
        // SAFETY: freshly allocated frame, reachable via the physical-memory mapping.
        unsafe { core::ptr::write_bytes(virt as *mut u8, 0, 4096) };
        Some(Dma { virt, phys })
    })
    .flatten()
}

/// A brought-up SATA port on the AHCI controller.
struct Ahci {
    abar: u64,
    port: u32,
    cmd_list: Dma, // 32 command headers (1 KiB) + received-FIS (256 B) sharing one frame
    cmd_table: Dma,
    data: Dma, // bounce buffer for transfers
}

// SAFETY: the register window and DMA frames are stable kernel addresses; the global `Mutex`
// serializes every access to the single shared command slot.
unsafe impl Send for Ahci {}

impl Ahci {
    #[inline]
    fn port_base(&self) -> u64 {
        self.abar + 0x100 + self.port as u64 * 0x80
    }
    #[inline]
    fn pread(&self, reg: u64) -> u32 {
        // SAFETY: within the mapped ABAR window.
        unsafe { core::ptr::read_volatile((self.port_base() + reg) as *const u32) }
    }
    #[inline]
    fn pwrite(&self, reg: u64, val: u32) {
        // SAFETY: within the mapped ABAR window.
        unsafe { core::ptr::write_volatile((self.port_base() + reg) as *mut u32, val) }
    }

    /// Halt the port's command engine (so its base pointers may be reprogrammed), pointing to
    /// bounded waits so a wedged controller can never hang the kernel.
    fn stop(&self) -> Result<(), AhciError> {
        self.pwrite(PX_CMD, self.pread(PX_CMD) & !(CMD_ST | CMD_FRE));
        for _ in 0..2_000_000u64 {
            if self.pread(PX_CMD) & (CMD_FR | CMD_CR) == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(AhciError)
    }

    /// Program the DMA base pointers, clear latched errors, and (re)start the command engine.
    fn start(&self) -> Result<(), AhciError> {
        self.stop()?;
        self.pwrite(PX_CLB, self.cmd_list.phys as u32);
        self.pwrite(PX_CLBU, (self.cmd_list.phys >> 32) as u32);
        // The received-FIS area sits 1 KiB into the command-list frame (256-byte aligned).
        let fis_phys = self.cmd_list.phys + 0x400;
        self.pwrite(PX_FB, fis_phys as u32);
        self.pwrite(PX_FBU, (fis_phys >> 32) as u32);
        self.pwrite(PX_SERR, !0); // clear latched SATA errors (write-1-to-clear)
        self.pwrite(PX_IS, !0);
        // Wait for the command list to be idle, then enable FIS receive and start.
        for _ in 0..2_000_000u64 {
            if self.pread(PX_CMD) & CMD_CR == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        self.pwrite(PX_CMD, self.pread(PX_CMD) | CMD_FRE);
        self.pwrite(PX_CMD, self.pread(PX_CMD) | CMD_ST);
        Ok(())
    }

    /// Run one `sectors`-long read or write between the disk at `lba` and the DMA bounce buffer.
    /// Uses command slot 0 and polls to completion.
    fn transfer(&self, write: bool, lba: u64, sectors: u16) -> Result<(), AhciError> {
        debug_assert!((1..=MAX_SECTORS).contains(&sectors));
        // Wait for the port to be idle before touching the command structures.
        self.wait_ready()?;
        self.pwrite(PX_IS, !0);

        // Command header, slot 0: 8 dwords at the start of the command list.
        // SAFETY: cmd_list is a live DMA frame with room for 32 headers.
        let hdr = self.cmd_list.virt as *mut u32;
        let cfl = 5u32; // Register H2D FIS is 20 bytes = 5 dwords
        let mut dw0 = cfl | (1 << 16); // PRDTL = 1 (one PRD entry), in bits 16..32
        if write {
            dw0 |= 1 << 6; // W: this is a device-write (memory → disk)
        }
        // SAFETY: writing the 8-dword header of slot 0 within the frame.
        unsafe {
            hdr.write_volatile(dw0);
            hdr.add(1).write_volatile(0); // PRDBC: bytes transferred (cleared)
            hdr.add(2).write_volatile(self.cmd_table.phys as u32); // CTBA
            hdr.add(3)
                .write_volatile((self.cmd_table.phys >> 32) as u32); // CTBAU
        }

        // Command table: a Register H2D FIS carrying READ/WRITE DMA EXT with a 48-bit LBA.
        // SAFETY: cmd_table is a live DMA frame; we write its first 64 bytes (CFIS) then the PRDT.
        let fis = self.cmd_table.virt as *mut u8;
        unsafe {
            core::ptr::write_bytes(fis, 0, 0x80); // clear CFIS + ACMD + reserved
            fis.add(0).write_volatile(FIS_REG_H2D);
            fis.add(1).write_volatile(1 << 7); // C: this FIS carries a command
            fis.add(2).write_volatile(if write {
                ATA_WRITE_DMA_EX
            } else {
                ATA_READ_DMA_EX
            });
            fis.add(4).write_volatile(lba as u8); // LBA 0..8
            fis.add(5).write_volatile((lba >> 8) as u8); // LBA 8..16
            fis.add(6).write_volatile((lba >> 16) as u8); // LBA 16..24
            fis.add(7).write_volatile(0x40); // device: LBA mode
            fis.add(8).write_volatile((lba >> 24) as u8); // LBA 24..32
            fis.add(9).write_volatile((lba >> 32) as u8); // LBA 32..40
            fis.add(10).write_volatile((lba >> 40) as u8); // LBA 40..48
            fis.add(12).write_volatile(sectors as u8); // sector count low
            fis.add(13).write_volatile((sectors >> 8) as u8); // sector count high
        }

        // PRDT entry 0, at command-table offset 0x80: point the controller at the bounce buffer.
        let bytes = sectors as u32 * SECTOR_SIZE as u32;
        // SAFETY: the PRDT begins 0x80 into the command-table frame; we write its 4 dwords.
        let prdt = (self.cmd_table.virt + 0x80) as *mut u32;
        unsafe {
            prdt.write_volatile(self.data.phys as u32); // DBA
            prdt.add(1).write_volatile((self.data.phys >> 32) as u32); // DBAU
            prdt.add(2).write_volatile(0); // reserved
            prdt.add(3).write_volatile(bytes - 1); // DBC (byte count − 1); I-bit clear (we poll)
        }

        // Publish all of the above before ringing the doorbell.
        fence(Ordering::SeqCst);
        self.pwrite(PX_CI, 1); // issue slot 0

        // Poll until the controller clears the command-issue bit, watching for a task-file error.
        for _ in 0..20_000_000u64 {
            if self.pread(PX_CI) & 1 == 0 {
                if self.pread(PX_TFD) & TFD_ERR != 0 || self.pread(PX_IS) & IS_TFES != 0 {
                    return Err(AhciError);
                }
                fence(Ordering::SeqCst); // order the DMA'd data before the caller reads it
                return Ok(());
            }
            if self.pread(PX_IS) & IS_TFES != 0 {
                return Err(AhciError);
            }
            core::hint::spin_loop();
        }
        Err(AhciError)
    }

    /// Spin until the task file is neither busy nor requesting data, bounded.
    fn wait_ready(&self) -> Result<(), AhciError> {
        for _ in 0..20_000_000u64 {
            if self.pread(PX_TFD) & (TFD_BSY | TFD_DRQ) == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(AhciError)
    }
}

/// A SATA operation failed (no disk, controller error, or a timeout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AhciError;

static AHCI: Mutex<Option<Ahci>> = Mutex::new(None);

/// Whether a usable SATA disk was found and brought up.
pub fn present() -> bool {
    AHCI.lock().is_some()
}

/// Discover the AHCI controller on the PCI bus, bring up the first attached SATA disk, and make it
/// available to [`read_sector`]/[`write_sector`]. Returns whether a disk was found. Idempotent-ish:
/// re-running rebuilds the port. Requires [`memory::install_global`] to have run (it allocates DMA).
pub fn init() -> bool {
    let dev = match pci::enumerate()
        .into_iter()
        .find(|d| d.class == 0x01 && d.subclass == 0x06 && d.prog_if == 0x01)
    {
        Some(d) => d,
        None => return false,
    };
    dev.enable_bus_master();

    // BAR5 is the ABAR — a 32-bit memory BAR. Map two pages: the register file spans the generic
    // control block plus up to 32 × 0x80-byte port blocks (~0x1100 bytes).
    let abar_phys = (dev.bar(5) & 0xFFFF_FFF0) as u64;
    let mapped = memory::with_global(|mapper, fa, _off| {
        for i in 0..2u64 {
            memory::map_mmio(mapper, fa, abar_phys + i * 0x1000, ABAR_VIRT + i * 0x1000);
        }
    });
    if mapped.is_none() {
        return false; // global memory manager not installed yet
    }

    // Enable AHCI mode so the port registers are valid.
    // SAFETY: ABAR_VIRT now maps the controller's register window.
    let ghc = unsafe { core::ptr::read_volatile((ABAR_VIRT + GHC) as *const u32) };
    unsafe { core::ptr::write_volatile((ABAR_VIRT + GHC) as *mut u32, ghc | GHC_AE) };
    let pi = unsafe { core::ptr::read_volatile((ABAR_VIRT + PI) as *const u32) };

    // Find the first implemented port with a present, active SATA disk.
    for port in 0..32u32 {
        if pi & (1 << port) == 0 {
            continue;
        }
        let base = ABAR_VIRT + 0x100 + port as u64 * 0x80;
        // SAFETY: `base` is within the mapped ABAR window.
        let ssts = unsafe { core::ptr::read_volatile((base + PX_SSTS) as *const u32) };
        let det = ssts & 0xF; // device detection: 3 = present + PHY communication
        let ipm = (ssts >> 8) & 0xF; // interface power management: 1 = active
        if det != 3 || ipm != 1 {
            continue;
        }
        let sig = unsafe { core::ptr::read_volatile((base + PX_SIG) as *const u32) };
        if sig != SIG_SATA {
            continue; // ATAPI / port multiplier / other — not a plain disk
        }

        let (Some(cmd_list), Some(cmd_table), Some(data)) = (alloc_dma(), alloc_dma(), alloc_dma())
        else {
            return false; // out of DMA frames
        };
        let ahci = Ahci {
            abar: ABAR_VIRT,
            port,
            cmd_list,
            cmd_table,
            data,
        };
        if ahci.start().is_err() {
            return false;
        }
        *AHCI.lock() = Some(ahci);
        return true;
    }
    false
}

/// Read one 512-byte sector at `lba` from the SATA disk into `buf`.
pub fn read_sector(lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), AhciError> {
    let guard = AHCI.lock();
    let a = guard.as_ref().ok_or(AhciError)?;
    a.transfer(false, lba, 1)?;
    // SAFETY: the DMA buffer holds a full sector after a successful read.
    unsafe {
        core::ptr::copy_nonoverlapping(a.data.virt as *const u8, buf.as_mut_ptr(), SECTOR_SIZE)
    };
    Ok(())
}

/// Write one 512-byte sector `buf` to `lba` on the SATA disk.
pub fn write_sector(lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), AhciError> {
    let guard = AHCI.lock();
    let a = guard.as_ref().ok_or(AhciError)?;
    // SAFETY: staging the caller's sector into the DMA buffer before issuing the write.
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), a.data.virt as *mut u8, SECTOR_SIZE) };
    a.transfer(true, lba, 1)
}
