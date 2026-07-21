//! Driver for the Intel 82540EM / e1000 gigabit NIC (PCI 8086:100e), the card QEMU exposes.
//!
//! Bring-up follows the datasheet: enable bus mastering, map the BAR0 register window, reset,
//! set the link up, read the MAC, then build receive and transmit descriptor rings in DMA
//! memory. [`transmit`] copies a frame into a TX buffer and hands the descriptor to the card;
//! [`receive`] polls the RX ring for a completed descriptor. DMA memory is allocated as whole
//! physical frames and reached through the kernel's physical-memory mapping, so the driver can
//! hand the card physical addresses while the CPU uses virtual ones.

use crate::memory;
use crate::pci::PciDevice;
use alloc::vec::Vec;
use x86_64::structures::paging::{FrameAllocator, OffsetPageTable, Size4KiB};

// Register offsets.
const CTRL: u32 = 0x0000;
const STATUS: u32 = 0x0008;
const ICR: u32 = 0x00C0;
const IMC: u32 = 0x00D8;
const RCTL: u32 = 0x0100;
const TCTL: u32 = 0x0400;
const TIPG: u32 = 0x0410;
const RDBAL: u32 = 0x2800;
const RDBAH: u32 = 0x2804;
const RDLEN: u32 = 0x2808;
const RDH: u32 = 0x2810;
const RDT: u32 = 0x2818;
const TDBAL: u32 = 0x3800;
const TDBAH: u32 = 0x3804;
const TDLEN: u32 = 0x3808;
const TDH: u32 = 0x3810;
const TDT: u32 = 0x3818;
const RAL0: u32 = 0x5400;
const RAH0: u32 = 0x5404;
const MTA: u32 = 0x5200;

// CTRL bits.
const CTRL_SLU: u32 = 1 << 6; // set link up
const CTRL_RST: u32 = 1 << 26; // device reset

// RCTL bits.
const RCTL_EN: u32 = 1 << 1; // receiver enable
const RCTL_BAM: u32 = 1 << 15; // broadcast accept
const RCTL_SECRC: u32 = 1 << 26; // strip the Ethernet CRC (BSIZE 00 ⇒ 2048-byte buffers)

// TCTL bits.
const TCTL_EN: u32 = 1 << 1; // transmit enable
const TCTL_PSP: u32 = 1 << 3; // pad short packets

// TX command bits.
const TX_EOP: u8 = 1 << 0; // end of packet
const TX_IFCS: u8 = 1 << 1; // insert FCS
const TX_RS: u8 = 1 << 3; // report status (sets DD when done)
const TX_STAT_DD: u8 = 1 << 0;

// RX status bits.
const RX_STAT_DD: u8 = 1 << 0; // descriptor done

const NUM_RX: usize = 32;
const NUM_TX: usize = 32;
const BUF_SIZE: usize = 2048;
/// Virtual base the NIC's BAR0 register window is mapped to (kernel-managed high-band
/// device MMIO cluster, base 0xFFFF_D000_0000_0000).
const MMIO_VIRT: u64 = 0xFFFF_D000_0100_0000;

/// Legacy receive descriptor (16 bytes).
#[repr(C)]
struct RxDesc {
    addr: u64,
    length: u16,
    checksum: u16,
    status: u8,
    errors: u8,
    special: u16,
}

/// Legacy transmit descriptor (16 bytes).
#[repr(C)]
struct TxDesc {
    addr: u64,
    length: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,
}

/// A DMA-capable 4 KiB region: `virt` for the CPU, `phys` for the device.
#[derive(Clone, Copy)]
struct Dma {
    virt: u64,
    phys: u64,
}

fn alloc_dma(fa: &mut impl FrameAllocator<Size4KiB>, phys_offset: u64) -> Dma {
    let frame = fa.allocate_frame().expect("out of frames for NIC DMA");
    let phys = frame.start_address().as_u64();
    let virt = phys_offset + phys;
    // SAFETY: the frame is freshly allocated and reachable via the physical-memory mapping.
    unsafe { core::ptr::write_bytes(virt as *mut u8, 0, 4096) };
    Dma { virt, phys }
}

/// The e1000 NIC.
pub struct E1000 {
    mmio: u64,
    mac: [u8; 6],
    rx_ring: Dma,
    tx_ring: Dma,
    rx_buf: [Dma; NUM_RX],
    tx_buf: [Dma; NUM_TX],
    rx_cur: usize,
    tx_cur: usize,
}

impl E1000 {
    #[inline]
    fn read(&self, reg: u32) -> u32 {
        // SAFETY: `reg` is within the mapped BAR0 window; MMIO reads are side-effecting but safe.
        unsafe { core::ptr::read_volatile((self.mmio + reg as u64) as *const u32) }
    }

    #[inline]
    fn write(&self, reg: u32, val: u32) {
        // SAFETY: `reg` is within the mapped BAR0 window.
        unsafe { core::ptr::write_volatile((self.mmio + reg as u64) as *mut u32, val) }
    }

    /// Initialize the card: map registers, reset, set link up, build the DMA rings.
    pub fn init(
        dev: &PciDevice,
        mapper: &mut OffsetPageTable,
        fa: &mut impl FrameAllocator<Size4KiB>,
        phys_offset: u64,
    ) -> E1000 {
        dev.enable_bus_master();

        // BAR0 is a memory BAR; mask the low flag bits (and fold in BAR1 if it is 64-bit).
        let bar0 = dev.bar(0);
        let mut base = (bar0 & 0xFFFF_FFF0) as u64;
        if (bar0 >> 1) & 0x3 == 0x2 {
            base |= (dev.bar(1) as u64) << 32;
        }
        // Map the 128 KiB register window.
        for i in 0..32u64 {
            memory::map_mmio(mapper, fa, base + i * 0x1000, MMIO_VIRT + i * 0x1000);
        }

        let mut nic = E1000 {
            mmio: MMIO_VIRT,
            mac: [0; 6],
            rx_ring: alloc_dma(fa, phys_offset),
            tx_ring: alloc_dma(fa, phys_offset),
            rx_buf: [Dma { virt: 0, phys: 0 }; NUM_RX],
            tx_buf: [Dma { virt: 0, phys: 0 }; NUM_TX],
            rx_cur: 0,
            tx_cur: 0,
        };

        // Reset and mask interrupts (we poll).
        nic.write(CTRL, nic.read(CTRL) | CTRL_RST);
        while nic.read(CTRL) & CTRL_RST != 0 {
            core::hint::spin_loop();
        }
        nic.write(IMC, 0xFFFF_FFFF);
        let _ = nic.read(ICR);
        nic.write(CTRL, nic.read(CTRL) | CTRL_SLU);

        // Read the MAC from the receive-address registers.
        let ral = nic.read(RAL0);
        let rah = nic.read(RAH0);
        nic.mac = [
            ral as u8,
            (ral >> 8) as u8,
            (ral >> 16) as u8,
            (ral >> 24) as u8,
            rah as u8,
            (rah >> 8) as u8,
        ];

        // Clear the multicast table.
        for i in 0..128u32 {
            nic.write(MTA + i * 4, 0);
        }

        nic.setup_rx(fa, phys_offset);
        nic.setup_tx(fa, phys_offset);
        nic
    }

    fn setup_rx(&mut self, fa: &mut impl FrameAllocator<Size4KiB>, phys_offset: u64) {
        for i in 0..NUM_RX {
            self.rx_buf[i] = alloc_dma(fa, phys_offset);
            // SAFETY: rx_ring is a live DMA frame with room for NUM_RX descriptors.
            let d = unsafe { &mut *(self.rx_ring.virt as *mut RxDesc).add(i) };
            d.addr = self.rx_buf[i].phys;
            d.status = 0;
        }
        self.write(RDBAL, self.rx_ring.phys as u32);
        self.write(RDBAH, (self.rx_ring.phys >> 32) as u32);
        self.write(RDLEN, (NUM_RX * 16) as u32);
        self.write(RDH, 0);
        self.write(RDT, (NUM_RX - 1) as u32);
        self.write(RCTL, RCTL_EN | RCTL_BAM | RCTL_SECRC);
    }

    fn setup_tx(&mut self, fa: &mut impl FrameAllocator<Size4KiB>, phys_offset: u64) {
        for i in 0..NUM_TX {
            self.tx_buf[i] = alloc_dma(fa, phys_offset);
            // SAFETY: tx_ring is a live DMA frame with room for NUM_TX descriptors.
            let d = unsafe { &mut *(self.tx_ring.virt as *mut TxDesc).add(i) };
            d.addr = self.tx_buf[i].phys;
            d.status = TX_STAT_DD; // mark free
        }
        self.write(TDBAL, self.tx_ring.phys as u32);
        self.write(TDBAH, (self.tx_ring.phys >> 32) as u32);
        self.write(TDLEN, (NUM_TX * 16) as u32);
        self.write(TDH, 0);
        self.write(TDT, 0);
        self.write(TIPG, 0x0060_200A); // IEEE 802.3 standard inter-packet gap
        self.write(TCTL, TCTL_EN | TCTL_PSP | (0x0F << 4) | (0x40 << 12));
    }

    /// This card's MAC address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Whether the physical link reports up (STATUS.LU).
    pub fn link_up(&self) -> bool {
        self.read(STATUS) & 0x2 != 0
    }

    /// Transmit one Ethernet frame, blocking until the card reports it sent.
    pub fn transmit(&mut self, frame: &[u8]) {
        let len = frame.len().min(BUF_SIZE);
        let i = self.tx_cur;
        // SAFETY: the buffer is a live DMA frame at least BUF_SIZE bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), self.tx_buf[i].virt as *mut u8, len)
        };
        // SAFETY: descriptor `i` is within the tx ring.
        let d = unsafe { &mut *(self.tx_ring.virt as *mut TxDesc).add(i) };
        d.addr = self.tx_buf[i].phys;
        d.length = len as u16;
        d.cmd = TX_EOP | TX_IFCS | TX_RS;
        d.status = 0;
        self.tx_cur = (i + 1) % NUM_TX;
        self.write(TDT, self.tx_cur as u32);
        // Wait for the descriptor-done bit.
        // SAFETY: same descriptor, read-only.
        while unsafe { core::ptr::read_volatile(&d.status) } & TX_STAT_DD == 0 {
            core::hint::spin_loop();
        }
    }

    /// Receive one frame if the card has delivered one, else `None`.
    pub fn receive(&mut self) -> Option<Vec<u8>> {
        let i = self.rx_cur;
        // SAFETY: descriptor `i` is within the rx ring.
        let d = unsafe { &mut *(self.rx_ring.virt as *mut RxDesc).add(i) };
        if unsafe { core::ptr::read_volatile(&d.status) } & RX_STAT_DD == 0 {
            return None;
        }
        let len = d.length as usize;
        let mut frame = Vec::with_capacity(len);
        // SAFETY: the buffer holds `len` valid received bytes.
        unsafe {
            let src = core::slice::from_raw_parts(self.rx_buf[i].virt as *const u8, len);
            frame.extend_from_slice(src);
        }
        d.status = 0;
        // Hand the descriptor back to the card and advance.
        self.write(RDT, i as u32);
        self.rx_cur = (i + 1) % NUM_RX;
        Some(frame)
    }
}
