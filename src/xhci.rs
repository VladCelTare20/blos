//! xHCI (USB 3) host-controller driver, just enough to run a **USB HID boot keyboard** — the modern
//! replacement for the legacy PS/2 keyboard. On real hardware (and QEMU's `q35`/`qemu-xhci`) there
//! is no i8042 PS/2 controller; keyboards are USB devices behind an xHCI controller.
//!
//! The controller is a bus-mastering DMA engine driven through rings of 16-byte TRBs (Transfer
//! Request Blocks) in shared memory. Bring-up follows the xHCI 1.2 specification:
//!
//!   1. Find the controller on PCI (class serial-bus / USB / xHCI prog-if), map its registers,
//!      reset it, and program the **Device Context Base Array**, a **command ring**, and an
//!      **event ring** (with its segment table).
//!   2. Run the controller, find the root-hub port the keyboard is on, and reset that port.
//!   3. **Enable a device slot**, give it a device context + an EP0 control transfer ring, and
//!      **address the device** (assign it a USB address).
//!   4. Over EP0 control transfers: read the device/config descriptors, confirm it is a HID boot
//!      keyboard, `SET_CONFIGURATION`, `SET_PROTOCOL(boot)`, and **configure its interrupt-IN
//!      endpoint**.
//!   5. Poll that endpoint for 8-byte boot-keyboard reports; diff consecutive reports into
//!      key make/break events, translate HID usage codes to PS/2 Set-1 scancodes, and feed them
//!      into the existing keyboard queue — so `read_key`, the shell, and the line editor work with
//!      USB input unchanged.
//!
//! We poll rather than take an interrupt (matching the other BlOS drivers); a kernel thread drives
//! [`poll`].

use crate::memory;
use crate::pci::{self, PciDevice};
use core::sync::atomic::{fence, Ordering};
use spin::Mutex;

/// Virtual base the controller's register window (BAR0) is mapped to (distinct from NIC/AHCI;
/// kernel-managed high-band device MMIO cluster, base 0xFFFF_D000_0000_0000).
const MMIO_VIRT: u64 = 0xFFFF_D000_0300_0000;

// --- Capability registers (relative to BAR0). ---
const CAP_CAPLENGTH: u64 = 0x00; // low byte: operational-register offset; +2: HCIVERSION
const CAP_HCSPARAMS1: u64 = 0x04;
const CAP_HCSPARAMS2: u64 = 0x08;
const CAP_HCCPARAMS1: u64 = 0x10;
const CAP_DBOFF: u64 = 0x14;
const CAP_RTSOFF: u64 = 0x18;

// --- Operational registers (relative to the operational base). ---
const OP_USBCMD: u64 = 0x00;
const OP_USBSTS: u64 = 0x04;
const OP_CRCR: u64 = 0x18;
const OP_DCBAAP: u64 = 0x30;
const OP_CONFIG: u64 = 0x38;
const OP_PORTS: u64 = 0x400; // PORTSC[port] at OP_PORTS + (port-1)*0x10

const USBCMD_RS: u32 = 1 << 0;
const USBCMD_HCRST: u32 = 1 << 1;
const USBSTS_HCH: u32 = 1 << 0;
const USBSTS_CNR: u32 = 1 << 11; // controller not ready

const PORTSC_CCS: u32 = 1 << 0; // current connect status
const PORTSC_PED: u32 = 1 << 1; // port enabled
const PORTSC_PR: u32 = 1 << 4; // port reset
                               // Write-1-to-clear status-change bits live in PORTSC; preserve the rest when writing.
const PORTSC_RW_MASK: u32 = 0x0E00_C3E0; // bits we must not accidentally clear/set

// --- Interrupter 0 registers (relative to runtime base + 0x20). ---
const IR0: u64 = 0x20;
const IR_IMAN: u64 = 0x00;
const IR_ERSTSZ: u64 = 0x08;
const IR_ERSTBA: u64 = 0x10;
const IR_ERDP: u64 = 0x18;

// TRB types.
const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_LINK: u32 = 6;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_ADDRESS_DEVICE: u32 = 11;
const TRB_CONFIGURE_ENDPOINT: u32 = 12;
const TRB_EVENT_TRANSFER: u32 = 32;
const TRB_EVENT_CMD_COMPLETE: u32 = 33;

const TRB_CYCLE: u32 = 1 << 0;
const TRB_IOC: u32 = 1 << 5; // interrupt on completion
const TRB_IDT: u32 = 1 << 6; // immediate data (setup stage)
const TRB_ISP: u32 = 1 << 2; // interrupt on short packet

const RING_LEN: usize = 16; // TRBs per ring (small: the keyboard is low-traffic)

/// A DMA region: `virt` for the CPU, `phys` for the controller.
#[derive(Clone, Copy)]
struct Dma {
    virt: u64,
    phys: u64,
}

/// Allocate and zero one 4 KiB frame (4096-aligned — satisfies every xHCI alignment requirement).
fn alloc_dma() -> Option<Dma> {
    memory::with_global(|_m, fa, phys_offset| {
        use x86_64::structures::paging::FrameAllocator;
        let frame = fa.allocate_frame()?;
        let phys = frame.start_address().as_u64();
        let virt = phys_offset + phys;
        // SAFETY: fresh frame reachable via the physical-memory map.
        unsafe { core::ptr::write_bytes(virt as *mut u8, 0, 4096) };
        Some(Dma { virt, phys })
    })
    .flatten()
}

/// A ring of TRBs with a producer cycle bit and a trailing Link TRB back to the start.
struct Ring {
    dma: Dma,
    enqueue: usize,
    cycle: u32,
}

impl Ring {
    fn new() -> Option<Ring> {
        let dma = alloc_dma()?;
        let mut r = Ring {
            dma,
            enqueue: 0,
            cycle: 1,
        };
        r.install_link();
        Some(r)
    }

    /// Write the trailing Link TRB (last slot) pointing back to the ring start, toggling cycle.
    fn install_link(&mut self) {
        let idx = RING_LEN - 1;
        // SAFETY: within the ring frame.
        let trb = unsafe { (self.dma.virt as *mut u32).add(idx * 4) };
        unsafe {
            trb.write_volatile(self.dma.phys as u32);
            trb.add(1).write_volatile((self.dma.phys >> 32) as u32);
            trb.add(2).write_volatile(0);
            // Link TRB, Toggle Cycle set; cycle bit matches the current producer cycle.
            trb.add(3)
                .write_volatile((TRB_LINK << 10) | (1 << 1) | self.cycle);
        }
    }

    /// Enqueue a TRB (`param`, `status`, `control` without the cycle bit); returns its physical
    /// address. Handles wrapping over the Link TRB.
    fn push(&mut self, param: u64, status: u32, control: u32) -> u64 {
        // SAFETY: `enqueue` is always < RING_LEN-1 (we never write the link slot here).
        let slot = unsafe { (self.dma.virt as *mut u32).add(self.enqueue * 4) };
        let addr = self.dma.phys + (self.enqueue as u64) * 16;
        unsafe {
            slot.write_volatile(param as u32);
            slot.add(1).write_volatile((param >> 32) as u32);
            slot.add(2).write_volatile(status);
            slot.add(3).write_volatile(control | self.cycle);
        }
        self.enqueue += 1;
        if self.enqueue == RING_LEN - 1 {
            // Reached the Link TRB: it toggles cycle and wraps the consumer; do the same for us.
            self.install_link();
            self.enqueue = 0;
            self.cycle ^= 1;
        }
        addr
    }
}

/// The brought-up xHCI controller with one attached HID keyboard.
struct Xhci {
    cap: u64,
    op: u64,
    runtime: u64,
    db: u64,
    ctx_size: u64, // 32 or 64

    dcbaa: Dma,
    cmd: Ring,
    event: Dma,
    event_cycle: u32,
    event_dequeue: usize,

    // The keyboard, once enumerated.
    slot_id: u8,
    kbd_ring: Option<Ring>,
    kbd_report: Dma,
    kbd_dci: u32,
    last_report: [u8; 8],
    kbd_ready: bool,
}

// SAFETY: register windows and DMA frames are stable kernel addresses; the global Mutex serializes.
unsafe impl Send for Xhci {}

impl Xhci {
    #[inline]
    fn rd(&self, base: u64, reg: u64) -> u32 {
        // SAFETY: within the mapped register window.
        unsafe { core::ptr::read_volatile((base + reg) as *const u32) }
    }
    #[inline]
    fn wr(&self, base: u64, reg: u64, v: u32) {
        // SAFETY: within the mapped register window.
        unsafe { core::ptr::write_volatile((base + reg) as *mut u32, v) }
    }
    #[inline]
    fn wr64(&self, base: u64, reg: u64, v: u64) {
        self.wr(base, reg, v as u32);
        self.wr(base, reg + 4, (v >> 32) as u32);
    }
    #[inline]
    fn portsc(&self, port: u32) -> u64 {
        self.op + OP_PORTS + (port as u64 - 1) * 0x10
    }
    /// Ring a doorbell (`slot` 0 = command ring; otherwise a device slot, `target` = endpoint DCI).
    fn doorbell(&self, slot: u32, target: u32) {
        // SAFETY: within the doorbell array.
        unsafe { core::ptr::write_volatile((self.db + slot as u64 * 4) as *mut u32, target) }
    }

    /// Wait (bounded) for the next event-ring TRB whose cycle bit matches; returns (param, status,
    /// control) and advances the dequeue pointer. `None` on timeout.
    fn next_event(&mut self) -> Option<(u64, u32, u32)> {
        for _ in 0..50_000_000u64 {
            let base = self.event.virt + self.event_dequeue as u64 * 16;
            // SAFETY: within the event-ring frame.
            let trb = base as *const u32;
            let control = unsafe { trb.add(3).read_volatile() };
            if (control & TRB_CYCLE) == self.event_cycle {
                let param = unsafe {
                    (trb.read_volatile() as u64) | ((trb.add(1).read_volatile() as u64) << 32)
                };
                let status = unsafe { trb.add(2).read_volatile() };
                self.event_dequeue += 1;
                if self.event_dequeue == RING_LEN {
                    self.event_dequeue = 0;
                    self.event_cycle ^= 1;
                }
                // Advance the hardware dequeue pointer (+ Event Handler Busy clear, bit 3).
                let erdp = self.event.phys + self.event_dequeue as u64 * 16;
                self.wr64(self.runtime, IR0 + IR_ERDP, erdp | (1 << 3));
                return Some((param, status, control));
            }
            core::hint::spin_loop();
        }
        None
    }

    /// Issue a command TRB and wait for its Command Completion event; returns (completion_code,
    /// slot_id).
    fn command(&mut self, param: u64, control: u32) -> Option<(u8, u8)> {
        self.cmd.push(param, 0, control);
        fence(Ordering::SeqCst);
        self.doorbell(0, 0);
        loop {
            let (_p, status, ctrl) = self.next_event()?;
            let ttype = (ctrl >> 10) & 0x3F;
            if ttype == TRB_EVENT_CMD_COMPLETE {
                let code = (status >> 24) as u8;
                let slot = (ctrl >> 24) as u8;
                return Some((code, slot));
            }
            // Ignore unrelated (e.g. port status change) events while waiting.
        }
    }
}

/// A SATA/USB-style error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbError;

static XHCI: Mutex<Option<Xhci>> = Mutex::new(None);

/// Whether an xHCI controller with a working HID keyboard was brought up.
pub fn keyboard_present() -> bool {
    XHCI.lock().as_ref().map(|x| x.kbd_ready).unwrap_or(false)
}

/// Discover and bring up the xHCI controller and its HID keyboard. Returns whether a keyboard is
/// ready. Requires [`memory::install_global`] (it allocates DMA).
pub fn init() -> bool {
    let dev = match pci::enumerate()
        .into_iter()
        .find(|d| d.class == 0x0C && d.subclass == 0x03 && d.prog_if == 0x30)
    {
        Some(d) => d,
        None => return false,
    };
    match bring_up(&dev) {
        Some(x) => {
            let ready = x.kbd_ready;
            *XHCI.lock() = Some(x);
            ready
        }
        None => false,
    }
}

/// Full controller bring-up + keyboard enumeration. Returns the controller on success.
fn bring_up(dev: &PciDevice) -> Option<Xhci> {
    dev.enable_bus_master();
    // BAR0 is a 64-bit MMIO BAR.
    let bar0 = dev.bar(0);
    let mut base = (bar0 & 0xFFFF_FFF0) as u64;
    if (bar0 >> 1) & 0x3 == 0x2 {
        base |= (dev.bar(1) as u64) << 32;
    }
    // Map a generous register window (caps + op + ports + runtime + doorbells fit in 64 KiB).
    memory::with_global(|mapper, fa, _off| {
        for i in 0..16u64 {
            memory::map_mmio(mapper, fa, base + i * 0x1000, MMIO_VIRT + i * 0x1000);
        }
    })?;

    let cap = MMIO_VIRT;
    // SAFETY: cap window mapped.
    let caplength = unsafe { core::ptr::read_volatile((cap + CAP_CAPLENGTH) as *const u32) } & 0xFF;
    let op = cap + caplength as u64;
    let hccp1 = unsafe { core::ptr::read_volatile((cap + CAP_HCCPARAMS1) as *const u32) };
    let ctx_size = if hccp1 & (1 << 2) != 0 { 64 } else { 32 };
    let dboff = unsafe { core::ptr::read_volatile((cap + CAP_DBOFF) as *const u32) } & !0x3;
    let rtsoff = unsafe { core::ptr::read_volatile((cap + CAP_RTSOFF) as *const u32) } & !0x1F;
    let hcsp1 = unsafe { core::ptr::read_volatile((cap + CAP_HCSPARAMS1) as *const u32) };
    let max_slots = (hcsp1 & 0xFF) as u8;
    let max_ports = ((hcsp1 >> 24) & 0xFF) as u8;

    let mut x = Xhci {
        cap,
        op,
        runtime: cap + rtsoff as u64,
        db: cap + dboff as u64,
        ctx_size,
        dcbaa: alloc_dma()?,
        cmd: Ring::new()?,
        event: alloc_dma()?,
        event_cycle: 1,
        event_dequeue: 0,
        slot_id: 0,
        kbd_ring: None,
        kbd_report: alloc_dma()?,
        kbd_dci: 0,
        last_report: [0; 8],
        kbd_ready: false,
    };

    // Reset the controller: stop, HCRST, wait for CNR to clear.
    x.wr(x.op, OP_USBCMD, x.rd(x.op, OP_USBCMD) & !USBCMD_RS);
    if !wait_until(|| x.rd(x.op, OP_USBSTS) & USBSTS_HCH != 0) {
        return None;
    }
    x.wr(x.op, OP_USBCMD, USBCMD_HCRST);
    if !wait_until(|| x.rd(x.op, OP_USBCMD) & USBCMD_HCRST == 0) {
        return None;
    }
    if !wait_until(|| x.rd(x.op, OP_USBSTS) & USBSTS_CNR == 0) {
        return None;
    }

    // Program CONFIG.MaxSlotsEn, the DCBAA, the command ring, and scratchpad buffers if required.
    x.wr(x.op, OP_CONFIG, max_slots as u32);
    setup_scratchpad(&mut x)?;
    x.wr64(x.op, OP_DCBAAP, x.dcbaa.phys);
    // CRCR: command-ring pointer + RCS (ring cycle state) = 1.
    x.wr64(x.op, OP_CRCR, x.cmd.dma.phys | 1);

    // Event ring: one segment; program ERST + ERDP + ERSTSZ.
    let erst = alloc_dma()?;
    // SAFETY: erst frame; entry 0 = { ring base (u64), size (u16 in low of dword 2) }.
    unsafe {
        let e = erst.virt as *mut u32;
        e.write_volatile(x.event.phys as u32);
        e.add(1).write_volatile((x.event.phys >> 32) as u32);
        e.add(2).write_volatile(RING_LEN as u32);
        e.add(3).write_volatile(0);
    }
    x.wr(x.runtime, IR0 + IR_ERSTSZ, 1);
    x.wr64(x.runtime, IR0 + IR_ERDP, x.event.phys);
    x.wr64(x.runtime, IR0 + IR_ERSTBA, erst.phys);
    // Leave interrupts masked (we poll): IMAN untouched (IE=0).
    let _ = IR_IMAN;

    // Run the controller.
    x.wr(x.op, OP_USBCMD, x.rd(x.op, OP_USBCMD) | USBCMD_RS);
    if !wait_until(|| x.rd(x.op, OP_USBSTS) & USBSTS_HCH == 0) {
        return None;
    }

    // Find and reset the port the keyboard is on, then enumerate it.
    if let Some(port) = find_device_port(&x, max_ports) {
        if enumerate_keyboard(&mut x, port).is_some() {
            x.kbd_ready = true;
        }
    }
    Some(x)
}

/// Allocate scratchpad buffers if the controller requires any (DCBAA[0] must point at the array).
fn setup_scratchpad(x: &mut Xhci) -> Option<()> {
    let hcsp2 = x.rd(x.cap, CAP_HCSPARAMS2);
    let max_scratch = (((hcsp2 >> 21) & 0x1F) << 5) | ((hcsp2 >> 27) & 0x1F);
    if max_scratch == 0 {
        return Some(());
    }
    let array = alloc_dma()?;
    for i in 0..max_scratch as usize {
        let buf = alloc_dma()?;
        // SAFETY: within the scratchpad-array frame (max_scratch is small).
        unsafe {
            let p = (array.virt as *mut u64).add(i);
            p.write_volatile(buf.phys);
        }
    }
    // SAFETY: DCBAA[0] holds the scratchpad-buffer-array pointer.
    unsafe { (x.dcbaa.virt as *mut u64).write_volatile(array.phys) };
    Some(())
}

/// Find the first root-hub port with a connected device.
fn find_device_port(x: &Xhci, max_ports: u8) -> Option<u32> {
    for port in 1..=max_ports as u32 {
        // SAFETY: PORTSC within the mapped op window.
        let sc = unsafe { core::ptr::read_volatile(x.portsc(port) as *const u32) };
        if sc & PORTSC_CCS != 0 {
            return Some(port);
        }
    }
    None
}

/// Reset a port and wait for it to enable.
fn reset_port(x: &Xhci, port: u32) -> bool {
    let addr = x.portsc(port) as *mut u32;
    // SAFETY: PORTSC register.
    let sc = unsafe { core::ptr::read_volatile(addr) };
    // Preserve RW bits, set PR, and don't clear status-change bits inadvertently.
    unsafe { core::ptr::write_volatile(addr, (sc & PORTSC_RW_MASK) | PORTSC_PR) };
    wait_until(|| {
        // SAFETY: PORTSC register.
        let s = unsafe { core::ptr::read_volatile(addr) };
        s & PORTSC_PR == 0 && s & PORTSC_PED != 0
    })
}

/// Poll a bounded loop until `cond` holds; returns whether it did.
fn wait_until(mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..50_000_000u64 {
        if cond() {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

// Context-structure helpers: entries are `ctx_size` bytes; the input context leads with an Input
// Control Context, then the Slot Context, then endpoint contexts (indexed by DCI).

/// Write a u32 at dword `dw` of context entry `index` in the block at `virt` (entry size `csz`).
unsafe fn ctx_set(virt: u64, csz: u64, index: u64, dw: u64, val: u32) {
    let p = (virt + index * csz + dw * 4) as *mut u32;
    p.write_volatile(val);
}

/// Enumerate the HID keyboard on `port`: enable a slot, address the device, read descriptors, set
/// the configuration + boot protocol, and configure the interrupt endpoint. Returns `Some` on
/// success.
fn enumerate_keyboard(x: &mut Xhci, port: u32) -> Option<()> {
    if !reset_port(x, port) {
        return None;
    }

    // Enable a device slot.
    let (code, slot) = x.command(0, TRB_ENABLE_SLOT << 10)?;
    if code != 1 {
        return None; // 1 = Success
    }
    x.slot_id = slot;

    // Device context + input context + EP0 transfer ring.
    let dev_ctx = alloc_dma()?;
    let input_ctx = alloc_dma()?;
    let ep0_ring = Ring::new()?;
    // SAFETY: DCBAA[slot] points at this device's context.
    unsafe {
        (x.dcbaa.virt as *mut u64)
            .add(slot as usize)
            .write_volatile(dev_ctx.phys)
    };

    let csz = x.ctx_size;
    // Input Control Context: Add flags for slot (A0) and EP0 (A1).
    // SAFETY: input_ctx frame; the control context is entry 0.
    unsafe { ctx_set(input_ctx.virt, csz, 0, 1, 0b11) };
    // Slot context (entry 1): route=0, speed (bits 20-23 from PORTSC), context entries=1, root port.
    // SAFETY: PORTSC read for the port speed.
    let sc = unsafe { core::ptr::read_volatile(x.portsc(port) as *const u32) };
    let speed = (sc >> 10) & 0xF;
    unsafe {
        ctx_set(input_ctx.virt, csz, 1, 0, (1 << 27) | (speed << 20)); // context entries=1, speed
        ctx_set(input_ctx.virt, csz, 1, 1, port << 16); // root hub port number
    }
    // EP0 context (entry 2 = DCI 1): type=Control(4), max packet 8 (adjusted after descriptor),
    // TR dequeue = ep0_ring, DCS=1, error count=3.
    let mps = default_max_packet(speed);
    unsafe {
        ctx_set(input_ctx.virt, csz, 2, 1, (4 << 3) | (3 << 1) | (mps << 16));
        ctx_set(input_ctx.virt, csz, 2, 2, (ep0_ring.dma.phys as u32) | 1);
        ctx_set(input_ctx.virt, csz, 2, 3, (ep0_ring.dma.phys >> 32) as u32);
    }

    // Address the device.
    let (code, _) = x.command(
        input_ctx.phys,
        (TRB_ADDRESS_DEVICE << 10) | (slot as u32) << 24,
    )?;
    if code != 1 {
        return None;
    }

    // Stash EP0 ring so control_transfer can use it.
    x.kbd_ring = Some(ep0_ring); // temporarily hold EP0 ring here for control transfers
    let mut buf = [0u8; 256];

    // GET_DESCRIPTOR(Device) — 18 bytes. bMaxPacketSize0 is byte 7.
    let n = control_in(x, slot, 0x80, 0x06, 0x0100, 0, 18, &mut buf)?;
    if n < 8 {
        return None;
    }

    // GET_DESCRIPTOR(Configuration) — read enough to see interface/endpoint descriptors.
    let clen = 64usize;
    let n = control_in(x, slot, 0x80, 0x06, 0x0200, 0, clen as u16, &mut buf)?;
    if n < 9 {
        return None;
    }
    let (config_value, iface_num, ep_addr, ep_interval, is_kbd) = parse_config(&buf[..n]);
    if !is_kbd {
        return None;
    }

    // SET_CONFIGURATION(config_value).
    control_out(x, slot, 0x00, 0x09, config_value as u16, 0)?;
    // SET_PROTOCOL(boot=0) on the HID interface, and SET_IDLE(0).
    control_out(x, slot, 0x21, 0x0B, 0x0000, iface_num as u16)?;
    control_out(x, slot, 0x21, 0x0A, 0x0000, iface_num as u16)?;

    // Configure the interrupt-IN endpoint.
    configure_kbd_endpoint(x, slot, dev_ctx, input_ctx, ep_addr, ep_interval)?;
    Some(())
}

/// A USB full/low/high-speed default control max-packet size for the given PORTSC speed code.
fn default_max_packet(speed: u32) -> u32 {
    match speed {
        1 => 8,   // full speed → 8 (then re-read); QEMU usb-kbd on xhci reports as high/full
        2 => 8,   // low speed
        3 => 64,  // high speed
        4 => 512, // super speed
        _ => 8,
    }
}

/// Parse a configuration descriptor blob: returns (bConfigurationValue, bInterfaceNumber,
/// interrupt-IN endpoint address, bInterval, is_boot_keyboard).
fn parse_config(buf: &[u8]) -> (u8, u8, u8, u8, bool) {
    let config_value = buf.get(5).copied().unwrap_or(1);
    let mut i = 0usize;
    let mut iface = 0u8;
    let mut ep_addr = 0u8;
    let mut interval = 8u8;
    let mut is_kbd = false;
    while i + 2 <= buf.len() {
        let len = buf[i] as usize;
        let dtype = buf[i + 1];
        if len == 0 || i + len > buf.len() {
            break;
        }
        match dtype {
            0x04 => {
                // Interface: class(5)=HID 0x03, subclass(6)=boot 1, protocol(7)=keyboard 1.
                iface = buf[i + 2];
                if buf.get(i + 5) == Some(&0x03)
                    && buf.get(i + 6) == Some(&0x01)
                    && buf.get(i + 7) == Some(&0x01)
                {
                    is_kbd = true;
                }
            }
            0x05 if is_kbd => {
                // Endpoint: address(2) bit7=IN, attributes(3) bits0-1=3 interrupt.
                let addr = buf[i + 2];
                let attr = buf[i + 3];
                if addr & 0x80 != 0 && attr & 0x03 == 0x03 && ep_addr == 0 {
                    ep_addr = addr;
                    interval = buf.get(i + 6).copied().unwrap_or(8);
                }
            }
            _ => {}
        }
        i += len;
    }
    (config_value, iface, ep_addr, interval, is_kbd)
}

/// Run a control-IN transfer on EP0 and copy up to `len` bytes into `out`; returns bytes moved.
#[allow(clippy::too_many_arguments)]
fn control_in(
    x: &mut Xhci,
    slot: u8,
    bm_request_type: u8,
    b_request: u8,
    w_value: u16,
    w_index: u16,
    len: u16,
    out: &mut [u8],
) -> Option<usize> {
    let data = alloc_dma()?;
    let setup = (bm_request_type as u64)
        | ((b_request as u64) << 8)
        | ((w_value as u64) << 16)
        | ((w_index as u64) << 32)
        | ((len as u64) << 48);
    let ring = x.kbd_ring.as_mut()?;
    // Setup stage: IDT, TRT=3 (IN data).
    ring.push(setup, 8, (TRB_SETUP << 10) | TRB_IDT | (3 << 16));
    // Data stage: DIR=IN (bit 16).
    ring.push(data.phys, len as u32, (TRB_DATA << 10) | (1 << 16));
    // Status stage: DIR=OUT (0), IOC.
    ring.push(0, 0, (TRB_STATUS << 10) | TRB_IOC);
    fence(Ordering::SeqCst);
    x.doorbell(slot as u32, 1);

    let (_p, status, ctrl) = x.next_event()?;
    if (ctrl >> 10) & 0x3F != TRB_EVENT_TRANSFER {
        return None;
    }
    let code = (status >> 24) as u8;
    if code != 1 && code != 13 {
        return None; // 1 Success, 13 Short Packet are both fine
    }
    let residual = status & 0xFFFFFF;
    let moved = (len as usize)
        .saturating_sub(residual as usize)
        .min(out.len());
    // SAFETY: `data` holds `moved` bytes of the reply.
    unsafe { core::ptr::copy_nonoverlapping(data.virt as *const u8, out.as_mut_ptr(), moved) };
    Some(moved)
}

/// Run a no-data control-OUT transfer on EP0 (SET_CONFIGURATION / SET_PROTOCOL / SET_IDLE).
fn control_out(
    x: &mut Xhci,
    slot: u8,
    bm_request_type: u8,
    b_request: u8,
    w_value: u16,
    w_index: u16,
) -> Option<()> {
    let setup = (bm_request_type as u64)
        | ((b_request as u64) << 8)
        | ((w_value as u64) << 16)
        | ((w_index as u64) << 32);
    let ring = x.kbd_ring.as_mut()?;
    ring.push(setup, 8, (TRB_SETUP << 10) | TRB_IDT); // TRT=0 (no data)
    ring.push(0, 0, (TRB_STATUS << 10) | (1 << 16) | TRB_IOC); // status IN
    fence(Ordering::SeqCst);
    x.doorbell(slot as u32, 1);
    let (_p, status, ctrl) = x.next_event()?;
    if (ctrl >> 10) & 0x3F != TRB_EVENT_TRANSFER {
        return None;
    }
    let code = (status >> 24) as u8;
    (code == 1 || code == 13).then_some(())
}

/// Configure the keyboard's interrupt-IN endpoint and arm the first report transfer.
fn configure_kbd_endpoint(
    x: &mut Xhci,
    slot: u8,
    _dev_ctx: Dma,
    input_ctx: Dma,
    ep_addr: u8,
    interval: u8,
) -> Option<()> {
    let ep_num = (ep_addr & 0x0F) as u32;
    let dci = ep_num * 2 + 1; // IN endpoint
    let kbd_ring = Ring::new()?;
    let csz = x.ctx_size;

    // Rebuild the input control context: add slot (A0) + this endpoint (A[dci]).
    // SAFETY: input_ctx frame; zero it, then set add flags + slot + endpoint contexts.
    unsafe {
        core::ptr::write_bytes(input_ctx.virt as *mut u8, 0, 4096);
        ctx_set(input_ctx.virt, csz, 0, 1, (1 << 0) | (1 << dci));
        // Slot context: context entries must cover the new DCI.
        ctx_set(input_ctx.virt, csz, 1, 0, (dci + 1) << 27);
        // Endpoint context at entry (1 + dci): type = Interrupt IN (7), max packet 8, CErr=3,
        // TR dequeue = kbd_ring, DCS=1. Interval as reported.
        let e = 1 + dci as u64;
        ctx_set(input_ctx.virt, csz, e, 0, (interval.max(1) as u32) << 16);
        ctx_set(input_ctx.virt, csz, e, 1, (7 << 3) | (3 << 1) | (8 << 16));
        ctx_set(input_ctx.virt, csz, e, 2, (kbd_ring.dma.phys as u32) | 1);
        ctx_set(input_ctx.virt, csz, e, 3, (kbd_ring.dma.phys >> 32) as u32);
    }

    let (code, _) = x.command(
        input_ctx.phys,
        (TRB_CONFIGURE_ENDPOINT << 10) | (slot as u32) << 24,
    )?;
    if code != 1 {
        return None;
    }

    x.kbd_ring = Some(kbd_ring);
    x.kbd_dci = dci;
    arm_report(x, slot);
    Some(())
}

/// Queue one interrupt-IN transfer to receive the next 8-byte keyboard report.
fn arm_report(x: &mut Xhci, slot: u8) {
    let report_phys = x.kbd_report.phys;
    let dci = x.kbd_dci;
    if let Some(ring) = x.kbd_ring.as_mut() {
        ring.push(report_phys, 8, (TRB_NORMAL << 10) | TRB_IOC | TRB_ISP);
        fence(Ordering::SeqCst);
        x.doorbell(slot as u32, dci);
    }
}

/// Poll the controller for keyboard reports and feed decoded keys into the keyboard queue. Called
/// from a kernel thread. Returns how many reports were processed.
pub fn poll() -> usize {
    let mut guard = XHCI.lock();
    let Some(x) = guard.as_mut() else {
        return 0;
    };
    if !x.kbd_ready {
        return 0;
    }
    let mut count = 0;
    // Drain any pending transfer events (non-blocking peek).
    while let Some((_p, status, ctrl)) = peek_event(x) {
        if (ctrl >> 10) & 0x3F == TRB_EVENT_TRANSFER {
            let code = (status >> 24) as u8;
            if code == 1 || code == 13 {
                // SAFETY: kbd_report holds the 8-byte boot report.
                let mut report = [0u8; 8];
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        x.kbd_report.virt as *const u8,
                        report.as_mut_ptr(),
                        8,
                    );
                }
                let last = x.last_report;
                emit_scancodes(&last, &report);
                x.last_report = report;
                count += 1;
            }
            let slot = x.slot_id;
            arm_report(x, slot);
        }
    }
    count
}

/// Non-blocking event-ring peek (like [`Xhci::next_event`] but returns immediately if empty).
fn peek_event(x: &mut Xhci) -> Option<(u64, u32, u32)> {
    let base = x.event.virt + x.event_dequeue as u64 * 16;
    let trb = base as *const u32;
    // SAFETY: within the event-ring frame.
    let control = unsafe { trb.add(3).read_volatile() };
    if (control & TRB_CYCLE) != x.event_cycle {
        return None;
    }
    let param =
        unsafe { (trb.read_volatile() as u64) | ((trb.add(1).read_volatile() as u64) << 32) };
    let status = unsafe { trb.add(2).read_volatile() };
    x.event_dequeue += 1;
    if x.event_dequeue == RING_LEN {
        x.event_dequeue = 0;
        x.event_cycle ^= 1;
    }
    let erdp = x.event.phys + x.event_dequeue as u64 * 16;
    x.wr64(x.runtime, IR0 + IR_ERDP, erdp | (1 << 3));
    Some((param, status, control))
}

/// Diff two boot-keyboard reports and push PS/2 Set-1 make/break scancodes for the differences.
fn emit_scancodes(prev: &[u8; 8], now: &[u8; 8]) {
    // Modifier byte (byte 0): bit0 LCtrl, bit1 LShift, bit4 RCtrl, bit5 RShift, etc.
    const MODS: [(u8, u8); 4] = [
        (0x01, 0x1D), // LCtrl
        (0x02, 0x2A), // LShift
        (0x10, 0x1D), // RCtrl (same set-1 code as LCtrl for our decoder)
        (0x20, 0x36), // RShift
    ];
    for (bit, sc) in MODS {
        let was = prev[0] & bit != 0;
        let is = now[0] & bit != 0;
        if is && !was {
            push_scancode(sc);
        } else if !is && was {
            push_scancode(sc | 0x80);
        }
    }
    // Key slots (bytes 2..8): usage IDs. A key present now but not before = make; before but not
    // now = break.
    for &u in &now[2..8] {
        if u >= 4 && !prev[2..8].contains(&u) {
            if let Some(sc) = hid_to_scancode(u) {
                push_scancode(sc);
            }
        }
    }
    for &u in &prev[2..8] {
        if u >= 4 && !now[2..8].contains(&u) {
            if let Some(sc) = hid_to_scancode(u) {
                push_scancode(sc | 0x80);
            }
        }
    }
}

/// Push a PS/2 Set-1 scancode into the shared keyboard queue (extended keys emit the 0xE0 prefix).
fn push_scancode(sc: u8) {
    crate::task::keyboard::add_scancode(sc);
}

/// Map a USB HID keyboard usage ID to a PS/2 Set-1 make scancode, for the keys BlOS cares about.
fn hid_to_scancode(usage: u8) -> Option<u8> {
    // Letters a..z (0x04..0x1D) → their Set-1 codes via a table (QWERTY order differs from usage
    // order, so a lookup table is used rather than arithmetic).
    const LETTERS: [u8; 26] = [
        0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31, 0x18,
        0x19, 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C,
    ];
    // Digits 1..9,0 (usage 0x1E..0x27).
    const DIGITS: [u8; 10] = [0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B];
    match usage {
        0x04..=0x1D => Some(LETTERS[(usage - 0x04) as usize]),
        0x1E..=0x27 => Some(DIGITS[(usage - 0x1E) as usize]),
        0x28 => Some(0x1C), // Enter
        0x29 => Some(0x01), // Escape
        0x2A => Some(0x0E), // Backspace
        0x2B => Some(0x0F), // Tab
        0x2C => Some(0x39), // Space
        0x2D => Some(0x0C), // -
        0x2E => Some(0x0D), // =
        0x2F => Some(0x1A), // [
        0x30 => Some(0x1B), // ]
        0x31 => Some(0x2B), // \  (Shift → | , so pipelines work over USB)
        0x33 => Some(0x27), // ;
        0x34 => Some(0x28), // '
        0x35 => Some(0x29), // `  (Shift → ~)
        0x36 => Some(0x33), // ,  (Shift → <)
        0x37 => Some(0x34), // .  (Shift → >)
        0x38 => Some(0x35), // /
        _ => None,
    }
}

/// A kernel async task that continuously polls the USB keyboard. Spawned at boot when a keyboard is
/// present; cooperatively yields between polls.
pub async fn poll_task() {
    loop {
        poll();
        crate::sched::thread::yield_now();
    }
}
