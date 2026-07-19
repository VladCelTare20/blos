//! Minimal ACPI discovery: find the RSDP, walk to the MADT, and extract what SMP needs
//! — the Local-APIC base, the IO-APIC, and the enabled CPU (Local-APIC) IDs.
//!
//! We only parse what QEMU/BIOS actually provides for bring-up; this is deliberately not
//! a general ACPI implementation. All physical addresses are read through the
//! bootloader's `physical_memory_offset` mapping.

use alloc::vec::Vec;

/// Everything SMP bring-up needs from ACPI.
#[derive(Debug, Clone)]
pub struct AcpiInfo {
    pub local_apic_addr: u64,
    pub io_apic_addr: u64,
    pub io_apic_gsi_base: u32,
    /// APIC IDs of the enabled processors, BSP first as reported by the firmware.
    pub cpu_apic_ids: Vec<u8>,
    /// `(apic_id, numa_node)` from the SRAT; empty when the firmware provides no SRAT (then
    /// the whole machine is treated as one NUMA node).
    pub numa_affinities: Vec<(u32, u32)>,
}

/// Reads primitives from physical addresses via the identity-offset mapping.
#[derive(Clone, Copy)]
struct Phys {
    offset: u64,
}

impl Phys {
    #[inline]
    fn read<T: Copy>(&self, paddr: u64) -> T {
        // SAFETY: `paddr` points at firmware ACPI tables that the bootloader mapped at
        // `offset + paddr`. Reads are unaligned-safe and side-effect-free.
        unsafe { core::ptr::read_unaligned((self.offset + paddr) as *const T) }
    }

    #[inline]
    fn byte(&self, paddr: u64) -> u8 {
        self.read::<u8>(paddr)
    }
}

/// Sum of `len` bytes starting at `paddr` must be 0 (mod 256) for a valid ACPI structure.
fn checksum_ok(phys: Phys, paddr: u64, len: usize) -> bool {
    let mut sum: u8 = 0;
    for i in 0..len as u64 {
        sum = sum.wrapping_add(phys.byte(paddr + i));
    }
    sum == 0
}

/// Locate the RSDP by scanning the EBDA and the BIOS ROM area for the `"RSD PTR "`
/// signature, validating the v1 checksum.
fn find_rsdp(phys: Phys) -> Option<u64> {
    const SIG: u64 = u64::from_le_bytes(*b"RSD PTR ");

    // The EBDA base is at physical 0x40E as a real-mode segment (paragraph << 4).
    let ebda_base = (phys.read::<u16>(0x40E) as u64) << 4;
    let ranges = [(ebda_base, ebda_base + 1024), (0xE_0000, 0x10_0000)];

    for (start, end) in ranges {
        if start == 0 {
            continue;
        }
        let mut addr = start;
        while addr < end {
            if phys.read::<u64>(addr) == SIG && checksum_ok(phys, addr, 20) {
                return Some(addr);
            }
            addr += 16; // the RSDP is 16-byte aligned
        }
    }
    None
}

/// The address and entry width of the system description table pointed to by the RSDP.
struct RootTable {
    addr: u64,
    /// 4 for the RSDT (32-bit pointers), 8 for the XSDT (64-bit pointers).
    entry_size: u64,
}

fn root_table(phys: Phys, rsdp: u64) -> RootTable {
    let revision = phys.byte(rsdp + 15);
    if revision >= 2 {
        // ACPI 2.0+: prefer the 64-bit XSDT at offset 24.
        let xsdt = phys.read::<u64>(rsdp + 24);
        if xsdt != 0 {
            return RootTable {
                addr: xsdt,
                entry_size: 8,
            };
        }
    }
    RootTable {
        addr: phys.read::<u32>(rsdp + 16) as u64, // RSDT at offset 16
        entry_size: 4,
    }
}

/// An SDT header is 36 bytes; `length` (offset 4) covers the whole table.
fn sdt_length(phys: Phys, paddr: u64) -> u32 {
    phys.read::<u32>(paddr + 4)
}

fn sdt_signature(phys: Phys, paddr: u64) -> [u8; 4] {
    phys.read::<[u8; 4]>(paddr)
}

/// Find the system table with 4-byte signature `sig` among the root table's entries.
fn find_table(phys: Phys, root: &RootTable, sig: &[u8; 4]) -> Option<u64> {
    let total = sdt_length(phys, root.addr) as u64;
    let mut off = 36; // past the SDT header
    while off + root.entry_size <= total {
        let entry_addr = if root.entry_size == 8 {
            phys.read::<u64>(root.addr + off)
        } else {
            phys.read::<u32>(root.addr + off) as u64
        };
        if &sdt_signature(phys, entry_addr) == sig {
            return Some(entry_addr);
        }
        off += root.entry_size;
    }
    None
}

/// Parse the SRAT into `(apic_id, numa_node)` pairs for every enabled processor. Handles both
/// Local-APIC (type 0) and Local-x2APIC (type 2) affinity structures.
fn parse_srat(phys: Phys, srat: u64) -> Vec<(u32, u32)> {
    let total = sdt_length(phys, srat) as u64;
    let mut out = Vec::new();
    let mut off = 48; // SDT header (36) + 4 reserved + 8 reserved
    while off + 2 <= total {
        let entry_type = phys.byte(srat + off);
        let entry_len = phys.byte(srat + off + 1) as u64;
        if entry_len < 2 {
            break; // malformed; avoid an infinite loop
        }
        match entry_type {
            0 => {
                // Local APIC affinity: enabled flag at +4 (bit0); proximity domain is split
                // across +2 (low 8 bits) and +9..12 (high 24 bits); APIC id at +3.
                let flags = phys.read::<u32>(srat + off + 4);
                if flags & 1 != 0 {
                    let apic_id = phys.byte(srat + off + 3) as u32;
                    let lo = phys.byte(srat + off + 2) as u32;
                    let hi = (phys.byte(srat + off + 9) as u32)
                        | ((phys.byte(srat + off + 10) as u32) << 8)
                        | ((phys.byte(srat + off + 11) as u32) << 16);
                    out.push((apic_id, lo | (hi << 8)));
                }
            }
            2 => {
                // Local x2APIC affinity: proximity domain (32-bit) at +4, x2APIC id at +8,
                // flags at +12 (bit0 = enabled).
                let flags = phys.read::<u32>(srat + off + 12);
                if flags & 1 != 0 {
                    let node = phys.read::<u32>(srat + off + 4);
                    let apic_id = phys.read::<u32>(srat + off + 8);
                    out.push((apic_id, node));
                }
            }
            _ => {}
        }
        off += entry_len;
    }
    out
}

/// Parse the MADT interrupt-controller structure list.
fn parse_madt(phys: Phys, madt: u64) -> AcpiInfo {
    let total = sdt_length(phys, madt) as u64;
    let mut info = AcpiInfo {
        local_apic_addr: phys.read::<u32>(madt + 36) as u64, // Local APIC address field
        io_apic_addr: 0,
        io_apic_gsi_base: 0,
        cpu_apic_ids: Vec::new(),
        numa_affinities: Vec::new(),
    };

    let mut off = 44; // header (36) + local apic addr (4) + flags (4)
    while off + 2 <= total {
        let entry_type = phys.byte(madt + off);
        let entry_len = phys.byte(madt + off + 1) as u64;
        if entry_len < 2 {
            break; // malformed; avoid an infinite loop
        }
        match entry_type {
            0 => {
                // Processor Local APIC: apic_id at +3, flags at +4 (bit0 = enabled).
                let apic_id = phys.byte(madt + off + 3);
                let flags = phys.read::<u32>(madt + off + 4);
                if flags & 1 != 0 {
                    info.cpu_apic_ids.push(apic_id);
                }
            }
            1 => {
                // IO APIC: address at +4, GSI base at +8.
                if info.io_apic_addr == 0 {
                    info.io_apic_addr = phys.read::<u32>(madt + off + 4) as u64;
                    info.io_apic_gsi_base = phys.read::<u32>(madt + off + 8);
                }
            }
            5 => {
                // Local APIC Address Override (64-bit) at +4.
                info.local_apic_addr = phys.read::<u64>(madt + off + 4);
            }
            _ => {}
        }
        off += entry_len;
    }
    info
}

/// Discover the SMP-relevant ACPI information, or `None` if no valid RSDP/MADT is found.
pub fn discover(physical_memory_offset: u64) -> Option<AcpiInfo> {
    discover_at(physical_memory_offset, None)
}

/// As [`discover`], but using the RSDP physical address the bootloader handed us when it has one.
/// This is **required under UEFI**, where firmware places the RSDP outside the legacy EBDA / BIOS
/// ROM window that [`find_rsdp`] scans — so the scan finds nothing. When `rsdp_addr` is `None` we
/// fall back to the scan (the legacy BIOS path).
pub fn discover_at(physical_memory_offset: u64, rsdp_addr: Option<u64>) -> Option<AcpiInfo> {
    let phys = Phys {
        offset: physical_memory_offset,
    };
    let rsdp = match rsdp_addr {
        Some(addr) => addr,
        None => find_rsdp(phys)?,
    };
    let root = root_table(phys, rsdp);
    let madt = find_table(phys, &root, b"APIC")?;
    let mut info = parse_madt(phys, madt);
    if let Some(srat) = find_table(phys, &root, b"SRAT") {
        info.numa_affinities = parse_srat(phys, srat);
    }
    Some(info)
}
