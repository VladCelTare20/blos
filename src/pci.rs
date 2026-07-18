//! PCI bus enumeration via the legacy configuration mechanism (I/O ports 0xCF8/0xCFC).
//!
//! [`enumerate`] brute-force scans every bus/device/function, reading each present function's
//! identity (vendor, device, class) from configuration space. This is the substrate device
//! drivers build on — a driver finds its hardware by matching vendor/device or class here.
//! The address arithmetic is pure and unit-tested; only the port reads touch hardware.

use alloc::vec::Vec;
use x86_64::instructions::port::Port;

const CONFIG_ADDRESS: u16 = 0xCF8;
const CONFIG_DATA: u16 = 0xCFC;

/// One PCI function found on the bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDevice {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub header_type: u8,
}

impl PciDevice {
    /// Whether this is a PCI-to-PCI (or host) bridge.
    pub fn is_bridge(&self) -> bool {
        self.class == 0x06
    }
}

/// Compose the 32-bit CONFIG_ADDRESS value selecting `offset` (dword-aligned) of a function.
/// Pure — the testable core of config access.
fn config_address(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    0x8000_0000
        | ((bus as u32) << 16)
        | ((device as u32) << 11)
        | ((function as u32) << 8)
        | ((offset as u32) & 0xFC)
}

/// Read a 32-bit word from a function's configuration space.
pub fn config_read32(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    // SAFETY: the standard PCI config mechanism — write the selector, read the data port.
    unsafe {
        let mut addr: Port<u32> = Port::new(CONFIG_ADDRESS);
        let mut data: Port<u32> = Port::new(CONFIG_DATA);
        addr.write(config_address(bus, device, function, offset));
        data.read()
    }
}

/// Write a 32-bit word to a function's configuration space.
pub fn config_write32(bus: u8, device: u8, function: u8, offset: u8, value: u32) {
    // SAFETY: standard PCI config mechanism — select the register, then write the data port.
    unsafe {
        let mut addr: Port<u32> = Port::new(CONFIG_ADDRESS);
        let mut data: Port<u32> = Port::new(CONFIG_DATA);
        addr.write(config_address(bus, device, function, offset));
        data.write(value);
    }
}

impl PciDevice {
    /// Raw contents of base address register `index` (0..6).
    pub fn bar(&self, index: u8) -> u32 {
        config_read32(self.bus, self.device, self.function, 0x10 + index * 4)
    }

    /// Enable memory-space decoding + bus mastering (DMA) for this device.
    pub fn enable_bus_master(&self) {
        let cmd = config_read32(self.bus, self.device, self.function, 0x04);
        config_write32(
            self.bus,
            self.device,
            self.function,
            0x04,
            cmd | (1 << 1) | (1 << 2), // memory space + bus master
        );
    }
}

/// Find the first device matching `vendor_id`/`device_id`, if present.
pub fn find(vendor_id: u16, device_id: u16) -> Option<PciDevice> {
    enumerate()
        .into_iter()
        .find(|d| d.vendor_id == vendor_id && d.device_id == device_id)
}

fn read_function(bus: u8, device: u8, function: u8) -> Option<PciDevice> {
    let id = config_read32(bus, device, function, 0x00);
    let vendor_id = (id & 0xFFFF) as u16;
    if vendor_id == 0xFFFF {
        return None; // no function present
    }
    let class_reg = config_read32(bus, device, function, 0x08);
    let header = config_read32(bus, device, function, 0x0C);
    Some(PciDevice {
        bus,
        device,
        function,
        vendor_id,
        device_id: (id >> 16) as u16,
        class: (class_reg >> 24) as u8,
        subclass: (class_reg >> 16) as u8,
        prog_if: (class_reg >> 8) as u8,
        header_type: ((header >> 16) & 0x7F) as u8,
    })
}

/// Enumerate every present PCI function across all buses.
pub fn enumerate() -> Vec<PciDevice> {
    let mut out = Vec::new();
    for bus in 0..=255u8 {
        for device in 0..32u8 {
            let Some(f0) = read_function(bus, device, 0) else {
                continue;
            };
            // A multifunction device (header-type bit 7) may have functions 1..8.
            let multifunction = config_read32(bus, device, 0, 0x0C) & 0x0080_0000 != 0;
            out.push(f0);
            if multifunction {
                for function in 1..8u8 {
                    if let Some(f) = read_function(bus, device, function) {
                        out.push(f);
                    }
                }
            }
        }
    }
    out
}

/// A human-readable name for a PCI class code.
pub fn class_name(class: u8) -> &'static str {
    match class {
        0x00 => "Unclassified",
        0x01 => "Mass Storage Controller",
        0x02 => "Network Controller",
        0x03 => "Display Controller",
        0x04 => "Multimedia Controller",
        0x05 => "Memory Controller",
        0x06 => "Bridge",
        0x07 => "Communication Controller",
        0x08 => "System Peripheral",
        0x09 => "Input Device",
        0x0C => "Serial Bus Controller",
        0x0D => "Wireless Controller",
        _ => "Other",
    }
}

#[cfg(test)]
mod tests {
    use super::config_address;

    #[test_case]
    fn config_address_encoding() {
        // Enable bit + bus/device/function/offset fields, offset dword-aligned.
        assert_eq!(config_address(0, 0, 0, 0x00), 0x8000_0000);
        assert_eq!(config_address(0, 0, 0, 0x08), 0x8000_0008);
        assert_eq!(config_address(0, 1, 0, 0x00), 0x8000_0800); // device 1 → bit 11
        assert_eq!(config_address(0, 0, 1, 0x00), 0x8000_0100); // function 1 → bit 8
        assert_eq!(config_address(1, 0, 0, 0x00), 0x8001_0000); // bus 1 → bit 16
                                                                // The low two offset bits are masked off (reads are dword-aligned).
        assert_eq!(config_address(0, 0, 0, 0x0B), 0x8000_0008);
    }
}
