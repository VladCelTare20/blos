//! Integration test: the transport layer against QEMU's user network. DHCP is fully served by
//! SLIRP (no external network needed), so acquiring a lease is a hard assertion. DNS and a live
//! TCP fetch depend on the host having upstream connectivity; they are attempted and reported,
//! and asserted only if they get through — the framing itself is covered by unit tests.
#![no_std]
#![no_main]

extern crate alloc;

use blos::net::{dhcp, dns, tcp};
use blos::QemuExitCode;
use blos::{acpi, allocator, apic, exit_qemu, memory, net, serial_print, serial_println};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("transport::dhcp_dns_tcp...\t");

    blos::init();
    let phys_mem_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_mem_offset)) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap init failed");
    let acpi = acpi::discover_at(
        boot_info.physical_memory_offset.into_option().unwrap(),
        boot_info.rsdp_addr.into_option(),
    )
    .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut frame_allocator);
    assert!(
        net::init(&mut mapper, &mut frame_allocator, phys_mem_offset),
        "no NIC"
    );

    serial_println!();

    // DHCP — served entirely by SLIRP, so this must succeed and hand us the standard lease.
    let lease = dhcp::acquire().expect("DHCP did not complete");
    serial_println!(
        "  DHCP lease: ip {}.{}.{}.{}  gw {}.{}.{}.{}  dns {}.{}.{}.{}",
        lease.ip[0],
        lease.ip[1],
        lease.ip[2],
        lease.ip[3],
        lease.gateway[0],
        lease.gateway[1],
        lease.gateway[2],
        lease.gateway[3],
        lease.dns[0],
        lease.dns[1],
        lease.dns[2],
        lease.dns[3],
    );
    assert_eq!(lease.ip, [10, 0, 2, 15], "unexpected DHCP address");
    assert_eq!(lease.gateway, net::GATEWAY_IP, "unexpected gateway");

    // DNS — best-effort (needs an upstream resolver behind SLIRP).
    match dns::resolve("example.com") {
        Some(ip) => {
            serial_println!(
                "  DNS example.com -> {}.{}.{}.{}",
                ip[0],
                ip[1],
                ip[2],
                ip[3]
            );
            assert_ne!(ip, [0, 0, 0, 0], "DNS returned 0.0.0.0");
        }
        None => serial_println!("  DNS: no upstream response (skipped)"),
    }

    // TCP — best-effort DNS-over-TCP to 1.1.1.1:53 (needs upstream connectivity via SLIRP NAT).
    match tcp::TcpConnection::connect([1, 1, 1, 1], 53) {
        Some(mut conn) => {
            let query = dns::build_query(0x4242, "example.com");
            let mut framed = alloc::vec::Vec::with_capacity(2 + query.len());
            framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
            framed.extend_from_slice(&query);
            conn.send(&framed);
            let reply = conn.recv(3000);
            conn.close();
            match reply {
                Some(data) => {
                    serial_println!("  TCP 1.1.1.1:53 connected, {} bytes back", data.len());
                    assert!(data.len() > 2, "TCP DNS reply too short");
                }
                None => serial_println!("  TCP connected but no data (skipped)"),
            }
        }
        None => serial_println!("  TCP 1.1.1.1:53: no route/handshake (skipped)"),
    }

    serial_println!("transport::dhcp_dns_tcp...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
