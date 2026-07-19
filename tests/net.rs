//! Integration test: the e1000 driver and the little network stack really talk to the network.
//! QEMU's default user-mode network puts a gateway at 10.0.2.2 that answers ARP and ICMP, so a
//! working driver + ARP + IPv4 + ICMP can resolve the gateway's MAC and ping it — exercising
//! descriptor-ring TX, RX, and DMA end to end.
#![no_std]
#![no_main]

use blos::QemuExitCode;
use blos::{acpi, allocator, apic, exit_qemu, memory, net, serial_print, serial_println};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

fn rdtsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("net::e1000_arp_and_ping_gateway...\t");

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
    apic::init(&acpi, &mut mapper, &mut frame_allocator); // calibrates TSC (for timeouts)

    // Bring up the NIC.
    let found = net::init(&mut mapper, &mut frame_allocator, phys_mem_offset);
    assert!(found, "no e1000 NIC found");
    let mac = net::mac().expect("no MAC");
    assert_ne!(mac, [0u8; 6], "MAC address is all zeros");

    // Wait briefly for the link.
    let hz = apic::tsc_hz();
    let start = rdtsc();
    while !net::link_up() && rdtsc().wrapping_sub(start) < hz {
        core::hint::spin_loop();
    }

    // Resolve the gateway's MAC via ARP.
    let gw_mac = net::arp_resolve(net::GATEWAY_IP).expect("ARP for the gateway timed out");
    assert_ne!(gw_mac, [0u8; 6], "gateway MAC is all zeros");

    // Ping the gateway.
    let ponged = net::ping(net::GATEWAY_IP);
    assert!(ponged, "no ICMP echo reply from the gateway");

    serial_println!();
    serial_println!(
        "  NIC MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, link {}; gateway 10.0.2.2 at \
         {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, ping OK",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        if net::link_up() { "up" } else { "down" },
        gw_mac[0],
        gw_mac[1],
        gw_mac[2],
        gw_mac[3],
        gw_mac[4],
        gw_mac[5],
    );
    serial_println!("net::e1000_arp_and_ping_gateway...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
