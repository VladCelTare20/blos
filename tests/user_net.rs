//! Integration test: **userspace networking**. Ring-3 programs reach the network through socket
//! syscalls over the kernel's TCP/IP stack. Pinging the SLIRP gateway (10.0.2.2) is served
//! locally by QEMU, so a userspace `ping` succeeding is a hard assertion. DNS resolution and a TCP
//! fetch need upstream connectivity; they are run and reported best-effort, like the kernel
//! transport test.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, fs, memory, net, sched, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("user_net::userspace_pings_the_gateway...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    // Bring up the NIC *before* the mapper is moved into the global manager.
    assert!(net::init(&mut mapper, &mut fa, phys_offset), "no NIC");

    memory::install_global(mapper, fa, phys_offset);
    blos::userland::install();
    let _ = fs::mkdir_all("/etc");

    sched::thread::init_current();
    sched::thread::enable_preemption();

    serial_println!();

    // Hard assertion: userspace pings the gateway, which QEMU answers locally.
    serial_print!("  $ ping 10.0.2.2  -> ");
    let code = user::run_program("/bin/ping", "ping 10.0.2.2").expect("run ping");
    assert_eq!(code, 0, "userspace ping of the gateway failed");

    // Best-effort: DNS + a real TCP fetch through the userspace socket syscalls.
    serial_print!("  $ nslookup example.com  -> ");
    let _ = user::run_program("/bin/nslookup", "nslookup example.com");
    serial_print!("  $ fetch 1.1.1.1  -> ");
    let _ = user::run_program("/bin/fetch", "fetch 1.1.1.1");

    serial_println!("user_net::userspace_pings_the_gateway...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
