//! Integration test: a **userspace HTTP server**. `/bin/httpd` runs as a ring-3 process on an
//! application processor, listening on port 8080 through socket syscalls. The kernel, on the boot
//! processor, connects to our own address (loopback), sends an HTTP request, and reads the
//! response the userspace server produced. Server and client run on different cores so their
//! busy-poll handshakes proceed in parallel; the loopback receive queue carries and demuxes the
//! segments. Getting the server's exact HTTP body back proves a real userspace server.
#![no_std]
#![no_main]

extern crate alloc;

use blos::net::tcp::TcpConnection;
use blos::net::OUR_IP;
use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, interrupts, memory, net, percpu, sched, smp};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

const PORT: u16 = 8080;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("user_httpd::userspace_server_serves_kernel_client...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    assert!(net::init(&mut mapper, &mut fa, phys_offset), "no NIC");

    // Full multi-core runtime.
    let num_cpus = acpi.cpu_apic_ids.len();
    let workers = sched::runtime::init(&acpi.cpu_apic_ids, &acpi.numa_affinities);
    for ((index, &apic_id), worker) in acpi.cpu_apic_ids.iter().enumerate().zip(workers) {
        percpu::allocate(index, apic_id as u32, worker, num_cpus);
    }
    let bsp = apic::local::id() as u8;
    let bsp_index = acpi
        .cpu_apic_ids
        .iter()
        .position(|&a| a == bsp)
        .unwrap_or(0);
    percpu::install(bsp_index);
    smp::boot_aps(&acpi, &mut mapper, &mut fa, phys_offset);
    sched::thread::enable_preemption();

    memory::install_global(mapper, fa, phys_offset);
    blos::userland::install();

    // Launch the userspace httpd on an application processor.
    let ap = acpi
        .cpu_apic_ids
        .iter()
        .copied()
        .find(|&a| a != bsp)
        .expect("need an application processor");
    let mut spun = 0u64;
    while sched::thread::runnable_count(ap) == usize::MAX {
        spun += 1;
        assert!(spun < 5_000_000_000, "AP {ap} never started its scheduler");
        core::hint::spin_loop();
    }
    let httpd = memory::with_global(|_m, fa, phys| Process::load(blos::userland::HTTPD, fa, phys))
        .expect("global mem")
        .expect("load httpd");
    httpd.spawn_on(ap);

    serial_println!();
    serial_println!("  httpd spawned on core {ap}; kernel connecting to {OUR_IP:?}:{PORT}");

    // The kernel connects as a client (loopback). Retry a few times to tolerate startup latency.
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    let mut got: Option<alloc::vec::Vec<u8>> = None;
    for _ in 0..10 {
        if let Some(mut conn) = TcpConnection::connect(OUR_IP, PORT) {
            conn.send(b"GET / HTTP/1.0\r\n\r\n");
            let resp = conn.recv(3000);
            conn.close();
            if let Some(data) = resp {
                got = Some(data);
                break;
            }
        }
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 30_000,
            "no response from the userspace httpd"
        );
    }

    let resp = got.expect("no response from the userspace httpd");
    assert!(resp.starts_with(b"HTTP/1.0 200"), "not an HTTP response");
    assert!(
        resp.windows(21).any(|w| w == b"BlOS userspace httpd!"),
        "response body did not come from the userspace httpd"
    );
    serial_println!(
        "  kernel client received {} bytes from the userspace httpd",
        resp.len()
    );
    serial_println!("user_httpd::userspace_server_serves_kernel_client...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
