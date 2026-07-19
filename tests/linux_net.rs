//! Integration test: the **Linux socket ABI** (P7). Boots the NIC + net stack, runs a native TCP
//! server thread, then launches an unmodified static-musl Linux client (`tests/fixtures/linux_net`)
//! that `socket()`/`connect()`/`write()`/`read()`s to the guest's own address (a loopback path
//! through the e1000). The client prints `NET-OK <response>` with the bytes the server sent —
//! proving a Linux program can open a TCP connection and exchange data. This is the basis for
//! downloading software over the network.
#![no_std]
#![no_main]

extern crate alloc;

use blos::net::tcp::TcpConnection;
use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, fs, interrupts, memory, net, percpu, sched, smp};
use blos::{serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

static LINUX_NET: &[u8] = include_bytes!("fixtures/linux_net");

const PORT: u16 = 8087;
const RESPONSE: &[u8] = b"blosnet-reply\n";

extern "C" fn server() -> ! {
    // Serve repeatedly so the port is always accepting while the client retries its connect.
    loop {
        if let Some(mut conn) = TcpConnection::accept(PORT, 3_000) {
            let _ = conn.recv(3_000);
            conn.send(RESPONSE);
            conn.close();
        }
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("linux_net::tcp_client...\t");

    blos::init();
    let boot_info: &'static BootInfo = boot_info;
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    // Bring up the NIC before the frame allocator/mapper are handed to the global (net::init needs
    // them to map the e1000's DMA rings).
    assert!(net::init(&mut mapper, &mut fa, phys_offset), "no NIC");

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
    sched::thread::init_current();
    sched::thread::enable_preemption();
    memory::install_global(mapper, fa, phys_offset);

    // Run the server on an application processor so it makes progress *in parallel* with the client:
    // the client's blocking `connect`/`read` syscalls busy-poll the NIC, so a co-located server
    // would starve. Wait for the AP's scheduler to come up before handing it the server.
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
    sched::thread::spawn_on(ap, server);

    fs::mkdir_all("/bin").expect("mkdir /bin");
    fs::write("/bin/net", LINUX_NET).expect("stage /bin/net");

    blos::linux::enable_tap();
    let prog = memory::with_global(|_m, fa, phys| {
        Process::load_linux(LINUX_NET, &["net"], &["PATH=/bin"], "/bin/net", fa, phys)
    })
    .expect("global mem")
    .expect("load the static-musl client");
    let _pid = prog.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        let out = blos::linux::tap();
        if find(&out, b"NET-OK") && find(&out, b"blosnet-reply") {
            let text = core::str::from_utf8(&out).unwrap_or("<binary>");
            for line in text.lines().filter(|l| !l.is_empty()) {
                serial_println!("  {}", line);
            }
            serial_println!("linux_net::tcp_client...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            !find(&out, b"NET-FAIL"),
            "the Linux TCP client reported failure: {:?}",
            core::str::from_utf8(&out).unwrap_or("<binary>")
        );
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 120_000,
            "the Linux TCP client did not complete (out: {:?})",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        user::reap_dead();
        sched::thread::yield_now();
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
