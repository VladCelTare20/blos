//! Integration test: the **TCP server** (passive open) over a real loopback path. A server thread
//! accepts a connection, reads a request, and sends a response; a client thread connects to our
//! own address, sends a request, and reads the response — all on one host. Frames to our own MAC
//! loop back through the NIC layer's receive queue, and the queue demuxes by port so the two
//! endpoints don't steal each other's segments. Both run as preemptible kernel threads, so their
//! busy-poll handshakes interleave on a single core.
#![no_std]
#![no_main]

extern crate alloc;

use blos::net::tcp::TcpConnection;
use blos::net::OUR_IP;
use blos::{acpi, allocator, apic, exit_qemu, interrupts, memory, net, sched};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use x86_64::VirtAddr;

const PORT: u16 = 8080;
const RESPONSE: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello from blos\n";

static SERVER_GOT_REQUEST: AtomicBool = AtomicBool::new(false);
static SERVER_DONE: AtomicBool = AtomicBool::new(false);
static CLIENT_RESPONSE_LEN: AtomicUsize = AtomicUsize::new(0);
static CLIENT_OK: AtomicBool = AtomicBool::new(false);
static CLIENT_DONE: AtomicBool = AtomicBool::new(false);

extern "C" fn server() -> ! {
    if let Some(mut conn) = TcpConnection::accept(PORT, 6000) {
        if let Some(req) = conn.recv(3000) {
            if req.starts_with(b"GET ") {
                SERVER_GOT_REQUEST.store(true, Ordering::SeqCst);
            }
            conn.send(RESPONSE);
        }
        conn.close();
    }
    SERVER_DONE.store(true, Ordering::SeqCst);
    sched::thread::exit();
}

extern "C" fn client() -> ! {
    if let Some(mut conn) = TcpConnection::connect(OUR_IP, PORT) {
        conn.send(b"GET / HTTP/1.0\r\n\r\n");
        if let Some(resp) = conn.recv(3000) {
            CLIENT_RESPONSE_LEN.store(resp.len(), Ordering::SeqCst);
            if resp.starts_with(b"HTTP/1.0 200") && resp.ends_with(b"hello from blos\n") {
                CLIENT_OK.store(true, Ordering::SeqCst);
            }
        }
        conn.close();
    }
    CLIENT_DONE.store(true, Ordering::SeqCst);
    sched::thread::exit();
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("tcp_server::loopback_client_server...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    x86_64::instructions::interrupts::enable();
    assert!(net::init(&mut mapper, &mut fa, phys_offset), "no NIC");

    sched::thread::init_current();
    sched::thread::enable_preemption();
    sched::thread::spawn(server);
    sched::thread::spawn(client);

    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    while !(SERVER_DONE.load(Ordering::SeqCst) && CLIENT_DONE.load(Ordering::SeqCst)) {
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 30_000,
            "TCP loopback did not complete (server_done={}, client_done={})",
            SERVER_DONE.load(Ordering::SeqCst),
            CLIENT_DONE.load(Ordering::SeqCst),
        );
        core::hint::spin_loop();
    }

    assert!(
        SERVER_GOT_REQUEST.load(Ordering::SeqCst),
        "server did not receive the request"
    );
    assert!(
        CLIENT_OK.load(Ordering::SeqCst),
        "client did not get the expected response"
    );
    serial_println!();
    serial_println!(
        "  handshake + request/response over loopback; client read {} bytes",
        CLIENT_RESPONSE_LEN.load(Ordering::SeqCst)
    );
    serial_println!("tcp_server::loopback_client_server...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
