//! Integration test: **`rt`'s no-alloc HTTP/JSON helpers** (Task C2). `/bin/tlsutiltest` exercises
//! `json::escape`, `json::find_string`, `http::parse_status`, `http::body_of`,
//! `http::decode_chunked`, `http::is_chunked`, and `http::request` against known input/output
//! pairs. All of them are pure, fixed-buffer functions — no network needed to test them, just a
//! booted userspace to run the native probe in. It exits 0 only if every assertion holds.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, memory, sched, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("tlsutil::http_json_helpers_pure_roundtrip...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    x86_64::instructions::interrupts::enable();

    memory::install_global(mapper, fa, phys_offset);
    blos::userland::install();

    sched::thread::init_current();
    sched::thread::enable_preemption();

    serial_println!();
    let code = user::run_program("/bin/tlsutiltest", "tlsutiltest").expect("run tlsutiltest");
    assert_eq!(
        code, 0,
        "tlsutiltest reported a failure at step {code} (see /bin/tlsutiltest for the codes)"
    );

    serial_println!(
        "  /bin/tlsutiltest: json::escape/find_string + http::parse_status/body_of/decode_chunked/is_chunked/request all ok"
    );
    serial_println!("tlsutil::http_json_helpers_pure_roundtrip...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
