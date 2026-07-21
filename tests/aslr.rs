//! Integration test: **ASLR** (address-space layout randomization). User programs are now
//! position-independent executables that the loader relocates to a random base at each exec. We run
//! `/bin/aslrprobe` several times — each writes its own runtime load address to a file — and confirm
//! the address **changes between runs** (and always lands inside the user window). A working
//! relocation + randomization is the only way distinct, valid addresses appear; a broken relocation
//! would instead crash the program (a nonzero exit or a fault).
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;
use blos::{acpi, allocator, apic, exit_qemu, fs, memory, sched, serial_print};
use blos::{serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("aslr::load_address_is_randomized...\t");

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
    fs::mkdir_all("/tmp").expect("mkdir /tmp");
    sched::thread::init_current();
    sched::thread::enable_preemption();

    // Run the probe several times; each writes its randomized load address as 16 hex digits.
    let mut addrs: Vec<u64> = Vec::new();
    for i in 0..5 {
        let path = format!("/tmp/aslr{i}");
        let code =
            user::run_program("/bin/aslrprobe", &format!("aslrprobe {path}")).expect("run probe");
        assert_eq!(
            code, 0,
            "aslrprobe exited nonzero (relocation likely broke the program)"
        );
        let content = fs::read(&path).expect("probe wrote no output");
        addrs.push(parse_hex(&content));
    }

    // Every reported address (the runtime address of a function = base + fixed offset) must fall
    // inside the PIE placement window (L4[1], `0x80_0000_0000..0x100_0000_0000`) — the loader
    // randomizes each image's base there (see `aslr_base`), so placement is what this bounds. The
    // whole low half is private to the process now; the high half is the kernel's.
    for &a in &addrs {
        assert!(
            (0x80_0000_0000..0x100_0000_0000).contains(&a),
            "load address {a:#x} is outside the user window"
        );
    }
    // ASLR: across runs the base must actually move.
    let distinct = addrs.iter().filter(|&&a| a != addrs[0]).count();
    assert!(
        distinct >= 1,
        "the load address never changed across execs — ASLR is not working: {addrs:#x?}"
    );

    serial_println!();
    serial_println!("  5 execs, load addresses {addrs:#x?} — randomized + relocated correctly");
    serial_println!("aslr::load_address_is_randomized...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

/// Parse up to 16 lowercase-hex digits into a u64.
fn parse_hex(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in bytes {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => continue,
        };
        v = (v << 4) | d as u64;
    }
    v
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
