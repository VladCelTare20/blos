//! Integration test: **multi-user login**. We seed `/etc/passwd` with a user `alice` (password
//! hashed with SHA-256), then feed `/bin/login` a session: her username + password, then a shell
//! command `whoami /tmp/who` and `exit`. The proof is the full privilege chain working end to end —
//! login authenticates as root, forks, `setuid`s to alice (uid 1000), runs her shell, and the
//! shell runs `whoami`, which maps uid 1000 back to `alice` and writes it out. So `/tmp/who ==
//! "alice"` can only happen if authentication, the fork, the uid drop, and the passwd lookup all
//! worked.
#![no_std]
#![no_main]

extern crate alloc;

use blos::process::Process;
use blos::{acpi, allocator, apic, crypto, exit_qemu, fs, interrupts, memory, percpu, sched, smp};
use blos::{serial_print, serial_println, task, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

fn scancode_for(c: u8) -> u8 {
    match c {
        b'a' => 0x1E,
        b'b' => 0x30,
        b'c' => 0x2E,
        b'd' => 0x20,
        b'e' => 0x12,
        b'f' => 0x21,
        b'g' => 0x22,
        b'h' => 0x23,
        b'i' => 0x17,
        b'j' => 0x24,
        b'k' => 0x25,
        b'l' => 0x26,
        b'm' => 0x32,
        b'n' => 0x31,
        b'o' => 0x18,
        b'p' => 0x19,
        b'q' => 0x10,
        b'r' => 0x13,
        b's' => 0x1F,
        b't' => 0x14,
        b'u' => 0x16,
        b'v' => 0x2F,
        b'w' => 0x11,
        b'x' => 0x2D,
        b'y' => 0x15,
        b'z' => 0x2C,
        b'/' => 0x35,
        b' ' => 0x39,
        b'\n' => 0x1C,
        _ => 0,
    }
}

fn type_str(s: &str) {
    for &b in s.as_bytes() {
        let sc = scancode_for(b);
        assert!(sc != 0, "no scancode for {:?}", b as char);
        task::keyboard::inject_scancode(sc);
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("login::authenticate_and_run_shell_as_user...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);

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
    blos::userland::install();
    fs::mkdir_all("/home/alice").expect("mkdir home");
    fs::mkdir_all("/tmp").expect("mkdir tmp");

    // /etc/passwd: alice, password "secret", uid 1000, home /home/alice.
    let hash = crypto::to_hex(&crypto::sha256(b"secret"));
    let passwd = alloc::format!("alice:{hash}:1000:/home/alice\n");
    fs::mkdir_all("/etc").expect("mkdir etc");
    fs::write("/etc/passwd", passwd.as_bytes()).expect("write passwd");

    // The session: log in as alice, then have her shell run `whoami` and exit.
    type_str("alice\nsecret\nwhoami /tmp/who\nexit\n");

    let login = memory::with_global(|_m, fa, phys| Process::load(blos::userland::LOGIN, fa, phys))
        .expect("global mem")
        .expect("load /bin/login");
    let _pid = login.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        if let Ok(who) = fs::read("/tmp/who") {
            assert_eq!(
                who, b"alice",
                "the shell did not run as the authenticated user"
            );
            serial_println!("  login authenticated alice, dropped to uid 1000, and ran her shell");
            serial_println!("login::authenticate_and_run_shell_as_user...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 40_000,
            "login flow never produced /tmp/who"
        );
        // Yield so login (and the shell it forks) actually get the CPU, and reap any exited
        // orphan processes in the chain.
        user::reap_dead();
        sched::thread::yield_now();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
