//! Integration test: **the `pkg` package manager installs verified software over the network.** A
//! `repod` server on one core hosts a two-package repository — a good package and a *tampered* one
//! whose bytes don't match the SHA-256 recorded in the index. On another core we drive `pkg`:
//!
//!   * `pkg install greeter` downloads the package, verifies its size + SHA-256 against the index,
//!     installs it to `/bin/greeter`, records a manifest under `/var/pkg`, and persists it. We then
//!     **run the installed program** — proof it is a real, executable install.
//!   * `pkg install tampered` must **refuse**: the download's hash won't match, so nothing is
//!     written to `/bin`. This is the security guarantee — the OS never installs unverified bytes.
//!
//! Together these show a genuine "install things from a repository" flow with integrity checking.
#![no_std]
#![no_main]

extern crate alloc;

use blos::process::Process;
use blos::{acpi, allocator, apic, crypto, exit_qemu, fs, memory, percpu, sched, smp, user};
use blos::{serial_print, serial_println, userland, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("pkg::install_verified_software_over_network...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    assert!(blos::net::init(&mut mapper, &mut fa, phys_offset), "no NIC");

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
    fs::mkdir_all("/etc/pkg").expect("mkdir /etc/pkg");

    // --- Build a package repository on disk. `greeter` is a real ELF (the `hello` program under a
    // new name); the index records its true size + SHA-256. `tampered` shares the same bytes but
    // the index lists a deliberately wrong hash, so `pkg` must reject it. ---
    fs::mkdir_all("/srv/repo").expect("mkdir /srv/repo");
    let payload = userland::HELLO;
    let good_hash = crypto::to_hex(&crypto::sha256(payload));
    fs::write("/srv/repo/greeter", payload).expect("write greeter");
    fs::write("/srv/repo/tampered", payload).expect("write tampered");
    // Flip the first hex digit to a *different* value, so the recorded hash cannot match the
    // served bytes' real hash (flipping to a fixed 'f' would be a no-op when the hash already
    // starts with 'f' — which it can, depending on the exact program bytes).
    let flipped = if good_hash.starts_with('0') { '1' } else { '0' };
    let bad_hash = alloc::format!("{flipped}{}", &good_hash[1..]);
    let index = alloc::format!(
        "greeter 1.0 {} {}\ntampered 6.6 {} {}\n",
        payload.len(),
        good_hash,
        payload.len(),
        bad_hash,
    );
    fs::write("/srv/repo/index", index.as_bytes()).expect("write index");

    // Point pkg at our repo (our own address, looped back through the stack).
    fs::write("/etc/pkg/repo", b"10.0.2.15 9100").expect("write repo config");

    // Start the repository server on an application processor.
    let ap = acpi
        .cpu_apic_ids
        .iter()
        .copied()
        .find(|&a| a != bsp)
        .expect("need an AP");
    let mut spun = 0u64;
    while sched::thread::runnable_count(ap) == usize::MAX {
        spun += 1;
        assert!(spun < 5_000_000_000, "AP never scheduled");
        core::hint::spin_loop();
    }
    let repod = memory::with_global(|_m, fa, phys| {
        Process::load_with_args(userland::REPOD, "repod 9100 /srv/repo", fa, phys)
    })
    .expect("mem")
    .expect("load repod");
    repod.spawn_on(ap);

    serial_println!();

    // --- Install the good package, then run it. ---
    let code = user::run_program("/bin/pkg", "pkg install greeter").expect("run pkg install");
    assert_eq!(code, 0, "pkg install greeter failed");
    assert!(fs::exists("/bin/greeter"), "greeter was not installed");
    assert_eq!(
        fs::read("/bin/greeter").unwrap(),
        payload,
        "installed greeter differs from the repository payload"
    );
    assert!(fs::exists("/var/pkg/greeter"), "no manifest recorded");
    // The clincher: the freshly-installed program runs.
    let run = user::run_program("/bin/greeter", "greeter").expect("run installed program");
    assert_eq!(run, 0, "the installed program did not run cleanly");

    // --- The tampered package must be refused, leaving nothing behind in /bin. ---
    let bad = user::run_program("/bin/pkg", "pkg install tampered").expect("run pkg install");
    assert_ne!(bad, 0, "pkg installed a package whose hash did not match!");
    assert!(
        !fs::exists("/bin/tampered"),
        "a tampered package was written to /bin"
    );

    serial_println!(
        "  installed + ran a verified package; rejected a tampered one (sha256 {}…)",
        &good_hash[..12]
    );
    serial_println!("pkg::install_verified_software_over_network...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
