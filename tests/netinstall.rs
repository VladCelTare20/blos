//! Integration test: **install a program over the network and run it.** A `/bin/serve` process on
//! one core offers `/bin/hello` over TCP; a `/bin/get` client on another core downloads it to
//! `/tmp/hello.dl`; we confirm the bytes are identical to the original and then *run the downloaded
//! copy* — proving BlOS can fetch a real ELF off the network, byte-exact, and execute it. This is
//! the concrete answer to "can I install software the OS wasn't built with".
#![no_std]
#![no_main]

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, fs, memory, percpu, sched, smp, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("netinstall::download_a_program_and_run_it...\t");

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
    fs::mkdir_all("/tmp").expect("mkdir /tmp");

    // The server runs on an application processor (the get client will run on the BSP; a userspace
    // client + server must be on different cores).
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
    let serve = memory::with_global(|_m, fa, phys| {
        Process::load_with_args(blos::userland::SERVE, "serve 9000 /bin/hello", fa, phys)
    })
    .expect("mem")
    .expect("load serve");
    serve.spawn_on(ap);

    serial_println!();
    // Download /bin/hello from the server (10.0.2.15 is our own address; the stack loops it back).
    let code = user::run_program("/bin/get", "get 10.0.2.15 9000 /tmp/hello.dl").expect("run get");
    assert_eq!(code, 0, "get did not download the file cleanly");

    // The downloaded bytes must be identical to the original program.
    let original = fs::read("/bin/hello").expect("read /bin/hello");
    let downloaded = fs::read("/tmp/hello.dl").expect("read /tmp/hello.dl");
    assert_eq!(
        downloaded,
        original,
        "downloaded {} bytes but they differ from the {}-byte original",
        downloaded.len(),
        original.len()
    );

    // The clincher: run the program we downloaded off the network.
    let run = user::run_program("/tmp/hello.dl", "hello.dl").expect("run downloaded program");
    assert_eq!(run, 0, "the downloaded program did not run cleanly");

    serial_println!(
        "  downloaded /bin/hello ({} bytes) over TCP, byte-exact, and ran it",
        original.len()
    );
    serial_println!("netinstall::download_a_program_and_run_it...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
