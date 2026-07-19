//! Integration test: **an installed program survives a reboot.** We lay down the baked-in base,
//! "install" a program the kernel wasn't built with (`/bin/greet`) plus a user file, `sync` them
//! to disk, then *simulate a reboot* by wiping the in-memory filesystem and running the real boot
//! path ([`blos::boot_filesystem`]). Afterwards the installed program and the user file are back —
//! restored from disk, not the kernel image — and we **run the persisted program** to prove it is a
//! real, executable install. A change made *after* the sync is gone, proving the state came from
//! disk. This is the durability half of "install software the OS wasn't built with".
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, blockfs, exit_qemu, fs, memory, percpu, sched, smp, user};
use blos::{serial_print, serial_println, userland, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("persist::installed_program_survives_reboot...\t");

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

    assert!(blockfs::available(), "scratch disk not attached");

    // --- This session: lay down the base, then install a program + a user file on top of it. ---
    fs::restore(&[]); // start from a known-empty filesystem, as a fresh boot would
    userland::install();
    fs::mkdir_all("/home").expect("mkdir /home");
    fs::mkdir_all("/tmp").expect("mkdir /tmp");
    // A real ELF under a name the kernel does *not* bake in — this is a runtime "install".
    fs::write("/bin/greet", userland::HELLO).expect("install /bin/greet");
    fs::write("/home/note.txt", b"persist me").expect("write note");

    // Persist. The overlay must hold only what we added, not the ~19 baked-in base programs — so a
    // sync is cheap and the kernel's own binaries are never stored stale on disk.
    let saved = blockfs::save().expect("sync to disk");
    assert!(
        saved < 100_000,
        "overlay is {saved} bytes — the baked-in base programs were not excluded"
    );

    // A change made *after* the sync must not survive the reboot (proves state comes from disk).
    fs::write("/tmp/ephemeral", b"gone after reboot").expect("write ephemeral");

    // --- Simulate a reboot: the in-memory filesystem is gone; only the disk persists. ---
    fs::restore(&[]);
    let restored = blos::boot_filesystem().expect("boot restored the persisted overlay");
    assert_eq!(
        restored, saved,
        "restored byte count differs from what was synced"
    );

    // The install and the user file are back — from disk.
    assert_eq!(
        fs::read("/bin/greet").expect("greet missing after reboot"),
        userland::HELLO,
        "the installed program did not persist byte-exact"
    );
    assert_eq!(
        fs::read("/home/note.txt").expect("note missing after reboot"),
        b"persist me",
        "the user file did not persist"
    );
    // A baked-in program is present too (re-installed fresh from the kernel, not from disk).
    assert!(
        fs::exists("/bin/hello"),
        "base program missing after reboot"
    );
    // The post-sync change is gone.
    assert!(
        !fs::exists("/tmp/ephemeral"),
        "a change made after sync survived the reboot"
    );

    serial_println!();
    // The clincher: run the program we installed last session and persisted across the reboot.
    let code = user::run_program("/bin/greet", "greet").expect("run persisted program");
    assert_eq!(code, 0, "the persisted program did not run cleanly");

    serial_println!("  installed /bin/greet ({saved}-byte overlay), rebooted, and ran it");
    serial_println!("persist::installed_program_survives_reboot...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
