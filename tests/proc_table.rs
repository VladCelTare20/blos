//! Integration test: the **pid → process table**. It replaces a fixed `pid % 4096` array (which
//! aliased any two pids 4096 apart) with a reaped map. Two properties matter: distinct processes
//! get their *own* exit codes back (keyed by pid, no aliasing), and the table stays *bounded*
//! under churn (every exited process is reaped, not leaked). We check both.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, fs, memory, sched, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("proc_table::codes_are_per_pid_and_reaped...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);

    let base = user::DEMO_LOAD_ADDR;
    fs::mkdir_all("/bin").expect("mkdir /bin");
    // A handful of programs, each exiting with a distinct code.
    let codes: [u8; 4] = [7, 42, 111, 200];
    for (i, &code) in codes.iter().enumerate() {
        let path = ["/bin/demo0", "/bin/demo1", "/bin/demo2", "/bin/demo3"][i];
        fs::write(path, &user::demo_program(base, code, b"demo\n")).unwrap();
    }

    memory::install_global(mapper, fa, phys_offset);
    blos::userland::install();

    sched::thread::init_current();
    sched::thread::enable_preemption();

    serial_println!();

    // Distinct processes get their own exit codes back — no aliasing across pids.
    for (i, &code) in codes.iter().enumerate() {
        let path = ["/bin/demo0", "/bin/demo1", "/bin/demo2", "/bin/demo3"][i];
        let got = user::run_program(path, "demo").expect("run demo");
        assert_eq!(
            got, code as u64,
            "process {path} should exit with {code}, got {got}"
        );
    }

    // Churn many fire-and-forget orphans; each must be reaped from the table, not leaked.
    let before = user::proc_table_len();
    for _ in 0..40 {
        let pid = user::spawn_orphan("/bin/hello", "hello").expect("spawn orphan");
        while user::process_exit_code(pid).is_none() {
            sched::thread::yield_now();
        }
        for _ in 0..6 {
            sched::thread::yield_now();
            user::reap_dead();
        }
    }
    let after = user::proc_table_len();
    assert!(
        after <= before,
        "process table leaked under churn: {before} -> {after} entries"
    );

    serial_println!(
        "  4 distinct exit codes returned correctly; 40 orphan spawns left the table at {after} entries"
    );
    serial_println!("proc_table::codes_are_per_pid_and_reaped...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
