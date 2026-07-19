//! Integration test: a **concurrent process model** — spawn + wait. A parent process launches
//! two child processes with `SYS_SPAWN_ASYNC` (each runs alongside it, in its own address space),
//! then `SYS_WAIT`s for each and exits with the sum of their exit codes. The children only make
//! progress because the parent yields the CPU while waiting, and the parent can only produce the
//! correct sum if it actually collected both children's results — so the final exit code proves
//! the whole orchestration worked.
#![no_std]
#![no_main]

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, fs, interrupts, memory, sched, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

const CHILD_A: u8 = 10;
const CHILD_B: u8 = 20;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("user_wait::parent_spawns_and_waits...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    x86_64::instructions::interrupts::enable();

    let base = user::DEMO_LOAD_ADDR;
    fs::mkdir_all("/bin").expect("mkdir /bin");
    fs::write(
        "/bin/childA",
        &user::demo_program(base, CHILD_A, b"[childA] running\n"),
    )
    .unwrap();
    fs::write(
        "/bin/childB",
        &user::demo_program(base, CHILD_B, b"[childB] running\n"),
    )
    .unwrap();

    memory::install_global(mapper, fa, phys_offset);
    let parent_elf = user::demo_spawn_wait(base, b"/bin/childA", b"/bin/childB");
    let parent = memory::with_global(|_m, fa, phys| Process::load(&parent_elf, fa, phys))
        .expect("global mem")
        .expect("load parent");

    sched::thread::init_current();
    let parent_pid = parent.spawn(); // preemptible userspace thread
    sched::thread::enable_preemption();

    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        if let Some(code) = user::process_exit_code(parent_pid) {
            assert_eq!(
                code,
                (CHILD_A + CHILD_B) as u64,
                "parent should exit with the sum of both children's codes"
            );
            serial_println!();
            serial_println!(
                "  parent (pid {parent_pid}) spawned two children and waited; exit = {code} = {CHILD_A} + {CHILD_B}"
            );
            serial_println!("user_wait::parent_spawns_and_waits...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        if interrupts::TICKS
            .load(Ordering::Relaxed)
            .wrapping_sub(tick_start)
            > 20_000
        {
            panic!("parent never finished: spawn/wait orchestration failed");
        }
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
