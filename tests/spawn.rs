//! Integration test: a userspace process spawns another userspace process.
//!
//! `/bin/child` prints a message and exits with a distinctive code. The parent program calls
//! `SYS_SPAWN("/bin/child")`, which loads the child into its *own* isolated address space, runs
//! it in ring 3 nested inside the parent's syscall, and returns the child's exit code — with
//! which the parent then exits. Seeing the child's output and the code propagate all the way out
//! proves the process hierarchy: separate address spaces, nested ring-3 execution, exit plumbing.
#![no_std]
#![no_main]

use blos::process::Process;
use blos::{allocator, exit_qemu, fs, memory, serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

const CHILD_EXIT: u8 = 7;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("spawn::process_launches_process...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    // Process::load / SYS_SPAWN allocate frames via the global memory manager.
    memory::install_global(mapper, fa, phys_offset);

    let base = user::DEMO_LOAD_ADDR;

    // The child: prints, then exits with a distinctive code.
    fs::mkdir_all("/bin").expect("mkdir /bin");
    fs::write(
        "/bin/child",
        &user::demo_program(base, CHILD_EXIT, b"[child] launched by another process\n"),
    )
    .expect("seed child");

    // The parent: spawns /bin/child and exits with whatever the child returned.
    let parent = memory::with_global(|_m, fa, phys| {
        Process::load(&user::demo_spawn(base, b"/bin/child"), fa, phys)
    })
    .expect("global mem")
    .expect("load parent");

    serial_println!();
    serial_print!("  parent runs, child prints: ");
    let code = parent.run();
    assert_eq!(
        code, CHILD_EXIT as u64,
        "parent exits with the child's code, propagated through spawn"
    );

    serial_println!("  child exit {code} propagated out through the parent");
    serial_println!("spawn::process_launches_process...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
