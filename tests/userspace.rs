//! Integration test: load an ELF, run it in ring 3, service its syscalls, collect its exit code.
//!
//! `user::demo_program` hand-assembles a static ELF whose code does `write(1, msg, len)` then
//! `exit(code)` through `int 0x80`. We load it with the real ELF loader, drop to ring 3, and
//! prove the round trip: the write syscall reached kernel memory (its bytes appear on serial)
//! and `run` returned the program's exit code — which only happens if the ring-3 transition,
//! the `int 0x80` gate, the trap-frame dispatcher, and the exit long-jump all worked.
#![no_std]
#![no_main]

use blos::{allocator, exit_qemu, fs, memory, serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

// Load the demo into the private low-half user region (well clear of `demo_hello`'s
// 0x80_0000_0000). The whole low half is now the process's own — the kernel lives entirely in the
// high half — so any low-half address is a valid load site; 0x80_1000_0000 is just a tidy choice.
const LOAD_VADDR: u64 = 0x80_1000_0000;
const EXIT_CODE: u8 = 42;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("user::elf_ring3_syscall_exit...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap init failed");

    // Build and load a tiny userspace program.
    let elf = user::demo_program(LOAD_VADDR, EXIT_CODE, b"[ring3] hello from userspace!\n");
    let image =
        user::load_elf(&elf, &mut mapper, &mut frame_allocator, phys_offset, "").expect("load_elf");
    assert_eq!(image.entry, LOAD_VADDR, "entry point");

    serial_println!();
    serial_print!("  program says: ");
    // Run it in ring 3. Its write syscall prints between the markers; run returns exit(code).
    let code = user::run(&image);
    assert_eq!(code, EXIT_CODE as u64, "user exit code");

    serial_println!("  ring-3 program exited with code {code}");
    serial_println!("user::elf_ring3_syscall_exit...\t[ok]");

    // Second scenario: exactly the path the shell's `exec` takes — publish the global memory
    // manager, drop an ELF into the filesystem, then load it *from a file* via `with_global`.
    serial_print!("user::exec_from_filesystem...\t");
    memory::install_global(mapper, frame_allocator, phys_offset);
    fs::mkdir_all("/bin").expect("mkdir /bin");
    fs::write("/bin/hello", &user::demo_hello()).expect("write /bin/hello");

    let bytes = fs::read("/bin/hello").expect("read /bin/hello");
    let image2 = memory::with_global(|m, fa, off| user::load_elf(&bytes, m, fa, off, ""))
        .expect("global memory manager installed")
        .expect("valid ELF");
    serial_println!();
    serial_print!("  /bin/hello says: ");
    let code2 = user::run(&image2);
    assert_eq!(code2, 0, "demo_hello exit code");
    serial_println!("  loaded /bin/hello from fs, ran in ring 3, exit {code2}");
    serial_println!("user::exec_from_filesystem...\t[ok]");

    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
