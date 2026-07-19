//! Integration test: the filesystem persists to disk and reloads. Create a tree, `save()` it to
//! the scratch disk, wipe the in-memory filesystem, then `load()` it back and verify the tree —
//! and that a change made after saving is discarded by the reload (proving it came from disk).
#![no_std]
#![no_main]

use blos::{allocator, blockfs, exit_qemu, fs, memory, serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("blockfs::persist_and_reload...\t");

    blos::init();
    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset.into_option().unwrap());
    let mut mapper = unsafe { memory::init(phys_mem_offset) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap init failed");

    assert!(blockfs::available(), "scratch disk not attached");

    // Build a small tree.
    fs::mkdir_all("/docs/notes").expect("mkdir");
    fs::write("/readme.txt", b"hello from blos").expect("write readme");
    fs::write("/docs/notes/todo.txt", b"ship the OS").expect("write todo");
    let bytes = blockfs::save().expect("save");

    // Make a post-save change that a reload must discard.
    fs::write("/readme.txt", b"CHANGED - should be gone after load").expect("overwrite");
    fs::write("/scratch.tmp", b"ephemeral").expect("write tmp");

    // Reload from disk.
    let read = blockfs::load().expect("load");
    assert_eq!(read, bytes, "loaded byte count differs from saved");

    // The tree is exactly what was saved.
    assert_eq!(fs::read("/readme.txt").unwrap(), b"hello from blos");
    assert_eq!(fs::read("/docs/notes/todo.txt").unwrap(), b"ship the OS");
    assert!(fs::stat("/docs/notes").unwrap().kind == fs::FileKind::Dir);
    assert!(
        !fs::exists("/scratch.tmp"),
        "post-save file survived reload"
    );

    serial_println!();
    serial_println!(
        "  saved {bytes} bytes, reloaded {read}; tree restored, post-save changes discarded"
    );
    serial_println!("blockfs::persist_and_reload...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
