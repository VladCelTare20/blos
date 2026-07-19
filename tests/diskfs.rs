//! Integration test: the **on-disk filesystem** (`diskfs`) — a real inode/block/directory
//! filesystem on a dedicated disk. We format it, create files and nested directories, write and
//! read back data (including a large file that spills into the single-indirect block), list a
//! directory, overwrite and unlink — then **remount** (re-read the superblock, dropping all cached
//! state) and confirm everything is still there, proving the data really lives in allocated blocks
//! on disk rather than a serialized snapshot.
#![no_std]
#![no_main]

extern crate alloc;

use blos::{allocator, diskfs, exit_qemu, memory, serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("diskfs::real_on_disk_filesystem...\t");

    blos::init();
    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset.into_option().unwrap());
    let mut mapper = unsafe { memory::init(phys_mem_offset) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");

    assert!(diskfs::available(), "diskfs disk (id 2) not attached");

    // Format a fresh filesystem.
    let data_blocks = diskfs::format().expect("format");
    assert!(
        data_blocks > 100,
        "implausibly small filesystem: {data_blocks} blocks"
    );

    // Files.
    diskfs::write("/hello.txt", b"world").expect("write hello");
    assert_eq!(diskfs::read("/hello.txt").unwrap(), b"world");

    // Nested directories.
    diskfs::mkdir("/docs").expect("mkdir docs");
    diskfs::mkdir("/docs/notes").expect("mkdir notes");
    diskfs::write("/docs/notes/todo", b"ship it").expect("write todo");
    assert_eq!(diskfs::read("/docs/notes/todo").unwrap(), b"ship it");
    assert_eq!(diskfs::stat("/docs").unwrap().0, diskfs::Kind::Dir);
    assert_eq!(diskfs::stat("/hello.txt").unwrap().1, 5);

    // A large file that needs the single-indirect block (100_000 bytes > 12 * 4 KiB).
    let big: alloc::vec::Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    diskfs::write("/big.bin", &big).expect("write big");
    assert_eq!(
        diskfs::read("/big.bin").unwrap(),
        big,
        "large file (indirect blocks) mismatch"
    );

    // Directory listing.
    let root: alloc::vec::Vec<_> = diskfs::readdir("/").unwrap();
    assert!(root
        .iter()
        .any(|(n, k)| n == "hello.txt" && *k == diskfs::Kind::File));
    assert!(root
        .iter()
        .any(|(n, k)| n == "docs" && *k == diskfs::Kind::Dir));
    assert!(root.iter().any(|(n, _)| n == "big.bin"));

    // Errors: missing file, non-empty dir removal, duplicate mkdir.
    assert_eq!(diskfs::read("/nope"), Err(diskfs::FsError::NotFound));
    assert_eq!(diskfs::unlink("/docs"), Err(diskfs::FsError::NotEmpty));
    assert_eq!(diskfs::mkdir("/docs"), Err(diskfs::FsError::AlreadyExists));

    // Overwrite (frees old blocks, writes new).
    diskfs::write("/docs/notes/todo", b"changed").expect("overwrite");
    assert_eq!(diskfs::read("/docs/notes/todo").unwrap(), b"changed");

    // --- Remount: drop the cached superblock and re-read it from disk. ---
    diskfs::mount().expect("remount");

    assert_eq!(
        diskfs::read("/hello.txt").unwrap(),
        b"world",
        "file lost across remount"
    );
    assert_eq!(
        diskfs::read("/big.bin").unwrap(),
        big,
        "large file lost across remount"
    );
    assert_eq!(diskfs::read("/docs/notes/todo").unwrap(), b"changed");
    assert!(diskfs::readdir("/")
        .unwrap()
        .iter()
        .any(|(n, _)| n == "docs"));

    // Unlink after remount.
    diskfs::unlink("/hello.txt").expect("unlink");
    assert!(!diskfs::exists("/hello.txt"));
    assert!(!diskfs::readdir("/")
        .unwrap()
        .iter()
        .any(|(n, _)| n == "hello.txt"));

    serial_println!();
    serial_println!(
        "  formatted a {data_blocks}-block fs; files/dirs, a 100 KB indirect-block file, listing, \
         overwrite, unlink, and remount-persistence all correct"
    );
    serial_println!("diskfs::real_on_disk_filesystem...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
