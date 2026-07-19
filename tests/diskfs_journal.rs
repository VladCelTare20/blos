//! Integration test: the on-disk filesystem's **write-ahead journal / crash recovery**. Using a
//! crash-injection hook, we stop a commit at two points and prove the guarantee at each:
//!
//!   * **crash *after* the commit record** — the change is durable in the journal but not yet
//!     applied. Before a remount the on-disk data is still the old value; after `mount` (which
//!     replays the journal) it is the new value. A committed transaction survives a power failure.
//!   * **crash *before* the commit record** — the change is only half-written to the journal. After
//!     `mount` (which discards it) the data is unchanged. An uncommitted transaction is rolled back.
//!
//! Together these show the atomicity guarantee: a crash mid-operation leaves the filesystem in
//! either its old or its new state, never a torn one.
#![no_std]
#![no_main]

extern crate alloc;

use blos::diskfs::{self, CrashPoint};
use blos::{allocator, exit_qemu, memory, serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("diskfs_journal::crash_recovery...\t");

    blos::init();
    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset.into_option().unwrap());
    let mut mapper = unsafe { memory::init(phys_mem_offset) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    assert!(diskfs::available(), "diskfs disk not attached");

    diskfs::format().expect("format");

    // === Scenario 1: crash AFTER the commit record — the committed change must be replayed. ===
    diskfs::write("/a", b"before").expect("write before");
    assert_eq!(diskfs::read("/a").unwrap(), b"before");

    diskfs::set_crash_point(CrashPoint::AfterCommitRecord);
    diskfs::write("/a", b"AFTER!!").expect("write after (journaled)");
    diskfs::set_crash_point(CrashPoint::None);

    // The change is committed to the journal but not yet applied: the live data is still old.
    assert_eq!(
        diskfs::read("/a").unwrap(),
        b"before",
        "a committed-but-unapplied change must not be visible before recovery"
    );
    // Remount replays the journal.
    diskfs::mount().expect("remount");
    assert_eq!(
        diskfs::read("/a").unwrap(),
        b"AFTER!!",
        "a committed change must be replayed after a crash"
    );

    // === Scenario 2: crash BEFORE the commit record — the change must be discarded. ===
    diskfs::write("/b", b"orig").expect("write orig");
    assert_eq!(diskfs::read("/b").unwrap(), b"orig");

    diskfs::set_crash_point(CrashPoint::BeforeCommitRecord);
    diskfs::write("/b", b"garbage-that-should-vanish").expect("write (uncommitted)");
    diskfs::set_crash_point(CrashPoint::None);

    // Remount discards the uncommitted transaction; the data is unchanged.
    diskfs::mount().expect("remount");
    assert_eq!(
        diskfs::read("/b").unwrap(),
        b"orig",
        "an uncommitted change must be rolled back after a crash"
    );

    // The filesystem is still fully usable after recovery.
    diskfs::write("/c", b"still works").expect("write after recovery");
    assert_eq!(diskfs::read("/c").unwrap(), b"still works");

    serial_println!();
    serial_println!("  committed change replayed, uncommitted change discarded — crash-consistent");
    serial_println!("diskfs_journal::crash_recovery...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
