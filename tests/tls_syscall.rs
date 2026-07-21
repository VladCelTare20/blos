//! Integration test: the per-pid TLS session table (`src/tls/session.rs`) and the
//! `TcpTransport` record-reassembly logic that backs the `SYS_TLS_*` syscalls.
//!
//! Both pieces are exercised deterministically, with **no real network**:
//!  - Table semantics run against `Session::for_test`, a session backed by a stub client (any
//!    `send` succeeds, `recv` returns empty, `close` no-ops) — enough to prove handle
//!    allocation, per-pid ownership, `close_owned_by`, and the `MAX_SESSIONS` capacity cap,
//!    without a live TCP/TLS connection.
//!  - Reassembly runs against `session::reassemble`, the pure buffer-splitting function
//!    `TcpTransport::recv` loops on — fed synthetic TLS-record-shaped byte segments directly, no
//!    mock transport needed.
//!
//! (The real end-to-end network path — DNS → TCP → TLS handshake over a live socket — is
//! exercised by the live smoke test in C4.)
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use blos::tls::session::{self, Session};
use blos::QemuExitCode;
use blos::{acpi, allocator, apic, exit_qemu, memory, serial_print, serial_println};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    blos::init();
    let phys_off = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_off)) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap init failed");
    let acpi = acpi::discover_at(phys_off, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut frame_allocator);

    test_handles_distinct_and_never_reused();
    test_ownership_mismatch_denies_io();
    test_close_owned_by_scopes_to_pid();
    test_session_table_caps_at_max_sessions();
    test_reassemble_split_across_segments();
    test_reassemble_coalesced_records();
    test_reassemble_truncated_never_panics();

    exit_qemu(QemuExitCode::Success);
}

/// Test A: two sessions get distinct handles, and a handle is never reused even after its
/// session is closed and removed.
fn test_handles_distinct_and_never_reused() {
    serial_print!("tls_syscall::handles_distinct_and_never_reused...\t");

    let pid = 9001u64;
    let h1 = session::insert(Session::for_test(pid)).expect("table has room");
    let h2 = session::insert(Session::for_test(pid)).expect("table has room");
    assert_ne!(h1, h2, "two sessions must get distinct handles");

    // Close h1, freeing its slot, then insert a third session: its handle must still never
    // collide with h1 (the never-reused guarantee — a stale slot handed to another caller was
    // the exact M4 socket bug this handle scheme fixes).
    session::close(h1, pid);
    let h3 = session::insert(Session::for_test(pid)).expect("table has room");
    assert_ne!(h3, h1, "a freed handle must never be reused");
    assert_ne!(h3, h2, "a freed handle must never be reused");

    // Clean up.
    session::close(h2, pid);
    session::close(h3, pid);

    serial_println!("[ok]");
}

/// Test B: `send`/`recv`/`close` against the correct pid work; against any other pid they leave
/// the session untouched and report failure/no-op.
fn test_ownership_mismatch_denies_io() {
    serial_print!("tls_syscall::ownership_mismatch_denies_io...\t");

    let owner = 42u64;
    let intruder = 43u64;
    let before = session::session_count();
    let handle = session::insert(Session::for_test(owner)).expect("table has room");

    // Wrong pid: send/recv report failure, close is a no-op — the session must still be there.
    assert_eq!(
        session::send(handle, intruder, b"hello"),
        None,
        "send with the wrong pid must be denied"
    );
    assert_eq!(
        session::recv(handle, intruder, 0),
        None,
        "recv with the wrong pid must be denied"
    );
    session::close(handle, intruder);
    assert_eq!(
        session::session_count(),
        before + 1,
        "a mismatched close must not remove the session"
    );

    // Right pid: send/recv succeed against the stub.
    assert_eq!(
        session::send(handle, owner, b"hello"),
        Some(5),
        "send with the correct pid must succeed"
    );
    assert_eq!(
        session::recv(handle, owner, 0),
        Some(Vec::new()),
        "recv with the correct pid must succeed"
    );

    // Right pid close actually removes it; every further access (even from the owner) is gone.
    session::close(handle, owner);
    assert_eq!(
        session::session_count(),
        before,
        "close must remove the session"
    );
    assert_eq!(
        session::send(handle, owner, b"x"),
        None,
        "a closed handle must be gone even for the former owner"
    );

    serial_println!("[ok]");
}

/// Test C: `close_owned_by(pid)` drops exactly that pid's sessions and leaves every other pid's
/// sessions open.
fn test_close_owned_by_scopes_to_pid() {
    serial_print!("tls_syscall::close_owned_by_scopes_to_pid...\t");

    let doomed = 7001u64;
    let survivor = 7002u64;
    let before = session::session_count();

    let d1 = session::insert(Session::for_test(doomed)).expect("table has room");
    let d2 = session::insert(Session::for_test(doomed)).expect("table has room");
    let s1 = session::insert(Session::for_test(survivor)).expect("table has room");
    assert_eq!(session::session_count(), before + 3);

    session::close_owned_by(doomed);

    assert_eq!(
        session::session_count(),
        before + 1,
        "only the doomed pid's two sessions should be dropped"
    );
    assert_eq!(
        session::send(d1, doomed, b"x"),
        None,
        "doomed session 1 gone"
    );
    assert_eq!(
        session::send(d2, doomed, b"x"),
        None,
        "doomed session 2 gone"
    );
    assert_eq!(
        session::send(s1, survivor, b"x"),
        Some(1),
        "the survivor's session must be untouched"
    );

    // Clean up.
    session::close_owned_by(survivor);
    assert_eq!(session::session_count(), before);

    serial_println!("[ok]");
}

/// Test D: the table refuses an insert once it already holds [`session::MAX_SESSIONS`] entries —
/// the kernel-DoS cap mirroring `net::socket`'s `MAX_SOCKETS` (without it, looping
/// `SYS_TLS_CONNECT` could pin unbounded sessions in the shared kernel heap) — and closing one
/// open session frees exactly one slot for the next insert.
fn test_session_table_caps_at_max_sessions() {
    serial_print!("tls_syscall::session_table_caps_at_max_sessions...\t");

    let pid = 5001u64;
    let before = session::session_count();
    // Fill the table up to MAX_SESSIONS, whatever headroom is left after earlier tests' cleanup.
    let room = session::MAX_SESSIONS - before;
    let mut handles: Vec<u64> = Vec::new();
    for _ in 0..room {
        handles.push(session::insert(Session::for_test(pid)).expect("table has room"));
    }
    assert_eq!(session::session_count(), session::MAX_SESSIONS);

    // The table is now exactly full: one more insert must be refused, and must not touch it.
    assert_eq!(
        session::insert(Session::for_test(pid)),
        None,
        "insert must be refused once the table is at MAX_SESSIONS"
    );
    assert_eq!(
        session::session_count(),
        session::MAX_SESSIONS,
        "a refused insert must not change the table's size"
    );

    // Free one slot by closing a session; the next insert must now succeed.
    let freed = handles.pop().expect("room > 0 since MAX_SESSIONS > 0");
    session::close(freed, pid);
    assert_eq!(session::session_count(), session::MAX_SESSIONS - 1);
    let refilled = session::insert(Session::for_test(pid)).expect("closing one must free a slot");
    handles.push(refilled);

    // Clean up every session this test opened, restoring the table to its pre-test size.
    for h in handles {
        session::close(h, pid);
    }
    assert_eq!(session::session_count(), before, "cleanup must be complete");

    serial_println!("[ok]");
}

/// Build a synthetic TLS-record-shaped byte string: `content_type ‖ 0x03 ‖ 0x03 ‖ len(u16-be) ‖
/// body`, so `reassemble` can parse its 5-byte header exactly like a real record.
fn fake_record(content_type: u8, body: &[u8]) -> Vec<u8> {
    let mut r = vec![content_type, 0x03, 0x03];
    r.extend_from_slice(&(body.len() as u16).to_be_bytes());
    r.extend_from_slice(body);
    r
}

/// Test E: a record whose bytes arrive split across three separate appends to the buffer (as
/// three TCP segments would) is returned whole exactly once the last piece lands, with nothing
/// buffered afterward.
fn test_reassemble_split_across_segments() {
    serial_print!("tls_syscall::reassemble_split_across_segments...\t");

    let record = fake_record(23, b"hello, tls record payload");
    // Split at arbitrary points, one of them inside the 5-byte header itself.
    let (part1, rest) = record.split_at(2);
    let (part2, part3) = rest.split_at(10);

    let mut buf: Vec<u8> = Vec::new();

    buf.extend_from_slice(part1);
    assert_eq!(
        session::reassemble(&mut buf),
        None,
        "incomplete header must not yield a record"
    );

    buf.extend_from_slice(part2);
    assert_eq!(
        session::reassemble(&mut buf),
        None,
        "complete header but incomplete body must not yield a record"
    );

    buf.extend_from_slice(part3);
    let got = session::reassemble(&mut buf).expect("the record is now complete");
    assert_eq!(got, record, "reassembled record must match byte-for-byte");
    assert!(buf.is_empty(), "no remainder should be left buffered");

    serial_println!("[ok]");
}

/// Test F: two records coalesced into a single append (as one TCP segment carrying both would
/// look) are returned one at a time, in order, with the second buffered until asked for.
fn test_reassemble_coalesced_records() {
    serial_print!("tls_syscall::reassemble_coalesced_records...\t");

    let r1 = fake_record(22, b"first record");
    let r2 = fake_record(23, b"second, shorter");

    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&r1);
    buf.extend_from_slice(&r2);

    let got1 = session::reassemble(&mut buf).expect("first record is complete");
    assert_eq!(got1, r1, "first record returned first");
    assert_eq!(
        buf.len(),
        r2.len(),
        "second record stays buffered after the first is taken"
    );

    let got2 = session::reassemble(&mut buf).expect("second record is complete");
    assert_eq!(got2, r2, "second record returned on the next call");
    assert!(
        buf.is_empty(),
        "buffer drained after both records are taken"
    );

    assert_eq!(
        session::reassemble(&mut buf),
        None,
        "an empty buffer never conjures a record"
    );

    serial_println!("[ok]");
}

/// Test G: a truncated header (or a header alone, or a huge declared length that never
/// completes) bounds to `None` — never panics, regardless of how many times it's polled.
fn test_reassemble_truncated_never_panics() {
    serial_print!("tls_syscall::reassemble_truncated_never_panics...\t");

    // Fewer than 5 bytes: no header at all yet.
    let mut buf: Vec<u8> = vec![0x17, 0x03];
    assert_eq!(session::reassemble(&mut buf), None);
    assert_eq!(
        buf.len(),
        2,
        "reassemble must not consume an incomplete header"
    );

    // Exactly a 5-byte header, declaring a huge body that never arrives.
    let mut buf: Vec<u8> = vec![0x17, 0x03, 0x03, 0xFF, 0xFF]; // declares 65535 body bytes
    for _ in 0..3 {
        assert_eq!(
            session::reassemble(&mut buf),
            None,
            "a declared-but-unreceived body must keep returning None, not panic"
        );
    }
    assert_eq!(buf.len(), 5, "the header-only buffer is left untouched");

    // The empty buffer.
    let mut buf: Vec<u8> = Vec::new();
    assert_eq!(session::reassemble(&mut buf), None);

    serial_println!("[ok]");
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
