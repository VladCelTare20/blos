//! Integration test (Task C4): the **opt-in live Claude smoke test**. This is the *only* test in
//! the suite that touches the real internet and spends real API tokens — every other TLS/crypto
//! claim (the crypto KATs, the byte-exact RFC 8448 §3 handshake replay, the CA-pin logic, and
//! `tests/claude_no_key.rs`'s no-key refusal) is proven **deterministically, with no network**.
//!
//! It is gated behind **both**:
//!   1. `cargo --features live-smoke` (this file is a Cargo `[[test]]` with
//!      `required-features = ["live-smoke"]`, so without the feature it is never even built), and
//!   2. `ANTHROPIC_API_KEY` having been set in the **host** environment when `cargo` ran —
//!      `build.rs` embeds it as a compile-time `option_env!("ANTHROPIC_API_KEY")`, since this is a
//!      `#![no_std]` guest with no host env to read at runtime.
//!
//! Absent either gate, this test no-ops (prints `[skip]`, exits success) — it must never fail the
//! suite just because no key was supplied. Run it with:
//!
//! ```sh
//! ANTHROPIC_API_KEY=sk-ant-... just claude-smoke
//! ```
//!
//! When both gates are open: boots BlOS with QEMU user-mode (SLIRP) NAT networking — the same
//! e1000 + `net::init` path `tests/net.rs`/`tests/pkg.rs`/`tests/socket_life.rs` already exercise
//! — seeds `ANTHROPIC_API_KEY` into this (kernel-context) process's environment, then runs
//! `/bin/sh -c "claude <tiny prompt> > /tmp/claude_smoke_out"`. `/bin/sh`'s own env-inheriting
//! spawn (proved by `tests/env.rs`) carries the key down to `/bin/claude`; its `>` redirection
//! (proved by `tests/shell_pipe.rs`) lets us inspect the reply from the kernel side afterwards. We
//! assert `/bin/claude` exited 0 — which it only does on an HTTP 200 whose body has a readable
//! `text` field — **and** that the captured reply is non-empty and not one of `/bin/claude`'s own
//! `"claude: ..."` error strings, i.e. a real assistant completion.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, env, exit_qemu, fs, memory, sched, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("claude_smoke::live_api_round_trip...\t");

    // Gate 2: no key embedded at build time -> nothing to inject into the guest -> skip. This
    // check runs before any subsystem is brought up, so an unset key costs this test nothing.
    let Some(key) = option_env!("ANTHROPIC_API_KEY") else {
        serial_println!();
        serial_println!(
            "  ANTHROPIC_API_KEY was not set when `cargo` ran -> skipped (opt-in only; \
             see `just claude-smoke`)"
        );
        serial_println!("claude_smoke::live_api_round_trip...\t[skip]");
        exit_qemu(QemuExitCode::Success);
    };

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    assert!(
        blos::net::init(&mut mapper, &mut fa, phys_offset),
        "no e1000 NIC found"
    );
    x86_64::instructions::interrupts::enable();

    memory::install_global(mapper, fa, phys_offset);
    blos::userland::install();
    fs::mkdir_all("/tmp").expect("mkdir /tmp");

    sched::thread::init_current();
    sched::thread::enable_preemption();

    serial_println!();

    // Seed the key into *this* process's environment; `run_program`'s child inherits it (the
    // inheritance `tests/env.rs` proves), and `/bin/sh` cascades it to `/bin/claude` in turn.
    let parent = sched::thread::current_user_pid();
    env::set_var(parent, "ANTHROPIC_API_KEY", key);

    // A tiny prompt, redirected to a file so the kernel side can inspect the reply afterwards.
    let code = user::run_program(
        "/bin/sh",
        "sh -c claude Reply with exactly one word: pong > /tmp/claude_smoke_out",
    )
    .expect("run sh");
    assert_eq!(
        code, 0,
        "/bin/claude did not exit 0 — it only does on an HTTP 200 response with a readable \
         `text` field; check the serial log above for its printed error"
    );

    let reply = fs::read("/tmp/claude_smoke_out").expect("read captured reply");
    let text = core::str::from_utf8(&reply).unwrap_or("<not utf-8>").trim();
    assert!(!text.is_empty(), "assistant reply was empty");
    assert!(
        !text.starts_with("claude:"),
        "captured output looks like a /bin/claude error, not a reply: {text}"
    );

    serial_println!(
        "  /bin/claude: live HTTP 200, non-empty reply ({} bytes): {text:?}",
        text.len()
    );
    serial_println!("claude_smoke::live_api_round_trip...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
