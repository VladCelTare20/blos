//! Integration test: **`/bin/claude` with no `ANTHROPIC_API_KEY`** (Task C3). This is the
//! deterministic gate for the native Claude client — no network needed, no live API call, just
//! the argument/env-var plumbing. The kernel-side parent process never sets `ANTHROPIC_API_KEY`,
//! so the child inherits an environment where it's unset (the same inheritance
//! `tests/env.rs` exercises positively). We pass a prompt on argv so `/bin/claude` takes the
//! args-provided-prompt path and never touches stdin (a blocking console read would hang this
//! headless run) — it must reach the `ANTHROPIC_API_KEY` check, print a clear error, and exit
//! non-zero, all before ever calling `TlsStream::connect`.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, memory, sched, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("claude_no_key::missing_api_key_is_a_clean_nonzero_exit...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    x86_64::instructions::interrupts::enable();

    memory::install_global(mapper, fa, phys_offset);
    blos::userland::install();

    sched::thread::init_current();
    sched::thread::enable_preemption();

    serial_println!();
    // No ANTHROPIC_API_KEY is ever set in this process's (or its parent's) environment — the
    // child inherits that absence. Pass a prompt on argv so the program never reaches its
    // stdin-read fallback.
    let code = user::run_program("/bin/claude", "claude hello, this is a deterministic test")
        .expect("run /bin/claude");
    assert_ne!(
        code, 0,
        "/bin/claude must exit non-zero when ANTHROPIC_API_KEY is unset (got 0 — it should have \
         refused before ever touching the network)"
    );

    serial_println!("  /bin/claude: ANTHROPIC_API_KEY unset -> clean non-zero exit (code {code}), no hang, no network touch");
    serial_println!("claude_no_key::missing_api_key_is_a_clean_nonzero_exit...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
