//! Integration test: **BlOS runs an unmodified static-musl Linux binary.** The fixture
//! `tests/fixtures/linux_hello` is a Rust program compiled for `x86_64-unknown-linux-musl`
//! (`-C target-feature=+crt-static`) — a real static-PIE Linux ELF that BlOS has never seen. We
//! load it through the Linux-ABI loader ([`blos::process::Process::load_linux`]), spawn it, and
//! confirm the string it `write`s to stdout appears — which can only happen if the whole Linux
//! startup path worked: the ELF loaded + auxv stack built, musl self-relocated, `arch_prctl` set
//! the TLS base, `set_tid_address`/`brk`/`mmap`/`mprotect`/signal setup all succeeded, and finally
//! `write`/`exit_group` ran through the Linux syscall dispatcher. This is P1 of ROADMAP2.
#![no_std]
#![no_main]

extern crate alloc;

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, interrupts, memory, percpu, sched, smp};
use blos::{serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

/// A real static-musl Linux binary (see the module comment). It prints "hello from a static-musl
/// Linux binary (argc=…)".
static LINUX_HELLO: &[u8] = include_bytes!("fixtures/linux_hello");

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("linux_hello::runs_a_static_musl_binary...\t");

    blos::init();
    let boot_info: &'static BootInfo = boot_info;
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);

    let num_cpus = acpi.cpu_apic_ids.len();
    let workers = sched::runtime::init(&acpi.cpu_apic_ids, &acpi.numa_affinities);
    for ((index, &apic_id), worker) in acpi.cpu_apic_ids.iter().enumerate().zip(workers) {
        percpu::allocate(index, apic_id as u32, worker, num_cpus);
    }
    let bsp = apic::local::id() as u8;
    let bsp_index = acpi
        .cpu_apic_ids
        .iter()
        .position(|&a| a == bsp)
        .unwrap_or(0);
    percpu::install(bsp_index);
    smp::boot_aps(&acpi, &mut mapper, &mut fa, phys_offset);
    sched::thread::init_current();
    sched::thread::enable_preemption();
    memory::install_global(mapper, fa, phys_offset);

    // Tap Linux stdout so we can observe what the program prints.
    blos::linux::enable_tap();

    let hello = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            LINUX_HELLO,
            &["hello"],
            &["PATH=/bin"],
            "/bin/hello",
            fa,
            phys,
        )
    })
    .expect("global mem")
    .expect("load the static-musl Linux binary");
    let _pid = hello.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        let out = blos::linux::tap();
        if find(&out, b"static-musl") {
            let text = core::str::from_utf8(&out).unwrap_or("<binary>");
            serial_println!("  the Linux binary printed: {:?}", text.trim_end());
            serial_println!("linux_hello::runs_a_static_musl_binary...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 60_000,
            "the Linux binary never produced output (out so far: {:?})",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        user::reap_dead();
        sched::thread::yield_now();
    }
}

/// Whether `haystack` contains `needle`.
fn find(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
