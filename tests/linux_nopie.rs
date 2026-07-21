//! Integration test — **the higher-half capstone**: BlOS loads a real non-PIE `ET_EXEC` Linux
//! binary at its literal, baked-in link address `0x400000` (not relocated). The fixture
//! `tests/fixtures/linux_nopie` (built from `tests/fixtures/src/linux_nopie.S`, a freestanding
//! `write(1, msg, len)` + `exit_group(0)`) is `ET_EXEC` with entry `0x401000` and its first
//! `PT_LOAD` at `p_vaddr = 0x400000`. It has no relocations and reads its message via a
//! `rip`-relative `lea`, so it can only print the right string if the loader mapped it at exactly
//! that fixed address — loaded anywhere else it would fault (unmapped page) or read garbage. A
//! clean `nopie at 0x400000` on the tap is proof that `linux::load`'s `ET_EXEC` path really places
//! the image at its link-time `0x400000`, which only became user-mappable after Task 4 gave
//! userspace private ownership of the whole low half (L4 slot 0).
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

/// A real non-PIE (`ET_EXEC`) Linux binary linked to run at `0x400000` (see the module comment).
static LINUX_NOPIE: &[u8] = include_bytes!("fixtures/linux_nopie");

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("linux_nopie::runs_a_non_pie_binary_at_0x400000...\t");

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

    let nopie = memory::with_global(|_m, fa, phys| {
        Process::load_linux(
            LINUX_NOPIE,
            &["nopie"],
            &["PATH=/bin"],
            "/bin/nopie",
            fa,
            phys,
        )
    })
    .expect("global mem")
    .expect("load the non-PIE ET_EXEC Linux binary");
    let _pid = nopie.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        let out = blos::linux::tap();
        if find(&out, b"nopie at 0x400000") {
            let text = core::str::from_utf8(&out).unwrap_or("<binary>");
            serial_println!("  the non-PIE binary printed: {:?}", text.trim_end());
            serial_println!("linux_nopie::runs_a_non_pie_binary_at_0x400000...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 60_000,
            "the non-PIE binary never produced output (out so far: {:?})",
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
