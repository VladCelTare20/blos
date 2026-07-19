//! Integration test: **CR0.WP is enforced on every core**, not just the boot processor. The
//! bootloader sets the write-protect bit only on the BSP; each application processor must set it
//! itself (see `blos::enable_write_protect`, called from AP bring-up). WP is what makes a *kernel*
//! (ring-0) write to a read-only page trap — the basis for copy-on-write `fork` catching a syscall
//! that writes into a process's shared COW buffer. Without it on an AP, such a write would silently
//! corrupt a frame the parent still shares. We check the BSP directly and run a probe on each AP.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, memory, percpu, sched, smp};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use x86_64::registers::control::{Cr0, Cr0Flags};
use x86_64::VirtAddr;

const MAX_APIC: usize = 256;
static WP_OK: [AtomicBool; MAX_APIC] = [const { AtomicBool::new(false) }; MAX_APIC];
static PROBED: AtomicUsize = AtomicUsize::new(0);

/// Runs on an AP: record whether this core has CR0.WP set, then finish.
extern "C" fn probe_wp() -> ! {
    let apic = apic::local::id() as usize;
    WP_OK[apic].store(
        Cr0::read().contains(Cr0Flags::WRITE_PROTECT),
        Ordering::SeqCst,
    );
    PROBED.fetch_add(1, Ordering::SeqCst);
    sched::thread::exit();
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("ap_wp::write_protect_on_every_core...\t");

    blos::init();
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

    // The BSP got WP from the bootloader (and blos::init reasserts it).
    assert!(
        Cr0::read().contains(Cr0Flags::WRITE_PROTECT),
        "BSP does not have CR0.WP set"
    );

    // Probe every application processor.
    let ap_count = acpi.cpu_apic_ids.iter().filter(|&&a| a != bsp).count();
    for &ap in acpi.cpu_apic_ids.iter().filter(|&&a| a != bsp) {
        let mut spun = 0u64;
        while sched::thread::runnable_count(ap) == usize::MAX {
            spun += 1;
            assert!(spun < 5_000_000_000, "AP {ap} never scheduled");
            core::hint::spin_loop();
        }
        sched::thread::spawn_on(ap, probe_wp);
    }
    let mut spun = 0u64;
    while PROBED.load(Ordering::SeqCst) < ap_count {
        spun += 1;
        assert!(spun < 5_000_000_000, "not all APs reported");
        core::hint::spin_loop();
    }
    for &ap in acpi.cpu_apic_ids.iter().filter(|&&a| a != bsp) {
        assert!(
            WP_OK[ap as usize].load(Ordering::SeqCst),
            "AP {ap} has CR0.WP clear — kernel writes to read-only/COW pages would not trap"
        );
    }

    serial_println!();
    serial_println!(
        "  all {} cores enforce CR0.WP (supervisor writes honour read-only / COW pages)",
        ap_count + 1
    );
    serial_println!("ap_wp::write_protect_on_every_core...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
