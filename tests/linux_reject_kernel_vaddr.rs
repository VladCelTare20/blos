//! Integration test — **security regression for the higher-half loader guard**: the Linux ELF
//! loader (`crate::linux::load`, reached from `Process::load_linux`) must REFUSE any `PT_LOAD`
//! whose target escapes the low canonical half. This is a real, unprivileged-userspace-reachable
//! exploit path: `linux_execve` runs an *arbitrary* on-disk ELF after checking only the 4-byte
//! magic, so a crafted `ET_EXEC` with `p_vaddr` in the kernel high half would otherwise make the
//! loader `copy_to_user` attacker bytes *through the writable physical-memory map* into live kernel
//! `.text`/`.data` — bypassing the page's RO/NX flags → ring-0 code execution.
//!
//! Here we hand-construct a MINIMAL malicious ELF entirely in-test (valid magic, `ET_EXEC`,
//! x86-64, one `PT_LOAD` at `p_vaddr = 0xFFFF_FFFF_8000_5000`) and assert `Process::load_linux`
//! returns `None` — the exploit is refused, with no panic and no write. A regression that removed
//! the guard would either accept the load (test fails on the `is_none()` assert) or panic in
//! `VirtAddr::new` on the non-canonical address (test fails via the panic handler).
#![no_std]
#![no_main]

extern crate alloc;

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, memory, percpu, sched, smp};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("linux_reject_kernel_vaddr::rejects_kernel_high_half_vaddr...\t");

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

    // A malicious `p_vaddr` deep in the kernel high half (≥ USER_ADDR_END = 0x0000_8000_0000_0000).
    const EVIL_VADDR: u64 = 0xFFFF_FFFF_8000_5000;
    let elf = malicious_elf(EVIL_VADDR);

    // The loader must refuse it: `Process::load_linux` returns `None` (no panic, no write).
    let outcome = memory::with_global(|_m, fa, phys| {
        Process::load_linux(&elf, &["evil"], &["PATH=/bin"], "/bin/evil", fa, phys)
    })
    .expect("global mem");

    assert!(
        outcome.is_none(),
        "SECURITY REGRESSION: the loader accepted an ELF whose PT_LOAD maps into the kernel high \
         half — this is the CVE-class ring-0 write primitive the guard exists to block"
    );

    serial_println!("the exploit ELF was rejected (Process::load_linux returned None)");
    serial_println!("linux_reject_kernel_vaddr::rejects_kernel_high_half_vaddr...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

/// Hand-build a minimal, well-formed 64-bit little-endian x86-64 `ET_EXEC` ELF with exactly one
/// `PT_LOAD` program header targeting `vaddr`. Everything the loader parses before the guard is
/// valid, so the ELF reaches — and must be stopped by — the low-half bound check.
fn malicious_elf(vaddr: u64) -> [u8; 120] {
    let mut elf = [0u8; 120]; // 64-byte ELF header + one 56-byte program header

    // --- ELF64 header ---
    elf[0..4].copy_from_slice(b"\x7FELF");
    elf[4] = 2; // EI_CLASS = ELFCLASS64
    elf[5] = 1; // EI_DATA  = ELFDATA2LSB
    elf[6] = 1; // EI_VERSION = EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
    elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // e_machine = EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    elf[24..32].copy_from_slice(&vaddr.to_le_bytes()); // e_entry (inside the evil segment)
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = right after the header
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1

    // --- one PT_LOAD program header at offset 64 ---
    let ph = 64;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // p_flags = PF_R | PF_X
    elf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    elf[ph + 16..ph + 24].copy_from_slice(&vaddr.to_le_bytes()); // p_vaddr (kernel high half!)
    elf[ph + 24..ph + 32].copy_from_slice(&vaddr.to_le_bytes()); // p_paddr
    elf[ph + 32..ph + 40].copy_from_slice(&0u64.to_le_bytes()); // p_filesz
    elf[ph + 40..ph + 48].copy_from_slice(&0x1000u64.to_le_bytes()); // p_memsz
    elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    elf
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
