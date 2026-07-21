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
//! returns `None` — the exploit is refused, with no panic and no write. Note `EVIL_VADDR` is itself
//! *canonical* (a kernel-half address, not a non-canonical one), so the guard — not an incidental
//! `VirtAddr::new` panic — is what must catch it: the detection is precisely the rejection
//! (`Process::load_linux` returning `None`). Removing the guard would let the load proceed and
//! `copy_to_user` attacker bytes into kernel memory (test fails on the `is_none()` assert).
//!
//! A SECOND case (`rejects_kernel_half_relocation_target`) covers the sibling vector in the native
//! loader: a hand-built `ET_DYN` PIE that passes the `PT_LOAD` guard but carries a `DT_RELA`
//! relocation whose `r_offset` lands in the kernel half, so `apply_relocations` would otherwise
//! patch 8 bytes of live kernel memory through the physical map. `Process::load` must reject it.
//! That case's `r_offset` sits so close to `u64::MAX` that `r_offset + delta` overflows, so it only
//! exercises `apply_relocations`'s `checked_add(delta)?` overflow guard. A THIRD case
//! (`rejects_kernel_half_relocation_target_range`) picks an `r_offset` that does NOT overflow when
//! `delta` is added, so the *other* guard — `target >= USER_ADDR_END` — is what must reject it,
//! giving both of FIX A's rejection branches regression coverage.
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

    // --- Case 2: the native loader's relocation vector (FIX A) ---
    serial_print!("linux_reject_kernel_vaddr::rejects_kernel_half_relocation_target...\t");

    // A well-formed ET_DYN PIE whose PT_LOAD is in-bounds (so the FIX-1 guard and the entry bound
    // both pass), but whose single R_X86_64_RELATIVE relocation has an `r_offset` in the kernel
    // high half. Without the FIX-A bound, `apply_relocations` would write `r_addend + delta` into
    // live kernel memory through the physical map. `Process::load` (native path → `user::load_elf`
    // → `apply_relocations`) must reject it.
    let pie = malicious_pie_reloc_elf(RELOC_EVIL_OFFSET);
    let reloc_outcome =
        memory::with_global(|_m, fa, phys| Process::load(&pie, fa, phys)).expect("global mem");
    assert!(
        reloc_outcome.is_none(),
        "SECURITY REGRESSION: the native loader applied a relocation whose r_offset is in the \
         kernel high half — this is the CVE-class ring-0 write primitive FIX A exists to block"
    );

    serial_println!("the relocation ELF was rejected (Process::load returned None)");
    serial_println!("linux_reject_kernel_vaddr::rejects_kernel_half_relocation_target...\t[ok]");

    // --- Case 3: the relocation vector's RANGE-check branch (FIX A), not the overflow branch ---
    // Case 2's `RELOC_EVIL_OFFSET` (0xFFFF_FFFF_8000_5000) sits so close to `u64::MAX` that
    // `r_offset.checked_add(delta)` overflows for any positive ASLR `delta`, so case 2 only ever
    // exercises the `checked_add(delta)?` overflow guard in `apply_relocations` — the sibling
    // `target >= USER_ADDR_END` range check right below it is never reached. Here `r_offset =
    // RELOC_RANGE_EVIL_OFFSET = 0xFFFF_8000_0000_0000`, the first canonical kernel-half address:
    // it has ~128 TiB of headroom below `u64::MAX`, far more than `aslr_base()`'s ~544 GiB range
    // (`USER_REGION_START` + 16 GiB), so `r_offset.checked_add(delta)` SUCCEEDS — and the resulting
    // `target` (still deep in the kernel half) is what the `target >= USER_ADDR_END` bound must
    // reject. This exercises the range-check branch specifically.
    serial_print!("linux_reject_kernel_vaddr::rejects_kernel_half_relocation_target_range...\t");

    const RELOC_RANGE_EVIL_OFFSET: u64 = 0xFFFF_8000_0000_0000;
    let pie_range = malicious_pie_reloc_elf(RELOC_RANGE_EVIL_OFFSET);
    let reloc_range_outcome =
        memory::with_global(|_m, fa, phys| Process::load(&pie_range, fa, phys))
            .expect("global mem");
    assert!(
        reloc_range_outcome.is_none(),
        "SECURITY REGRESSION: the native loader applied a relocation whose r_offset + delta lands \
         in the kernel high half without overflowing — the FIX-A range check must still reject it"
    );

    serial_println!("the relocation ELF was rejected (Process::load returned None)");
    serial_println!(
        "linux_reject_kernel_vaddr::rejects_kernel_half_relocation_target_range...\t[ok]"
    );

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

/// A relocation `r_offset` deep in the kernel high half. `apply_relocations` computes
/// `target = r_offset + delta`; with `delta` the (positive) ASLR base this overflows / exceeds
/// `USER_ADDR_END`, so the FIX-A bound must reject the load before any write through the phys map.
const RELOC_EVIL_OFFSET: u64 = 0xFFFF_FFFF_8000_5000;

/// Hand-build a minimal, well-formed 64-bit little-endian x86-64 **`ET_DYN` (PIE)** ELF that the
/// native loader (`user::load_elf`) will relocate. Layout (all offsets == link-time vaddrs, since
/// `PT_LOAD.p_vaddr == 0`):
///   `0x00` ELF header (64 B) · `0x40` PT_LOAD phdr · `0x78` PT_DYNAMIC phdr ·
///   `0xB0` `.dynamic` (DT_RELA/RELASZ/RELAENT/NULL) · `0xF0` one `Elf64_Rela`.
/// The `PT_LOAD` is in-bounds so the load reaches `apply_relocations`; the lone relocation is
/// `R_X86_64_RELATIVE` with `r_offset = reloc_offset` (the kernel-half target under test).
fn malicious_pie_reloc_elf(reloc_offset: u64) -> [u8; 0x108] {
    let mut elf = [0u8; 0x108];

    // --- ELF64 header ---
    elf[0..4].copy_from_slice(b"\x7FELF");
    elf[4] = 2; // EI_CLASS = ELFCLASS64
    elf[5] = 1; // EI_DATA  = ELFDATA2LSB
    elf[6] = 1; // EI_VERSION = EV_CURRENT
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN (PIE → relocated)
    elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // e_machine = EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    elf[24..32].copy_from_slice(&0u64.to_le_bytes()); // e_entry = 0 (→ entry = delta, in-bounds)
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2 (PT_LOAD + PT_DYNAMIC)

    // --- PT_LOAD at 0x40: covers the whole file, link-time vaddr 0 (min_v = 0 → delta = ASLR base) ---
    let l = 64;
    elf[l..l + 4].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    elf[l + 4..l + 8].copy_from_slice(&6u32.to_le_bytes()); // p_flags = PF_R | PF_W
    elf[l + 8..l + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    elf[l + 16..l + 24].copy_from_slice(&0u64.to_le_bytes()); // p_vaddr = 0
    elf[l + 24..l + 32].copy_from_slice(&0u64.to_le_bytes()); // p_paddr
    elf[l + 32..l + 40].copy_from_slice(&0x108u64.to_le_bytes()); // p_filesz (spans .dynamic/.rela)
    elf[l + 40..l + 48].copy_from_slice(&0x1000u64.to_le_bytes()); // p_memsz
    elf[l + 48..l + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    // --- PT_DYNAMIC at 0x78: points the loader at the `.dynamic` array (file offset 0xB0, 64 B) ---
    let d = 64 + 56;
    elf[d..d + 4].copy_from_slice(&2u32.to_le_bytes()); // p_type = PT_DYNAMIC
    elf[d + 4..d + 8].copy_from_slice(&6u32.to_le_bytes()); // p_flags = PF_R | PF_W
    elf[d + 8..d + 16].copy_from_slice(&0xB0u64.to_le_bytes()); // p_offset (→ dyn_off)
    elf[d + 16..d + 24].copy_from_slice(&0xB0u64.to_le_bytes()); // p_vaddr
    elf[d + 24..d + 32].copy_from_slice(&0xB0u64.to_le_bytes()); // p_paddr
    elf[d + 32..d + 40].copy_from_slice(&64u64.to_le_bytes()); // p_filesz (→ dyn_size)
    elf[d + 40..d + 48].copy_from_slice(&64u64.to_le_bytes()); // p_memsz
    elf[d + 48..d + 56].copy_from_slice(&8u64.to_le_bytes()); // p_align

    // --- `.dynamic` at 0xB0: four 16-byte (tag,val) entries ---
    let dyn_at = 0xB0;
    let mut put = |i: usize, tag: u64, val: u64| {
        let o = dyn_at + i * 16;
        elf[o..o + 8].copy_from_slice(&tag.to_le_bytes());
        elf[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
    };
    put(0, 7, 0xF0); // DT_RELA    = link-time vaddr of the .rela table (== file offset 0xF0)
    put(1, 8, 24); //   DT_RELASZ  = 24 bytes (one entry)
    put(2, 9, 24); //   DT_RELAENT = 24 bytes per Elf64_Rela
    put(3, 0, 0); //    DT_NULL

    // --- one `Elf64_Rela` at 0xF0: R_X86_64_RELATIVE with the kernel-half r_offset ---
    let r = 0xF0;
    elf[r..r + 8].copy_from_slice(&reloc_offset.to_le_bytes()); // r_offset (kernel high half!)
    elf[r + 8..r + 16].copy_from_slice(&8u64.to_le_bytes()); // r_info = R_X86_64_RELATIVE (type 8)
    elf[r + 16..r + 24].copy_from_slice(&0u64.to_le_bytes()); // r_addend

    elf
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
