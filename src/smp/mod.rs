//! SMP bring-up: wake the Application Processors with a real-mode → long-mode trampoline
//! and the INIT–SIPI–SIPI sequence.
//!
//! The trampoline is assembled position-dependently for physical `0x8000` (all runtime
//! addresses are `0x8000 + (label - start)`), copied there, and pointed at by the SIPI
//! vector. It brings an AP from 16-bit real mode up to 64-bit long mode on the BSP's page
//! tables, then calls [`ap_entry`]. Staged bytes at `0x8F00..0x8F03` record how far each
//! AP got, for debugging.

use crate::acpi::AcpiInfo;
use crate::{apic, memory, serial_println};
use core::sync::atomic::{AtomicUsize, Ordering};
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{FrameAllocator, Mapper, OffsetPageTable, Page, Size4KiB};
use x86_64::VirtAddr;

/// Physical address the trampoline is copied to (SIPI vector = this >> 12 = 0x08).
const TRAMPOLINE_PHYS: u64 = 0x8000;
/// Per-AP kernel stack size.
const AP_STACK_SIZE: usize = 64 * 1024;

/// Number of cores online (starts at 1 for the BSP; each AP increments it).
pub static CPUS_ONLINE: AtomicUsize = AtomicUsize::new(1);

core::arch::global_asm!(
    r#"
.set TB, 0x8000
.globl blos_tramp_start, blos_tramp_end
.globl blos_tramp_cr3, blos_tramp_stack, blos_tramp_entry, blos_tramp_index

blos_tramp_start:
.code16
    cli
    cld
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movb $0x01, 0x8F00                                   /* marker: real mode */
    lgdtl (TB + blos_tramp_gdtptr - blos_tramp_start)
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl $0x08, $(TB + blos_tramp_pm32 - blos_tramp_start)

.code32
blos_tramp_pm32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movb $0x02, 0x8F01                                   /* marker: protected mode */
    movl (TB + blos_tramp_cr3 - blos_tramp_start), %eax
    movl %eax, %cr3
    movl %cr4, %eax
    orl $(1 << 5), %eax                                  /* CR4.PAE */
    movl %eax, %cr4
    movl $0xC0000080, %ecx                               /* EFER */
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax                    /* EFER.LME + EFER.NXE */
    wrmsr
    movl %cr0, %eax
    orl $(1 << 31), %eax                                 /* CR0.PG */
    movl %eax, %cr0
    ljmpl $0x18, $(TB + blos_tramp_lm64 - blos_tramp_start)

.code64
blos_tramp_lm64:
    movl $0x8F02, %ecx
    movb $0x03, (%rcx)                                   /* marker: long mode */
    movl $TB, %ebx
    movq (blos_tramp_stack - blos_tramp_start)(%rbx), %rsp
    movq (blos_tramp_index - blos_tramp_start)(%rbx), %rdi
    movq (blos_tramp_entry - blos_tramp_start)(%rbx), %rax
    callq *%rax
1:  hlt
    jmp 1b

.align 8
blos_tramp_gdt:
    .quad 0x0000000000000000                             /* null */
    .quad 0x00CF9A000000FFFF                             /* 0x08: 32-bit code */
    .quad 0x00CF92000000FFFF                             /* 0x10: 32-bit data */
    .quad 0x00AF9A000000FFFF                             /* 0x18: 64-bit code */
blos_tramp_gdt_end:
blos_tramp_gdtptr:
    .word blos_tramp_gdt_end - blos_tramp_gdt - 1
    .long TB + blos_tramp_gdt - blos_tramp_start

.align 8
blos_tramp_cr3:   .quad 0
blos_tramp_stack: .quad 0
blos_tramp_entry: .quad 0
blos_tramp_index: .quad 0
blos_tramp_end:
"#,
    options(att_syntax)
);

extern "C" {
    static blos_tramp_start: u8;
    static blos_tramp_end: u8;
    static blos_tramp_cr3: u8;
    static blos_tramp_stack: u8;
    static blos_tramp_entry: u8;
    static blos_tramp_index: u8;
}

#[inline]
fn sym(s: &u8) -> u64 {
    s as *const u8 as u64
}

/// Entry point the trampoline jumps to in long mode, on the AP's own stack. Sets up this
/// core's tables, APIC, and per-CPU block, marks itself online, then parks (Stage 2 will
/// hand it the scheduler loop instead).
extern "C" fn ap_entry(cpu_index: u64) -> ! {
    // The bootloader set CR0.WP on the BSP only; this AP must set it itself so supervisor writes to
    // read-only (copy-on-write) pages trap instead of silently corrupting a shared frame.
    crate::enable_write_protect();
    // The trampoline only turned on CR4.PAE. Firmware enabled SSE on the BSP, but not here — so a
    // userspace thread placed on this AP (Cornerstone 3 spreads clone-threads across cores) would
    // #UD/#NM on its first XMM instruction and double-fault. Enable SSE so ring-3 SSE runs.
    crate::enable_sse();
    crate::gdt::init_ap();
    crate::interrupts::init_idt();
    crate::user::syscall_init(); // enable the syscall/sysret fast path on this AP too
    crate::percpu::install(cpu_index as usize);
    apic::init_ap();
    x86_64::instructions::interrupts::enable();

    CPUS_ONLINE.fetch_add(1, Ordering::SeqCst);

    // Join the work-stealing runtime: run tasks, steal, and park when idle.
    crate::sched::runtime::run(cpu_index as usize);
}

/// Allocate a per-AP kernel stack (heap-direct via `vec!` so no giant stack temporary is
/// built) and return its 16-byte-aligned top.
fn alloc_ap_stack() -> u64 {
    let stack: &'static mut [u8] = alloc::vec![0u8; AP_STACK_SIZE].leak();
    let base = stack.as_ptr() as u64;
    (base + AP_STACK_SIZE as u64) & !0xF
}

/// Rough busy-wait; QEMU is lenient about the INIT-SIPI-SIPI timing.
fn crude_delay(iterations: u64) {
    for _ in 0..iterations {
        core::hint::spin_loop();
    }
}

/// Boot every Application Processor. Call after the heap, per-CPU blocks, and the BSP
/// APIC are up. `bsp_apic_id` is skipped.
pub fn boot_aps(
    acpi: &AcpiInfo,
    mapper: &mut OffsetPageTable,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: u64,
) {
    // Keep the trampoline page reachable once the AP turns paging on, then copy it there.
    memory::identity_map(mapper, frame_allocator, TRAMPOLINE_PHYS);
    let start = sym(unsafe { &blos_tramp_start });
    let len = sym(unsafe { &blos_tramp_end }) - start;
    // SAFETY: copies the assembled trampoline into its designated low physical page,
    // reachable through the physical-memory mapping.
    unsafe {
        core::ptr::copy_nonoverlapping(
            start as *const u8,
            (phys_mem_offset + TRAMPOLINE_PHYS) as *mut u8,
            len as usize,
        );
    }

    let off = |s: &u8| sym(s) - start;
    let write_param = |field_off: u64, val: u64| {
        // SAFETY: writes a u64 into the trampoline parameter block at its low page.
        unsafe {
            ((phys_mem_offset + TRAMPOLINE_PHYS + field_off) as *mut u64).write_volatile(val);
        }
    };

    let cr3 = Cr3::read().0.start_address().as_u64();
    write_param(off(unsafe { &blos_tramp_cr3 }), cr3);
    write_param(
        off(unsafe { &blos_tramp_entry }),
        ap_entry as *const () as u64,
    );
    let stack_off = off(unsafe { &blos_tramp_stack });
    let index_off = off(unsafe { &blos_tramp_index });

    let bsp = apic::local::id();
    let sipi_vector = (TRAMPOLINE_PHYS >> 12) as u8;

    for (index, &apic_id) in acpi.cpu_apic_ids.iter().enumerate() {
        if apic_id as u32 == bsp {
            continue;
        }
        // Boot one AP at a time → the shared per-AP parameter block is race-free.
        write_param(stack_off, alloc_ap_stack());
        write_param(index_off, index as u64);

        // INIT-SIPI-SIPI with the spec's inter-IPI delays (crude but ample under QEMU).
        let before = CPUS_ONLINE.load(Ordering::SeqCst);
        apic::local::send_init(apic_id);
        crude_delay(1_000_000);
        apic::local::send_sipi(apic_id, sipi_vector);
        crude_delay(500_000);
        apic::local::send_sipi(apic_id, sipi_vector);

        // Bounded wait for this AP to report online.
        let mut spun = 0u64;
        while CPUS_ONLINE.load(Ordering::SeqCst) == before && spun < 50_000_000 {
            core::hint::spin_loop();
            spun += 1;
        }
        if CPUS_ONLINE.load(Ordering::SeqCst) == before {
            serial_println!("WARNING: AP apic_id {} did not come online", apic_id);
        }
    }

    // Every AP has now either reported online or been given up on — the trampoline will not
    // be entered again, so its low identity mapping can come down. `unmap` clears only the
    // leaf (L1) entry: the `0x8000` translation is gone, so nothing can execute or read the
    // trampoline page again. It does NOT prune the intermediate tables, so the PML4 slot-0
    // entry stays present (pointing at a now-empty chain) — harmless, since the kernel runs
    // entirely in the high half and never touches slot 0, and the canonical high/low split
    // shares only the high-half slots (256..512) into each process, never slot 0. Removing
    // the stale executable low mapping is correct hygiene regardless.
    //
    // Do NOT deallocate the returned frame: `identity_map` built it straight from
    // `TRAMPOLINE_PHYS` (`PhysFrame::containing_address`), not via `frame_allocator`, because
    // the trampoline lives in low reserved memory (below 1 MiB) that the frame allocator
    // never owned. Freeing it here would hand the allocator a frame it never allocated,
    // corrupting the free list.
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(TRAMPOLINE_PHYS));
    match mapper.unmap(page) {
        Ok((_frame, flush)) => flush.flush(),
        Err(e) => serial_println!("WARNING: failed to unmap AP trampoline page: {:?}", e),
    }

    // Every online core has now installed its per-CPU block, so the allocator's magazine fast
    // path can safely dereference `this_cpu()`. Turn it on.
    crate::allocator::enable_percpu_caching();
}
