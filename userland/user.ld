/* Link BlOS user programs as **position-independent** images (PIE / ET_DYN) based at 0. The kernel
 * ELF loader maps each PT_LOAD segment at a randomized base and applies the R_X86_64_RELATIVE
 * relocations from PT_DYNAMIC, so the program runs correctly wherever it is placed (ASLR).
 *
 * Each loadable section is page-aligned so segments with different protections never share a page:
 * the kernel enforces W^X per page, so a writable .data must not land on the same page as R+X code
 * (it would inherit the code page's read-only mapping and fault on the first write). The dynamic
 * metadata (.dynamic/.rela.dyn/.got) is kept — the loader reads it to relocate — and lands in the
 * read-only region (the loader patches it through the physical map, not the user mapping). */
ENTRY(_start)

SECTIONS {
    . = 0;

    .text : {
        *(.text._start)
        *(.text .text.*)
        *(.ltext .ltext.*)
    }
    . = ALIGN(0x1000);
    .rodata : { *(.rodata .rodata.*) }
    .dynamic : { *(.dynamic) }
    .rela.dyn : { *(.rela.dyn) *(.rela.text*) *(.rela.rodata*) *(.rela.data*) *(.rela.got*) }
    .got : { *(.got) *(.got.plt) }
    .data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) }
    . = ALIGN(0x1000);
    .data   : { *(.data .data.*) *(.ldata .ldata.*) }
    . = ALIGN(0x1000);
    .bss    : { *(.bss .bss.*) *(.lbss .lbss.*) *(COMMON) }

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
        *(.note*)
        *(.debug*)
        *(.dynsym)
        *(.dynstr)
        *(.hash)
        *(.gnu.hash)
    }
}
