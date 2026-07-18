/* Link BlOS user programs as static, position-dependent images at the conventional user load
 * address (L4 slot 1). The kernel's ELF loader maps PT_LOAD segments here; there are no dynamic
 * relocations, so the image runs correctly wherever the entry points. */
ENTRY(_start)

SECTIONS {
    . = 0x8000000000;

    .text : {
        *(.text._start)
        *(.text .text.*)
    }
    .rodata : { *(.rodata .rodata.*) }
    .data   : { *(.data .data.*) }
    .bss    : { *(.bss .bss.*) *(COMMON) }

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
        *(.note*)
        *(.debug*)
    }
}
