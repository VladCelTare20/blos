/* Link BlOS user programs as static, position-dependent images at the conventional user load
 * address (L4 slot 1). The kernel's ELF loader maps PT_LOAD segments here; there are no dynamic
 * relocations, so the image runs correctly wherever the entry points.
 *
 * Each loadable section is page-aligned so segments with different protections never share a page:
 * the kernel enforces W^X per page, so a writable .data must not land on the same page as R+X code
 * (it would inherit the code page's read-only mapping and fault on the first write). The large
 * code model (see .cargo/config.toml) emits code/data into .ltext/.ldata/.lbss, so fold those in
 * next to their ordinary counterparts. */
ENTRY(_start)

SECTIONS {
    . = 0x8000000000;

    .text : {
        *(.text._start)
        *(.text .text.*)
        *(.ltext .ltext.*)
    }
    . = ALIGN(0x1000);
    .rodata : { *(.rodata .rodata.*) }
    . = ALIGN(0x1000);
    .data   : { *(.data .data.*) *(.ldata .ldata.*) }
    . = ALIGN(0x1000);
    .bss    : { *(.bss .bss.*) *(.lbss .lbss.*) *(COMMON) }

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
        *(.note*)
        *(.debug*)
    }
}
