/* Linker script for thread_min: force a W^X layout via explicit PHDRS — a read-only/executable
 * segment (.text, .rodata) and a SEPARATE, page-aligned writable/non-executable segment (.data,
 * .bss). Without explicit program headers ld packs everything into one RWX LOAD segment, which
 * violates BlOS's W^X policy. Mirrors what a real toolchain produces (see the R E vs R W split in
 * the other linux_* fixtures). Build:
 *   as --64 -o thread_min.o thread_min.S
 *   /usr/bin/ld -static -no-pie -T thread_min.ld -o thread_min thread_min.o
 */
ENTRY(_start)
PHDRS {
  text PT_LOAD FLAGS(5);   /* PF_R | PF_X */
  data PT_LOAD FLAGS(6);   /* PF_R | PF_W */
}
SECTIONS {
  . = 0x401000;
  .text   : { *(.text*) }   :text
  .rodata : { *(.rodata*) } :text
  . = ALIGN(0x1000);
  .data   : { *(.data*) }   :data
  .bss    : { *(.bss*) *(COMMON) } :data
}
