.intel_syntax noprefix
.globl _start
.section .text
_start:
    mov rax, 1              # SYS_write
    mov rdi, 1              # fd = stdout
    lea rsi, [rip + msg]
    mov edx, OFFSET msglen  # NB: bare "mov rdx, msglen" assembles as a load from absolute
                             # address msglen (GAS Intel-syntax treats a bare symbol operand as
                             # memory, not immediate); OFFSET forces the immediate value.
    syscall
    mov rax, 231            # SYS_exit_group
    xor rdi, rdi
    syscall
.section .rodata
msg:   .ascii "nopie at 0x400000\n"
.set msglen, . - msg
