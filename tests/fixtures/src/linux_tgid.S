.intel_syntax noprefix
.globl _start
.section .text
# A freestanding static ET_EXEC Linux binary (no libc) that proves the tid/tgid identity split for a
# single-threaded process: it calls getpid() and gettid() and — because a lone thread is its own
# thread group — they MUST be equal. It writes "TGID-OK\n" iff getpid() == gettid(), else
# "TGID-FAIL\n", then exit_group(0). Assembled from this source into tests/fixtures/linux_tgid:
#   as --64 -o linux_tgid.o linux_tgid.S
#   /usr/bin/ld -static -no-pie -z max-page-size=0x1000 -Ttext=0x401000 -o linux_tgid linux_tgid.o
_start:
    mov rax, 39             # SYS_getpid
    syscall
    mov rbx, rax            # rbx = pid (tgid)
    mov rax, 186            # SYS_gettid
    syscall                 # rax = tid
    cmp rax, rbx            # tid == tgid ?
    jne fail
    mov rax, 1              # SYS_write
    mov rdi, 1              # fd = stdout
    lea rsi, [rip + ok_msg]
    mov edx, OFFSET ok_len  # OFFSET forces the immediate length (see linux_nopie.S)
    syscall
    jmp done
fail:
    mov rax, 1              # SYS_write
    mov rdi, 1
    lea rsi, [rip + fail_msg]
    mov edx, OFFSET fail_len
    syscall
done:
    mov rax, 231            # SYS_exit_group
    xor rdi, rdi
    syscall
1:  jmp 1b                  # unreachable: exit_group never returns
.section .rodata
ok_msg:   .ascii "TGID-OK\n"
.set ok_len, . - ok_msg
fail_msg: .ascii "TGID-FAIL\n"
.set fail_len, . - fail_msg
