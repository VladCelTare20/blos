.intel_syntax noprefix
.globl _start
.section .text
# A freestanding static ET_EXEC Linux binary (no libc) that proves clone-as-thread in ISOLATION,
# with ZERO futex dependency (Cornerstone 4 does not exist yet). It uses raw `clone` exactly the way
# musl's pthread_create does (flags 0x3D0F00 = CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|
# CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID), a child stack in
# .bss, and a TLS pointer. The child shares the parent's address space, so a plain shared global is
# the whole synchronisation mechanism:
#
#   parent:  clone(...) -> spin reading `sentinel` until the child sets it -> write "THREAD_OK\n" ->
#            exit_group(0)
#   child:   store a sentinel into the shared global `sentinel` -> exit(0)   (a THREAD exit, not
#            exit_group: it must NOT tear down the still-running parent's shared state)
#
# Seeing THREAD_OK on the Linux stdout tap proves: the child actually ran, it shared the parent's
# memory (the parent observed the child's write), and it exited as a thread without killing the
# group. No pthread_join / mutex / condvar / futex anywhere.
#
# Assembled into tests/fixtures/thread_min (like tests/fixtures/src/linux_tgid.S):
#   as --64 -o thread_min.o thread_min.S
#   /usr/bin/ld -static -no-pie -z max-page-size=0x1000 -Ttext=0x401000 -o thread_min thread_min.o
#
# The clone syscall ABI (x86-64): rax=56, rdi=flags, rsi=child_stack, rdx=parent_tid, r10=child_tid,
# r8=tls. It "returns twice": rax=0 in the child (resuming on `child_stack`), rax=new tid in parent.

.set CLONE_FLAGS, 0x3D0F00
.set SENTINEL,    0x5A5A

_start:
    mov  rdi, CLONE_FLAGS               # flags: the exact musl-pthread thread-clone set
    lea  rsi, [rip + child_stack_top]   # child_stack (grows down from here)
    lea  rdx, [rip + ptid_word]         # CLONE_PARENT_SETTID writes the new tid here
    lea  r10, [rip + ctid_word]         # CLONE_CHILD_CLEARTID clears this on the child's exit
    lea  r8,  [rip + tls_area]          # CLONE_SETTLS: the child's %fs thread pointer
    mov  rax, 56                        # SYS_clone
    syscall
    test rax, rax
    jz   child                          # rax == 0  ->  we are the child

parent:
    # Spin on the shared global until the child stores the sentinel (no futex, no join).
1:  mov  rax, [rip + sentinel]
    cmp  rax, SENTINEL
    jne  1b
    mov  rax, 1                         # SYS_write
    mov  rdi, 1                         # fd = stdout
    lea  rsi, [rip + ok_msg]
    mov  edx, OFFSET ok_len             # OFFSET forces the immediate length (see linux_nopie.S)
    syscall
    mov  rax, 231                       # SYS_exit_group — the whole process exits here
    xor  rdi, rdi
    syscall
2:  jmp  2b                             # unreachable

child:
    mov  rax, SENTINEL
    mov  [rip + sentinel], rax          # publish to the shared address space
    mov  rax, 60                        # SYS_exit — THREAD exit only (parent keeps running)
    xor  rdi, rdi
    syscall
3:  jmp  3b                             # unreachable

.section .rodata
ok_msg: .ascii "THREAD_OK\n"
.set ok_len, . - ok_msg

.section .bss
.align 16
sentinel:        .skip 8                # shared flag, zero-filled by the loader until the child sets it
ptid_word:       .skip 8                # CLONE_PARENT_SETTID target
ctid_word:       .skip 8                # CLONE_CHILD_CLEARTID target
tls_area:        .skip 128              # the child's TLS block (%fs base)
.align 16
child_stack:     .skip 8192             # the child's stack (never pushed to; a valid nonzero rsp)
child_stack_top:
