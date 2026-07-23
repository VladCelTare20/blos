.intel_syntax noprefix
.globl _start
.section .text
# A freestanding static ET_EXEC Linux binary (no libc) that proves a **blocking pipe read PARKS and
# is woken by the writer** (Node Stage 2, Task 4: the pipe retrofit onto `Readiness`/`wait_on`). No
# pthread/glibc/musl — raw syscalls only.
#
#   _start:
#     pipe2(pipefd, 0)
#     fork()
#       parent (READER):  close(write end); read(read end, buf, 64)  <-- BLOCKS ~40 ms here
#                         verify buf == "PIPEDATA42\n"; write(1, "PIPE_WAKE_OK\n"); exit_group(0)
#       child  (WRITER):  close(read end); nanosleep({0, 40 ms});  <-- child PARKS on the timer wheel
#                         write(write end, "PIPEDATA42\n"); exit_group(0)
#
# The reader blocks on an EMPTY pipe with a live writer, so it must wait ~40 ms until the child wakes
# from its nanosleep and writes. With the old busy-yield pipe_read the reader spins the wait loop
# millions of times; with the `wait_on` retrofit it PARKS and is woken by the writer's `pipe.rd.wake()`.
# The kernel harness (tests/linux_pipe_wake.rs) asserts the OK marker AND that the kernel's
# `PIPE_WAIT_TURNS` counter barely moved (the reader parked, it did not busy-spin), plus a co-scheduled
# counter kept advancing (no wedge / lost wakeup).
#
# fds live in memory (pipefd[]) and are re-loaded per syscall, so nothing depends on a register
# surviving the SYSCALL clobber (rax/rcx/r11).
#
# Assembled into tests/fixtures/linux_pipe_wake (like tests/fixtures/src/linux_timer.S):
#   as --64 -o linux_pipe_wake.o linux_pipe_wake.S
#   /usr/bin/ld -static -no-pie -T linux_pipe_wake.ld -o linux_pipe_wake linux_pipe_wake.o
#   strip linux_pipe_wake
#
# Syscall ABI (x86-64): rax=nr, args rdi, rsi, rdx, r10, r8, r9.

.set SYS_READ,       0
.set SYS_WRITE,      1
.set SYS_CLOSE,      3
.set SYS_FORK,       57
.set SYS_NANOSLEEP,  35
.set SYS_PIPE2,      293
.set SYS_EXIT_GROUP, 231

_start:
    # ---- pipe2(pipefd, 0) ----
    lea  rdi, [rip + pipefd]
    xor  esi, esi
    mov  rax, SYS_PIPE2
    syscall
    test rax, rax
    js   fail                           # pipe2 failed

    # ---- fork() ----
    mov  rax, SYS_FORK
    syscall
    test rax, rax
    js   fail                           # fork failed (parent context)
    jz   child                          # rax == 0 -> child

    # ================= parent (READER) =================
    # close the write end so we never accidentally hold it (correct EOF bookkeeping)
    mov  edi, dword ptr [rip + pipefd + 4]
    mov  rax, SYS_CLOSE
    syscall
    # read(read_fd, rbuf, 64) — BLOCKS on the empty pipe until the child writes ~40 ms from now
    mov  edi, dword ptr [rip + pipefd]
    lea  rsi, [rip + rbuf]
    mov  rdx, 64
    mov  rax, SYS_READ
    syscall
    # the read must return exactly the payload length
    cmp  rax, OFFSET pl_len
    jne  fail
    # byte-compare rbuf against the expected payload
    cld
    lea  rsi, [rip + payload]
    lea  rdi, [rip + rbuf]
    mov  rcx, OFFSET pl_len
    repe cmpsb
    jne  fail
    # success marker on stdout (the harness tap watches for this)
    mov  rax, SYS_WRITE
    mov  rdi, 1
    lea  rsi, [rip + ok_msg]
    mov  edx, OFFSET ok_len
    syscall
    mov  rax, SYS_EXIT_GROUP
    xor  edi, edi
    syscall
1:  jmp  1b                             # unreachable

    # ================= child (WRITER) =================
child:
    # close the read end (only the parent reads)
    mov  edi, dword ptr [rip + pipefd]
    mov  rax, SYS_CLOSE
    syscall
    # nanosleep({0, 40 ms}, NULL) — the child PARKS on the timer wheel while the parent is blocked
    lea  rdi, [rip + req]
    xor  esi, esi
    mov  rax, SYS_NANOSLEEP
    syscall
    # write the payload into the pipe — this wakes the parked reader
    mov  edi, dword ptr [rip + pipefd + 4]
    lea  rsi, [rip + payload]
    mov  edx, OFFSET pl_len
    mov  rax, SYS_WRITE
    syscall
    mov  rax, SYS_EXIT_GROUP
    xor  edi, edi
    syscall
2:  jmp  2b                             # unreachable

    # ================= failure path =================
fail:
    mov  rax, SYS_WRITE
    mov  rdi, 1
    lea  rsi, [rip + fail_msg]
    mov  edx, OFFSET fail_len
    syscall
    mov  rax, SYS_EXIT_GROUP
    mov  rdi, 1
    syscall
3:  jmp  3b                             # unreachable

.section .rodata
payload:  .ascii "PIPEDATA42\n"
.set pl_len,   . - payload
ok_msg:   .ascii "PIPE_WAKE_OK\n"
.set ok_len,   . - ok_msg
fail_msg: .ascii "PIPE_WAKE_FAIL\n"
.set fail_len, . - fail_msg

.section .data
.align 16
req:                                    # struct timespec { long tv_sec; long tv_nsec; }
    .quad 0                             # tv_sec  = 0
    .quad 40000000                      # tv_nsec = 40 ms
.align 16
pipefd: .zero 8                         # two int fds: [0]=read end, [1]=write end
rbuf:   .zero 64                        # reader's landing buffer
