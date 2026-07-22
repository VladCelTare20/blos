.intel_syntax noprefix
.globl _start
.section .text
# A freestanding static ET_EXEC Linux binary (no libc) that proves the `futex` syscall (Node Stage 1,
# Cornerstone 4) in ISOLATION — raw `SYS_futex` only, no pthread/glibc/musl. Two threads ping-pong a
# shared 32-bit word through FUTEX_WAIT/FUTEX_WAKE, then the leader proves the timeout path, then
# prints FUTEX_OK.
#
#   leader A:  clone worker B  ->  ROUNDS x { wait until w==0 (FUTEX_WAIT(&w,1)); w=1; FUTEX_WAKE(&w) }
#              -> wait for B done -> timeout test -> "FUTEX_OK\n" -> exit_group(0)
#   worker B:  ROUNDS x { wait until w==1 (FUTEX_WAIT(&w,0)); w=0; FUTEX_WAKE(&w) }
#              -> set bdone=1; FUTEX_WAKE(&bdone) -> SYS_exit (THREAD exit, leader keeps running)
#
# `w` starts 0 (ball at A). A hits to B (w=1) and wakes; B hits back (w=0) and wakes; repeat. The
# FUTEX_WAIT compare-and-block is what makes this race-free: a hit that lands between the peer's
# "load w" and its "FUTEX_WAIT" is caught by the in-kernel value compare (-EAGAIN, no block) or by the
# wake finding the now-enqueued waiter. Seeing FUTEX_OK proves both wake directions delivered ROUNDS
# times AND the relative-timeout path returned -ETIMEDOUT.
#
# Assembled into tests/fixtures/futex_pp (like tests/fixtures/src/thread_min.S):
#   as --64 -o futex_pp.o futex_pp.S
#   /usr/bin/ld -static -no-pie -T futex_pp.ld -o futex_pp futex_pp.o
#
# futex ABI (x86-64): rax=202, rdi=uaddr, rsi=op, rdx=val/count, r10=timespec*(WAIT)/-, r8=uaddr2(-),
# r9=val3(bitset). clone ABI: rax=56, rdi=flags, rsi=child_stack, rdx=ptid, r10=ctid, r8=tls.

.set CLONE_FLAGS,   0x3D0F00       # the exact musl-pthread thread-clone flag set (see thread_min.S)
.set SYS_FUTEX,     202
.set SYS_CLONE,     56
.set SYS_WRITE,     1
.set SYS_EXIT,      60
.set SYS_EXIT_GROUP,231
.set FUTEX_WAIT,    128            # FUTEX_WAIT | FUTEX_PRIVATE_FLAG
.set FUTEX_WAKE,    129            # FUTEX_WAKE | FUTEX_PRIVATE_FLAG
.set FUTEX_WAIT_BS, 137            # FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG
.set ROUNDS,        256            # ping-pong rounds each direction (each is a real cross-core
                                   # park/IPI-wake round-trip — kept modest so the emulated-SMP run
                                   # finishes well inside the harness's 120 s wall-clock budget)
.set ETIMEDOUT,     110

_start:
    # ===== leader (thread A): spawn worker B, then run A's half of the ping-pong =====
    mov  rdi, CLONE_FLAGS
    lea  rsi, [rip + child_stack_top]
    lea  rdx, [rip + ptid_word]
    lea  r10, [rip + ctid_word]
    lea  r8,  [rip + tls_area]
    mov  rax, SYS_CLONE
    syscall
    test rax, rax
    jz   worker_entry                  # rax == 0  ->  we are worker B

    mov  r12, ROUNDS                   # A's remaining rounds
A_round:
    test r12, r12
    jz   A_done
A_wait:                                # wait until the ball is at A (w == 0)
    mov  eax, [rip + w]
    test eax, eax
    jz   A_hit
    lea  rdi, [rip + w]                # w == 1: park until B hits back
    mov  esi, FUTEX_WAIT
    mov  edx, 1                        # expected value
    xor  r10, r10                      # NULL timeout (block forever)
    mov  rax, SYS_FUTEX
    syscall
    jmp  A_wait                        # re-check (spurious/real wake both loop here)
A_hit:
    mov  dword ptr [rip + w], 1        # hit to B
    lea  rdi, [rip + w]
    mov  esi, FUTEX_WAKE
    mov  edx, 1                        # wake 1
    mov  rax, SYS_FUTEX
    syscall
    dec  r12
    jmp  A_round
A_done:
    # Wait for B to finish its half (proves B's wakes reached A, and A's reached B), then time out.
B_join:
    mov  eax, [rip + bdone]
    test eax, eax
    jnz  timeout_test
    lea  rdi, [rip + bdone]
    mov  esi, FUTEX_WAIT
    mov  edx, 0
    xor  r10, r10
    mov  rax, SYS_FUTEX
    syscall
    jmp  B_join

timeout_test:
    # FUTEX_WAIT_BITSET on `nochange` (== 0) with a short RELATIVE timeout: nobody wakes it, so it
    # must return -ETIMEDOUT. Retry a bounded number of times in case of a spurious wake.
    mov  r13, 8                        # max attempts
tt_loop:
    lea  rdi, [rip + nochange]
    mov  esi, FUTEX_WAIT_BS
    mov  edx, 0                        # expected value
    lea  r10, [rip + timeout_ts]       # relative timespec
    xor  r8, r8                        # uaddr2 (unused)
    mov  r9d, 0xFFFFFFFF               # bitset = match any
    mov  rax, SYS_FUTEX
    syscall
    cmp  rax, -ETIMEDOUT               # -110 ?
    je   print_ok
    dec  r13
    jnz  tt_loop
    jmp  print_fail                    # never timed out as expected

print_ok:
    mov  rax, SYS_WRITE
    mov  rdi, 1
    lea  rsi, [rip + ok_msg]
    mov  edx, OFFSET ok_len            # OFFSET forces the immediate length (see linux_nopie.S)
    syscall
    mov  rax, SYS_EXIT_GROUP
    xor  rdi, rdi
    syscall
1:  jmp  1b

print_fail:
    mov  rax, SYS_WRITE
    mov  rdi, 1
    lea  rsi, [rip + fail_msg]
    mov  edx, OFFSET fail_len
    syscall
    mov  rax, SYS_EXIT_GROUP
    mov  rdi, 1
    syscall
2:  jmp  2b

worker_entry:
    # ===== worker B: rax=0, rsp=child_stack_top, address space shared with A =====
    mov  r12, ROUNDS                   # B's remaining rounds
B_round:
    test r12, r12
    jz   B_done
B_wait:                                # wait until the ball is at B (w == 1)
    mov  eax, [rip + w]
    cmp  eax, 1
    je   B_hit
    lea  rdi, [rip + w]                # w == 0: park until A hits
    mov  esi, FUTEX_WAIT
    mov  edx, 0                        # expected value
    xor  r10, r10
    mov  rax, SYS_FUTEX
    syscall
    jmp  B_wait
B_hit:
    mov  dword ptr [rip + w], 0        # hit back to A
    lea  rdi, [rip + w]
    mov  esi, FUTEX_WAKE
    mov  edx, 1
    mov  rax, SYS_FUTEX
    syscall
    dec  r12
    jmp  B_round
B_done:
    mov  dword ptr [rip + bdone], 1    # signal the leader's B_join
    lea  rdi, [rip + bdone]
    mov  esi, FUTEX_WAKE
    mov  edx, 1
    mov  rax, SYS_FUTEX
    syscall
    mov  rax, SYS_EXIT                 # THREAD exit (the leader keeps running)
    xor  rdi, rdi
    syscall
3:  jmp  3b

.section .rodata
ok_msg:   .ascii "FUTEX_OK\n"
.set ok_len, . - ok_msg
fail_msg: .ascii "FUTEX_FAIL\n"
.set fail_len, . - fail_msg
.align 8
timeout_ts:                            # struct timespec { tv_sec=0; tv_nsec=20_000_000 } (20 ms, relative)
    .quad 0
    .quad 20000000

.section .bss
.align 64
w:            .skip 4                  # shared ping-pong word (0 = ball at A, 1 = ball at B)
bdone:        .skip 4                  # B-finished flag (leader joins on it)
nochange:     .skip 4                  # never modified — the timeout target
.align 8
ptid_word:    .skip 8                  # CLONE_PARENT_SETTID target (unused)
ctid_word:    .skip 8                  # CLONE_CHILD_CLEARTID target (unused)
tls_area:     .skip 128                # %fs base for the clone (unused by this no-libc fixture)
.align 16
child_stack:  .skip 16384             # worker B's stack (grows down from the top)
child_stack_top:
