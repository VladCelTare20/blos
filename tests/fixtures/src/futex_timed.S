.intel_syntax noprefix
.globl _start
.section .text
# A freestanding static ET_EXEC Linux binary (no libc) that exercises the futex TIMED wait as a
# real PARK (Node Stage 2, Task 2). Raw `SYS_futex` only — no pthread/glibc/musl.
#
#   leader A:  clone counter C (spins a shared 64-bit `cnt` forever) and kicker K
#              -> normal-wake sub-test: FUTEX_WAIT(&ww,1, 2s) parked until K sets ww=0 + FUTEX_WAKE
#                 (a wake BEFORE the 2s timeout must end the wait -> not -ETIMEDOUT)
#              -> timed-out + park sub-test: snapshot cnt; FUTEX_WAIT_BITSET(&nochange,0, 40ms) on a
#                 word nobody wakes -> must return -ETIMEDOUT; snapshot cnt again. During those 40 ms
#                 the co-scheduled counter C must advance by >= TARGET (proving A truly PARKED and
#                 yielded its core rather than busy-spinning the machine to a halt).
#              -> "FUTEX_TIMED_OK\n" -> exit_group(0). Any failure -> "FUTEX_TIMED_FAIL\n" -> exit(1).
#   counter C: rax=0 child; `lock inc [cnt]` forever (killed by A's exit_group).
#   kicker  K: brief spin-delay, then `ww=0; FUTEX_WAKE(&ww,1)`; SYS_exit (thread).
#
# The 40 ms timed wait is the DOMINANT activity, so C's measured delta is accrued predominantly while
# A is in the wait. Under the OLD busy-poll timed-wait A stayed RUNNABLE and yield-spun for 40 ms;
# under the NEW timer-wheel park A blocks and is woken by the wheel. Both return -ETIMEDOUT, but only
# the park lets the machine sleep the waiter's core between 1 kHz wheel ticks.
#
# Assembled into tests/fixtures/futex_timed (like tests/fixtures/src/futex_pp.S):
#   /usr/bin/as --64 -o futex_timed.o futex_timed.S
#   /usr/bin/ld -static -no-pie -T futex_timed.ld -o futex_timed futex_timed.o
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
.set ETIMEDOUT,     110
.set TARGET,        10000          # min `cnt` increments C must land during A's 40 ms park (a spinning
                                   # core does far more even under slow TCG; low enough to be robust)
.set K_DELAY,       2000000        # kicker spin-delay iterations (~let A reach its park first)

_start:
    # ===== leader A: spawn counter C =====
    mov  rdi, CLONE_FLAGS
    lea  rsi, [rip + c_stack_top]
    lea  rdx, [rip + c_ptid]
    lea  r10, [rip + c_ctid]
    lea  r8,  [rip + c_tls]
    mov  rax, SYS_CLONE
    syscall
    test rax, rax
    jz   counter_entry                 # rax == 0  ->  we are counter C

    # ===== leader A: spawn kicker K =====
    mov  rdi, CLONE_FLAGS
    lea  rsi, [rip + k_stack_top]
    lea  rdx, [rip + k_ptid]
    lea  r10, [rip + k_ctid]
    lea  r8,  [rip + k_tls]
    mov  rax, SYS_CLONE
    syscall
    test rax, rax
    jz   kicker_entry                  # rax == 0  ->  we are kicker K

    # ----- normal-wake sub-test: a wake BEFORE the timeout must return (not -ETIMEDOUT) -----
    mov  dword ptr [rip + ww], 1       # ball is "held" (K will release it to 0 and wake)
wake_wait:
    mov  eax, [rip + ww]
    test eax, eax
    jz   wake_done                     # ww == 0  ->  K released + woke us
    lea  rdi, [rip + ww]
    mov  esi, FUTEX_WAIT
    mov  edx, 1                        # expected value (park iff *ww == 1)
    lea  r10, [rip + big_ts]           # 2 s relative timeout — only a wake should end this
    mov  rax, SYS_FUTEX
    syscall
    cmp  rax, -ETIMEDOUT               # a 2 s timeout firing means the wake path is broken
    je   fail
    jmp  wake_wait                     # -EAGAIN (ww already 0) or 0 (woken): re-check at the top
wake_done:

    # ----- timed-out + park sub-test -----
    mov  r14, qword ptr [rip + cnt]    # c0: counter before the 40 ms wait
    mov  r15, 8                        # bounded retries (in case of a spurious wake)
timed_loop:
    lea  rdi, [rip + nochange]
    mov  esi, FUTEX_WAIT_BS
    mov  edx, 0                        # expected value (word is never modified)
    lea  r10, [rip + to40_ts]          # 40 ms relative timeout
    xor  r8, r8                        # uaddr2 (unused)
    mov  r9d, 0xFFFFFFFF               # bitset = match any
    mov  rax, SYS_FUTEX
    syscall
    cmp  rax, -ETIMEDOUT               # -110 ?
    je   timed_done
    dec  r15
    jnz  timed_loop                    # spurious wake: retry
    jmp  fail                          # never timed out as expected
timed_done:
    mov  rbx, qword ptr [rip + cnt]    # c1: counter after the wait
    sub  rbx, r14                      # delta = increments C landed during A's park
    cmp  rbx, TARGET                   # C must have advanced concurrently (A parked, not wedging)
    jb   fail

    # success
    mov  rax, SYS_WRITE
    mov  rdi, 1
    lea  rsi, [rip + ok_msg]
    mov  edx, OFFSET ok_len            # OFFSET forces the immediate length (see linux_nopie.S)
    syscall
    mov  rax, SYS_EXIT_GROUP
    xor  rdi, rdi
    syscall
1:  jmp  1b

fail:
    mov  rax, SYS_WRITE
    mov  rdi, 1
    lea  rsi, [rip + fail_msg]
    mov  edx, OFFSET fail_len
    syscall
    mov  rax, SYS_EXIT_GROUP
    mov  rdi, 1
    syscall
2:  jmp  2b

counter_entry:
    # ===== counter C: rax=0, rsp=c_stack_top, address space shared with A =====
c_spin:
    lock inc qword ptr [rip + cnt]     # atomic so A reads a coherent 64-bit value
    jmp  c_spin                        # forever — A's exit_group tears the whole group down

kicker_entry:
    # ===== kicker K: rax=0, rsp=k_stack_top; release the ball and wake A once =====
    mov  rcx, K_DELAY
k_delay:
    dec  rcx
    jnz  k_delay
    mov  dword ptr [rip + ww], 0       # release: a late-arming A now sees -EAGAIN (no lost wakeup)
    lea  rdi, [rip + ww]
    mov  esi, FUTEX_WAKE
    mov  edx, 1                        # wake 1
    mov  rax, SYS_FUTEX
    syscall
    mov  rax, SYS_EXIT                 # THREAD exit (leader keeps running)
    xor  rdi, rdi
    syscall
3:  jmp  3b

.section .rodata
ok_msg:   .ascii "FUTEX_TIMED_OK\n"
.set ok_len, . - ok_msg
fail_msg: .ascii "FUTEX_TIMED_FAIL\n"
.set fail_len, . - fail_msg
.align 8
to40_ts:                               # struct timespec { tv_sec=0; tv_nsec=40_000_000 } (40 ms)
    .quad 0
    .quad 40000000
big_ts:                                # struct timespec { tv_sec=2; tv_nsec=0 } (wake-path safety net)
    .quad 2
    .quad 0

.section .bss
.align 64
cnt:          .skip 8                  # shared counter incremented by C, sampled by A around the wait
ww:           .skip 4                  # normal-wake handshake word (1 = held, 0 = released by K)
nochange:     .skip 4                  # never modified — the timeout target
.align 8
c_ptid:       .skip 8                  # CLONE_PARENT_SETTID target for C (unused)
c_ctid:       .skip 8                  # CLONE_CHILD_CLEARTID target for C (unused)
c_tls:        .skip 128               # %fs base for C's clone (unused by this no-libc fixture)
k_ptid:       .skip 8
k_ctid:       .skip 8
k_tls:        .skip 128
.align 16
c_stack:      .skip 16384             # counter C's stack (grows down from the top)
c_stack_top:
k_stack:      .skip 16384             # kicker K's stack
k_stack_top:
