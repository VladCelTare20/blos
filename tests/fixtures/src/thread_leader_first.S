.intel_syntax noprefix
.globl _start
.section .text
# A freestanding static ET_EXEC Linux binary (no libc) that exercises the LEADER-FIRST thread-exit
# ordering — the case `tests/fixtures/thread_min` does NOT cover (there the leader exits LAST). It has
# ZERO futex dependency (Cornerstone 4 does not exist yet): a single shared flag drives everything.
#
# Ordering (the address-space leak reproducer):
#   leader (main):  clone(worker) -> store GO into the shared `go` flag (signal the worker to proceed)
#                   -> SYS_exit(0)      # a THREAD exit (syscall 60), NOT exit_group: the group LEADER
#                                       # leaves FIRST while the worker is still running.
#   worker (child): spin-read `go` until it sees GO -> busy-delay (so the leader's immediate exit is
#                   processed first, making leader-first deterministic even under SMP/work-stealing) ->
#                   write "WORKER_OK\n" -> SYS_exit(0)   # the LAST thread of the group exits here; its
#                                                        # 1 -> 0 live-thread transition must free the
#                                                        # shared address space exactly once.
#
# Under the pre-fix reap path the leader (the only orphan-marked thread) queued the shared cr3 while
# the worker was still live; `reap_dead` saw a live sibling and PERMANENTLY DROPPED the entry, and the
# worker's later last-thread exit — never orphan-marked — re-queued nothing, so the address space
# leaked every cycle. Seeing "WORKER_OK" proves the worker ran last after the leader had exited; the
# test's flat frame count proves the shared address space is still reclaimed once, at last exit.
#
# Assembled into tests/fixtures/thread_leader_first (like tests/fixtures/src/thread_min.S):
#   as --64 -o thread_leader_first.o thread_leader_first.S
#   /usr/bin/ld -static -no-pie -T thread_leader_first.ld -o thread_leader_first thread_leader_first.o
#
# clone syscall ABI (x86-64): rax=56, rdi=flags, rsi=child_stack, rdx=parent_tid, r10=child_tid,
# r8=tls. It "returns twice": rax=0 in the child (resuming on `child_stack`), rax=new tid in parent.

.set CLONE_FLAGS, 0x3D0F00      # the exact musl-pthread thread-clone flag set (see thread_min.S)
.set GO,          0x600D        # the leader's "you may proceed" signal, published to the shared flag
.set DELAY,       0x400000      # worker busy-delay iterations (~tens of ms): long enough that the
                                # leader's (few-instruction) exit path completes first, so the worker is
                                # deterministically the LAST thread out — even under SMP/work-stealing.
                                # On one core it is already leader-first (the leader runs straight to its
                                # exit before the queued worker is ever scheduled); the delay covers the
                                # concurrent-core case. Far under the test's ~60 s (60 000-tick) watchdog.

_start:
    mov  rdi, CLONE_FLAGS               # flags: the exact musl-pthread thread-clone set
    lea  rsi, [rip + child_stack_top]   # child_stack (grows down from here)
    lea  rdx, [rip + ptid_word]         # CLONE_PARENT_SETTID writes the new tid here
    lea  r10, [rip + ctid_word]         # CLONE_CHILD_CLEARTID clears this on the child's exit
    lea  r8,  [rip + tls_area]          # CLONE_SETTLS: the child's %fs thread pointer
    mov  rax, 56                        # SYS_clone
    syscall
    test rax, rax
    jz   worker                         # rax == 0  ->  we are the worker (child)

leader:
    # Signal the worker, then exit as a THREAD (leader-first). The worker's busy-delay guarantees this
    # exit is processed before the worker's, so the leader is the FIRST of the group to leave.
    mov  rax, GO
    mov  [rip + go], rax                # publish "go" to the shared address space
    mov  rax, 60                        # SYS_exit — a THREAD exit (the leader leaves; worker runs on)
    xor  rdi, rdi
    syscall
1:  jmp  1b                             # unreachable

worker:
    # Spin on the shared flag until the leader signals go (no futex, no join).
2:  mov  rax, [rip + go]
    cmp  rax, GO
    jne  2b
    # Busy-delay so the leader's exit (issued right before it set `go`) is fully processed first —
    # makes the leader-first ordering deterministic regardless of core placement / work-stealing.
    mov  rcx, DELAY
3:  dec  rcx
    jnz  3b
    # Do the work + print the sentinel: proof the worker ran to completion as the LAST thread, after
    # the leader had already exited.
    mov  rax, 1                         # SYS_write
    mov  rdi, 1                         # fd = stdout
    lea  rsi, [rip + ok_msg]
    mov  edx, OFFSET ok_len             # OFFSET forces the immediate length (see linux_nopie.S)
    syscall
    mov  rax, 60                        # SYS_exit — the LAST thread of the group exits here (1 -> 0)
    xor  rdi, rdi
    syscall
4:  jmp  4b                             # unreachable

.section .rodata
ok_msg: .ascii "WORKER_OK\n"
.set ok_len, . - ok_msg

.section .bss
.align 16
go:              .skip 8                # shared flag, zero-filled by the loader until the leader sets it
ptid_word:       .skip 8                # CLONE_PARENT_SETTID target
ctid_word:       .skip 8                # CLONE_CHILD_CLEARTID target
tls_area:        .skip 128              # the worker's TLS block (%fs base)
.align 16
child_stack:     .skip 8192             # the worker's stack (never pushed to; a valid nonzero rsp)
child_stack_top:
