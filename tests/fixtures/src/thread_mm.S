.intel_syntax noprefix
.globl _start
.section .text
# A freestanding static ET_EXEC Linux binary (no libc) that hammers the CONCURRENT memory layer from
# several threads running on DIFFERENT physical cores (Node Stage 1, Cornerstone 3). ZERO futex/join
# dependency (Cornerstone 4 does not exist yet): a shared atomic counter (`lock inc`) is the only
# synchronisation.
#
# The group leader (thread id 0) raw-`clone`s 3 workers (ids 1..3) with the exact musl-pthread flag set
# (0x3D0F00). Cornerstone 3's `spawn_thread_in` places each clone on a different, least-loaded core, so
# all 4 threads run in genuine parallel. Every thread then runs the SAME body:
#
#   repeat ROUNDS:
#     p = mmap(NULL, REGION, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS)   # a fresh disjoint region
#     write a per-thread sentinel ((id+1)<<40, never 0) to the first word of EVERY page of p
#     cur = brk(0); brk(cur + PAGE); touch the freshly-grown page                # exercise brk concurrently
#     read back EVERY page of p; if any word != sentinel -> set the shared fail flag
#
# Each thread's mmap regions are its own; a verifier mismatch means the concurrent kernel mm layer
# handed two threads overlapping memory (or lost a mapping) — i.e. a page-table race. After its body a
# thread atomically bumps `done_count`; workers `SYS_exit` (a THREAD exit), and the leader spins until
# all NTHREADS are done, then writes "MM_OK\n" (or "MM_FAIL\n" if the shared flag is set) and
# `SYS_exit_group`s. The last thread out frees the shared address space (also exercises Cornerstone 2's
# FIX-2 last-thread teardown, now under REAL multi-core).
#
# Assembled into tests/fixtures/thread_mm (like tests/fixtures/src/thread_min.S):
#   as --64 -o thread_mm.o thread_mm.S
#   /usr/bin/ld -static -no-pie -T thread_mm.ld -o thread_mm thread_mm.o
#
# clone ABI (x86-64): rax=56, rdi=flags, rsi=child_stack, rdx=parent_tid, r10=child_tid, r8=tls. It
# "returns twice": rax=0 in the child (resuming on child_stack, every other register inherited), rax=new
# tid in the parent. The child reads its id from r15 (set by the parent before `clone`, inherited).

.set CLONE_FLAGS, 0x3D0F00        # the exact musl-pthread thread-clone flag set (see thread_min.S)
.set NWORKERS,    3               # cloned workers (ids 1..3); with the leader, NTHREADS threads total
.set NTHREADS,    4
.set STACK_SZ,    0x4000          # 16 KiB per worker stack (grows down from its top)
.set ROUNDS,      8               # mmap/write/brk/verify rounds per thread
.set REGION,      0x8000          # 32 KiB (8 pages) mmap'd per round
.set PROT_RW,     3               # PROT_READ | PROT_WRITE
.set MAP_ANON,    0x22            # MAP_PRIVATE | MAP_ANONYMOUS
.set PAGE,        0x1000

_start:
    # ===== leader (thread id 0): spawn NWORKERS workers, then run the body itself =====
    xor  r14, r14                 # r14 = worker index 0..NWORKERS-1
spawn_loop:
    cmp  r14, NWORKERS
    jae  spawn_done
    lea  r15, [r14 + 1]           # r15 = worker id (1..NWORKERS) — inherited by the child
    # child_stack_top = child_stacks + (r14+1)*STACK_SZ  (top of worker r14's own stack)
    lea  rsi, [rip + child_stacks]
    lea  rax, [r14 + 1]
    imul rax, rax, STACK_SZ
    add  rsi, rax                 # rsi = this worker's child_stack_top
    mov  rdi, CLONE_FLAGS
    lea  rdx, [rip + ptid_word]   # CLONE_PARENT_SETTID target (unused; a valid writable word)
    lea  r10, [rip + ctid_word]   # CLONE_CHILD_CLEARTID target (unused; a valid writable word)
    lea  r8,  [rip + tls_area]    # CLONE_SETTLS: %fs base (unused by this no-libc fixture)
    mov  rax, 56                  # SYS_clone
    syscall
    test rax, rax
    jz   worker_entry             # rax == 0 -> we are the child worker
    inc  r14                      # parent: rax = new tid; spawn the next worker
    jmp  spawn_loop
spawn_done:
    xor  r15, r15                 # leader runs the body as thread id 0
    call body
    lock inc qword ptr [rip + done_count]
    # wait until every thread (incl. the leader) has finished its body
wait_all:
    mov  rax, [rip + done_count]
    cmp  rax, NTHREADS
    jb   wait_all
    mov  rax, [rip + fail_flag]
    test rax, rax
    jnz  print_fail
    mov  rax, 1                   # SYS_write
    mov  rdi, 1                   # fd = stdout
    lea  rsi, [rip + ok_msg]
    mov  edx, OFFSET ok_len       # OFFSET forces the immediate length (see linux_nopie.S)
    syscall
    jmp  leader_exit
print_fail:
    mov  rax, 1
    mov  rdi, 1
    lea  rsi, [rip + fail_msg]
    mov  edx, OFFSET fail_len
    syscall
leader_exit:
    mov  rax, 231                 # SYS_exit_group — the whole process exits here
    xor  rdi, rdi
    syscall
1:  jmp  1b                       # unreachable

worker_entry:
    # child resumes here: rax=0, rsp=child_stack_top, r15=id (inherited from the parent)
    call body
    lock inc qword ptr [rip + done_count]
    mov  rax, 60                  # SYS_exit — a THREAD exit (the leader keeps running)
    xor  rdi, rdi
    syscall
2:  jmp  2b                       # unreachable

# ===== shared body: r15 = thread id. Preserves r15 across all syscalls (Linux ABI clobbers only
# rcx/r11/rax); uses r12/r13/r14/rbx/rbp for its own state (also preserved). Uses no user stack push,
# so any `ret` (incl. the failure paths) returns cleanly to the caller. =====
body:
    mov  r13, ROUNDS              # r13 = rounds remaining
round_loop:
    test r13, r13
    jz   body_done
    # --- mmap a fresh disjoint region ---
    xor  rdi, rdi                 # addr = NULL
    mov  rsi, REGION              # len
    mov  rdx, PROT_RW
    mov  r10, MAP_ANON
    mov  r8, -1                   # fd
    xor  r9, r9                   # offset
    mov  rax, 9                   # SYS_mmap
    syscall
    cmp  rax, -4096               # rax in [-4095,-1] (unsigned > 0xF..F000) => error
    ja   mm_fail
    mov  r12, rax                 # r12 = region base
    # sentinel = (id+1) << 40 — unique per thread and never 0 (fresh pages read back as 0)
    lea  rbx, [r15 + 1]
    shl  rbx, 40
    # --- write the sentinel to the first word of every page ---
    mov  rbp, r12                 # cursor
    lea  r14, [r12 + REGION]      # end
wr_loop:
    cmp  rbp, r14
    jae  wr_done
    mov  [rbp], rbx
    add  rbp, PAGE
    jmp  wr_loop
wr_done:
    # --- touch brk concurrently: cur = brk(0); brk(cur + PAGE); write the old-break page ---
    xor  rdi, rdi
    mov  rax, 12                  # SYS_brk (query)
    syscall
    mov  r14, rax                 # r14 = current break (preserved across the next syscall)
    lea  rdi, [rax + PAGE]
    mov  rax, 12                  # SYS_brk (grow by one page)
    syscall
    cmp  rax, r14                 # advanced?
    jbe  brk_skip
    mov  byte ptr [r14], 0x62     # touch the freshly-mapped page ('b')
brk_skip:
    # --- verify every page still holds this thread's sentinel ---
    mov  rbp, r12                 # cursor
    lea  r14, [r12 + REGION]      # end
vf_loop:
    cmp  rbp, r14
    jae  vf_done
    mov  rax, [rbp]
    cmp  rax, rbx
    jne  verify_fail
    add  rbp, PAGE
    jmp  vf_loop
vf_done:
    dec  r13
    jmp  round_loop
body_done:
    ret

verify_fail:
mm_fail:
    lock or qword ptr [rip + fail_flag], 1
    ret                           # abandon this thread's body; the caller still accounts it

.section .rodata
ok_msg:   .ascii "MM_OK\n"
.set ok_len, . - ok_msg
fail_msg: .ascii "MM_FAIL\n"
.set fail_len, . - fail_msg

.section .bss
.align 64
done_count:   .skip 8            # atomic: threads that have finished their body
fail_flag:    .skip 8            # atomic: nonzero if any verifier saw corruption
ptid_word:    .skip 8            # CLONE_PARENT_SETTID target (shared; unused)
ctid_word:    .skip 8            # CLONE_CHILD_CLEARTID target (shared; unused)
tls_area:     .skip 128          # %fs base for the clones (unused by this no-libc fixture)
.align 64
child_stacks: .skip (NWORKERS + 1) * STACK_SZ   # worker r's stack top = child_stacks + (r+1)*STACK_SZ
