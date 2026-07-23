.intel_syntax noprefix
.globl _start
.section .text
# A freestanding static ET_EXEC Linux binary (no libc) that proves the `nanosleep` syscall (Node
# Stage 2, Task 1: the timer wheel) in ISOLATION — a single raw `SYS_nanosleep` of 50 ms, then a
# marker on stdout. No pthread/glibc/musl.
#
#   _start:  nanosleep({tv_sec=0, tv_nsec=50_000_000}, NULL)  ->  write("TIMER_OK\n")  ->  exit_group(0)
#
# The kernel harness (tests/linux_timer.rs) measures wall-clock (TSC) + TICKS between spawn and the
# "TIMER_OK" marker: before the wheel existed, `SYS_nanosleep` was a no-op that returned instantly, so
# the marker appeared with ~0 elapsed. A real wheel-backed sleep makes ~50 ms elapse. The sleeping
# thread must PARK (not busy-spin), so a co-scheduled kernel counter keeps advancing during the sleep.
#
# Assembled into tests/fixtures/linux_timer (like tests/fixtures/src/futex_pp.S):
#   as --64 -o linux_timer.o linux_timer.S
#   /usr/bin/ld -static -no-pie -T linux_timer.ld -o linux_timer linux_timer.o
#   strip linux_timer
#
# nanosleep ABI (x86-64): rax=35, rdi=const struct timespec* req, rsi=struct timespec* rem (may be 0).

.set SYS_WRITE,      1
.set SYS_NANOSLEEP,  35
.set SYS_EXIT_GROUP, 231

_start:
    # ---- nanosleep({0, 50_000_000}, NULL) : sleep ~50 ms ----
    lea  rdi, [rip + req]               # const struct timespec* req
    xor  rsi, rsi                       # struct timespec* rem = NULL
    mov  rax, SYS_NANOSLEEP
    syscall

    # ---- write(1, "TIMER_OK\n", 9) : the harness's success marker ----
    mov  rax, SYS_WRITE
    mov  rdi, 1                         # fd = stdout
    lea  rsi, [rip + ok_msg]
    mov  edx, OFFSET ok_len             # OFFSET forces the immediate length (see linux_nopie.S)
    syscall

    # ---- exit_group(0) ----
    mov  rax, SYS_EXIT_GROUP
    xor  rdi, rdi
    syscall
1:  jmp  1b                             # unreachable

.section .rodata
ok_msg: .ascii "TIMER_OK\n"
.set ok_len, . - ok_msg

.section .data
.align 16
req:                                    # struct timespec { long tv_sec; long tv_nsec; }
    .quad 0                             # tv_sec  = 0
    .quad 50000000                      # tv_nsec = 50 ms
