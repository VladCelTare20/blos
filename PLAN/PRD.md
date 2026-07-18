# BlOS — A Professional Rust Operating System Kernel

## Purpose
Build a bootable, `#![no_std]` x86_64 operating system kernel in Rust that is **lightweight, secure, fast, and customizable**. The system boots on real/emulated hardware (QEMU), prints to screen and serial, handles CPU exceptions and hardware interrupts safely, manages physical/virtual memory with paging, provides a heap allocator, drives the keyboard, runs cooperative async tasks, and exposes an interactive in-kernel shell. Correctness is enforced by an in-QEMU integration test harness — every subsystem ships with a runnable test.

## Why this scope
A "full professional OS" is unbounded; a **rock-solid, well-tested microkernel-style core** is achievable, verifiable, and genuinely excellent. We build the hard, high-value foundations (boot, memory safety, interrupts, allocation, concurrency, I/O) to production quality rather than a shallow feature sprawl. YAGNI: no networking stack, no filesystem, no userspace processes in v1 — those are explicitly out of scope but the architecture leaves clean seams for them.

## Target & Toolchain
- Architecture: `x86_64`, custom bare-metal target (`x86_64-blos.json`), no host OS.
- Rust: pinned **nightly** (via `rust-toolchain.toml`) with `build-std` for `core`/`alloc`/`compiler_builtins`.
- Bootloader: `bootloader` crate (BIOS), producing a bootable image via `bootimage`.
- Emulator: `qemu-system-x86_64` for running and testing.

## Tech Stack (crates)
`bootloader`, `x86_64`, `spin`, `lazy_static`, `volatile`, `uart_16550` (serial), `pic8259` (8259 PIC), `pc-keyboard`, `linked_list_allocator`, `crossbeam-queue` (task scheduling), `conquer-once`.

## Features
1. **Boot & output**: freestanding entry point, VGA text buffer `println!`, serial `serial_println!`.
2. **CPU safety**: GDT + TSS with dedicated double-fault stack (IST), full IDT, breakpoint/page-fault/double-fault handlers.
3. **Hardware interrupts**: 8259 PIC remap, timer tick, keyboard IRQ with scancode decoding.
4. **Memory management**: read bootloader memory map, `BootInfoFrameAllocator`, `OffsetPageTable` virtual memory, page mapping.
5. **Heap**: dedicated heap region mapped + `linked_list_allocator` as global allocator; `Box`/`Vec`/`Rc` work.
6. **Concurrency**: cooperative async/await executor with a `Waker`, keyboard-driven async stream.
7. **Shell**: interactive command interpreter (`help`, `mem`, `echo`, `clear`, `uptime`, `panic`).
8. **Customization**: feature flags and a `config` module (VGA colors, PIC offsets, heap size) editable in one place.

## Constraints
- Strictly `#![no_std]`; only `core` + `alloc`. No `std`.
- No `unsafe` outside clearly-audited hardware-facing modules; each `unsafe` block carries a `// SAFETY:` comment.
- Deterministic tests: every integration test exits QEMU with a defined success/failure code and asserts on serial output.
- Must build reproducibly from `cargo build`; must pass `cargo fmt` and `cargo clippy -D warnings`.

## Acceptance Criteria (summary)
The kernel builds, boots in QEMU, prints to VGA+serial, survives a breakpoint exception, catches a double fault without triple-faulting, allocates on the heap, decodes keystrokes, runs an async task to completion, and every listed integration test passes in QEMU. Full list in `acceptance_criteria`.

## Out of Scope (v1)
Userspace/ring-3 processes, filesystems, networking, SMP/multicore, UEFI boot, disk drivers, dynamic linking.