# BlOS

A lightweight, secure, fast, customizable `#![no_std]` **x86_64 operating-system kernel**
written in Rust. BlOS boots on real or emulated hardware (QEMU), safely handles CPU
exceptions and hardware interrupts, manages virtual memory with paging, provides a heap,
drives the keyboard through an async executor, and exposes an interactive in-kernel shell.

Every subsystem ships with a test that runs **inside QEMU**, so "it works" is observed,
never assumed.

## Features

- **Boot & output** — freestanding entry point, VGA text console (`println!`) and a
  16550 serial channel (`serial_println!`).
- **CPU safety** — GDT + TSS with a dedicated IST stack for the double-fault handler, a
  full IDT, and breakpoint/double-fault handlers. A kernel stack overflow becomes a
  recoverable double fault instead of a triple-fault reboot.
- **Hardware interrupts** — 8259 PIC remapped clear of the exception vectors, a timer
  tick counter, and a keyboard IRQ.
- **Memory management** — reads the bootloader memory map, an `OffsetPageTable` over
  physical memory, a bootinfo-backed frame allocator, and a `linked_list_allocator`
  kernel heap (`Box`/`Vec`/`String` all work).
- **Real SMP ("Hydra")** — boots *every* CPU core (ACPI/MADT discovery, Local+IO APIC,
  AP trampoline via INIT-SIPI-SIPI) and runs a per-core **work-stealing** runtime over
  async tasks (lock-free Chase-Lev deques + a shared injector). A **learned balancer** —
  fixed-point EWMA load + an ε-greedy multi-armed bandit — steers which cores to steal
  from. **Preemptive kernel threads** (context switch + LAPIC-timer preemption) time-slice
  even non-yielding work.
- **Async keyboard** — the IRQ only enqueues scancodes; an async task decodes them.
- **Interactive shell** — `help`, `echo`, `clear`, `mem`, `uptime`, `cores`, `sched`,
  `bench`, `panic`.
- **Customizable** — colors, PIC offsets, and heap size live in one `config` module;
  Cargo features toggle the shell and serial logging.

## Requirements

- **Rust nightly** with the `rust-src` and `llvm-tools-preview` components. These are
  pinned in `rust-toolchain.toml`, so `rustup` installs them automatically on first build.
- **[`bootimage`](https://github.com/rust-osdev/bootimage)** to turn the kernel ELF into
  a bootable BIOS image:

  ```sh
  cargo install bootimage
  ```

- **QEMU** (`qemu-system-x86_64`) to run and test.

## Build, run, test

```sh
cargo build                # build the kernel ELF
cargo bootimage            # build the bootable disk image
cargo run                  # build the image and boot it in QEMU (interactive shell)
cargo test                 # build every test as its own image and run it in QEMU
```

A [`justfile`](./justfile) wraps these plus `fmt`, `clippy`, and a `check` target that
runs the full quality gate:

```sh
just            # list recipes
just test       # run the in-QEMU test suite
just check      # fmt --check + clippy -D warnings + test
```

To boot headless and watch the serial output:

```sh
qemu-system-x86_64 -drive format=raw,file=target/x86_64-blos/debug/bootimage-blos.bin \
    -serial stdio -display none
```

## Layout

```
src/
  main.rs        kernel entry (entry_point!): brings up subsystems, runs the executor
  lib.rs         shared crate + custom test harness (test_runner, exit_qemu, init)
  config.rs      all customization knobs (colors, PIC offsets, heap size)
  vga_buffer.rs  VGA text console + print!/println!
  serial.rs      16550 UART + serial_println!
  gdt.rs         GDT + TSS with the double-fault IST stack
  interrupts.rs  IDT, exception handlers, PIC, timer + keyboard IRQs
  memory.rs      paging (OffsetPageTable) + bootinfo frame allocator + MMIO/identity maps
  allocator.rs   kernel heap (linked_list_allocator global allocator)
  shell.rs       interactive shell (line editing + commands)
  acpi.rs        RSDP/MADT discovery (CPUs, LAPIC, IO-APIC)
  apic/          Local APIC + IO-APIC (replaces the 8259 PIC); LAPIC timer + IPIs
  percpu.rs      per-CPU state via the GS base
  smp/           AP bring-up: real-mode->long-mode trampoline + INIT-SIPI-SIPI
  sched/         Hydra runtime: deque, injector, task state machine, runtime,
                 learned policy (EWMA + bandit), preemptive threads
  task/          async: Task/TaskId, single-core executor, keyboard stream
tests/           basic_boot, heap_allocation, stack_overflow, smp, scheduler, preempt
docs/            design spec + implementation plan (docs/superpowers/)
```

## Customization

Edit `src/config.rs` for colors, PIC offsets, and heap placement/size. Toggle subsystems
with Cargo features:

```sh
cargo run --no-default-features                      # raw key echo instead of the shell
cargo run --no-default-features --features shell     # shell, no serial logging
```

## Design notes

The classic BIOS `bootloader` 0.9 + `bootimage` flow is used, driving the authenticated
custom `x86_64-blos` bare-metal target with `-Z build-std`. Tests use a custom test
framework: each test binary boots in QEMU, reports over serial, and signals its result
through the `isa-debug-exit` device (`panic-abort-tests` keeps the build-std sysroot
single-cored under `cargo test`).

**Out of scope for v1** (clean seams left for later): userspace/ring-3 processes,
filesystems, networking, SMP, UEFI, and disk drivers.

## License

MIT.
