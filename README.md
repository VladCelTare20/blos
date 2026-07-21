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
  net/           e1000 driver + ARP/IPv4/ICMP/TCP/DNS over QEMU user-mode networking
  crypto/        from-scratch #![no_std] crypto suite (X25519, P-256 ECDSA, AES-GCM,
                 ChaCha20-Poly1305, HKDF/HMAC-SHA256) backing the TLS client
  tls/           from-scratch TLS 1.3 client (handshake, record layer, key schedule,
                 CA-SPKI pinning) — see "Networking, TLS & Claude" below
tests/           basic_boot, heap_allocation, stack_overflow, smp, scheduler, preempt, ...
docs/            design spec + implementation plan (docs/superpowers/)
```

## Networking, TLS & Claude

BlOS drives a real **e1000 NIC** (`src/net/`) through its own from-scratch TCP/IP stack — ARP,
IPv4, ICMP, TCP, and DNS resolution of real hostnames — over QEMU's user-mode (SLIRP) NAT
networking.

On top of that sits a from-scratch **TLS 1.3 client** (`src/tls/`): the full RFC 8446 handshake
(ClientHello…Finished), the AEAD-protected record layer, and the key schedule, backed by an
independent **`#![no_std]` crypto suite** (`src/crypto/`) — X25519, P-256 ECDSA, AES-128-GCM,
ChaCha20-Poly1305, HKDF/HMAC-SHA256 — no OpenSSL, no libc. **Server authentication**
(`src/tls/x509_spki.rs` + `src/tls/pins.rs`) is a deliberately scoped subset of X.509 that is
nonetheless a *complete* authentication for the single pinned endpoint — it requires **all three**
of: (1) the leaf certificate is **cryptographically issued by the pinned CA** — the pinned Google
Trust Services `WE1` intermediate's ECDSA signature over the leaf's `tbsCertificate` is verified,
not merely present in the chain; (2) the leaf's **SubjectAltName** `dNSName` **matches the connected
host** (exact or single-label wildcard); and (3) the peer proves possession of the leaf's private
key via the TLS 1.3 **CertificateVerify**. Together these defeat the classic public-CA-pin MITM (a
valid `WE1`-issued cert for another domain is rejected on the host check). Full X.509 chain-building,
validity/revocation, and RSA issuers are a later phase.

`SYS_TLS_*` syscalls expose per-pid TLS sessions to userspace over the existing TCP transport, and
`rt::TlsStream` plus no-alloc HTTP/JSON helpers make it easy to speak HTTPS from a ring-3 program.
Two ship today:

- **`/bin/claude`** — a native client for the Claude Messages API (`POST /v1/messages` on
  `api.anthropic.com`), reading `ANTHROPIC_API_KEY` from the environment; no Node, no Python, no
  libc anywhere in the path.
- **`/bin/https`** — a minimal `curl`-like HTTPS client for any host.

**What's proven, and how it's proven:** every crypto primitive by known-answer tests; the whole
TLS 1.3 handshake by a **byte-exact RFC 8448 §3 replay** (traffic secrets, the server's Finished
HMAC, application-data decryption, the client's Finished); the CA-pin logic; and `/bin/claude`
refusing cleanly — no network touch — when `ANTHROPIC_API_KEY` is unset. All of that is
deterministic and needs no network or key. A real end-to-end round trip to the live Claude API is
validated, when run, via `just claude-smoke` (opt-in; see `ROADMAP2.md` for the current status of
that run — it is not part of `just check`).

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

## License

MIT.
