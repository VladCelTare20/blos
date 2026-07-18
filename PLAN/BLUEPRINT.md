# BlOS Architecture Map

## Boot & flow
QEMU/BIOS → `bootloader` crate loads the kernel → `entry_point!(kernel_main)` (main.rs) hands us a `&'static BootInfo` → `blos::init()` sets up GDT, IDT, PIC, enables interrupts → `memory::init` + `allocator::init_heap` bring up virtual memory & heap → `Executor` spawns the keyboard/shell async tasks → `executor.run()` (never returns). Panics route to a serial-logging panic handler; tests route to a QEMU-exit panic handler.

## Build & toolchain environment (operational — read first)
- CANONICAL VERIFIER SHELL: the deterministic verifier runs a bare non-interactive `bash -c` (does NOT source ~/.bashrc). It must find nightly cargo/rustc/rustfmt/clippy on PATH. Default /usr/bin has ONLY system STABLE rustc 1.92.0 (no rustup, no rustfmt/clippy) — insufficient for build-std + custom target.
- The nightly toolchain (rust-src, rustfmt, clippy) is installed at `/home/rust-toolchain/rustup/toolchains/nightly-x86_64-unknown-linux-gnu`; rustup shims at `/home/rust-toolchain/cargo/bin/*`. Root fs `/` is 100% full (~137M free); `/home` has ~687G. ALL cargo caches (CARGO_HOME) and build output (CARGO_TARGET_DIR) MUST live on /home.
- REQUIRED PLUMBING: /usr/local/bin wrapper shims (cargo, rustc, rustfmt, cargo-fmt, cargo-clippy, clippy-driver, rustdoc) that export RUSTUP_HOME=/home/rust-toolchain/rustup, CARGO_HOME=/home/rust-toolchain/cargo, CARGO_TARGET_DIR=/home/rust-toolchain/target and exec the matching /home/rust-toolchain/cargo/bin shim. .cargo/config.toml also pins `[build] target-dir` on /home so it applies to every shell. VERIFY any env change with: `env -i PATH=/usr/local/bin:/usr/bin:/bin bash -c 'cd <repo> && cargo build && cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test'`.
- Custom target gotcha: `x86_64-blos.json` uses `"rustc-abi": "x86-softfloat"` (NOT "softfloat", which current rustc rejects) alongside `+soft-float`.

## Files & responsibilities
- `Cargo.toml` — crate + deps (bootloader, x86_64, spin, lazy_static, volatile, uart_16550, pic8259, pc-keyboard, linked_list_allocator, crossbeam-queue, conquer-once); `[package.metadata.bootimage]` test runner (isa-debug-exit device 0xf4, serial stdio, success exit code, timeout). Currently only the bin target + panic=abort profiles exist; deps added per task.
- `rust-toolchain.toml` — pins nightly + `rust-src`, `llvm-tools-preview`, rustfmt, clippy. (Only honored when a rustup-managed cargo runs — see Build environment.)
- `x86_64-blos.json` — custom target: no OS, soft-float (`rustc-abi=x86-softfloat`), panic=abort, disable red zone, kernel code model.
- `.cargo/config.toml` — `build-std=core,alloc,compiler_builtins` (+compiler-builtins-mem), `json-target-spec`, default `target=x86_64-blos.json`; MUST also set `[build] target-dir` on /home; later add `runner = bootimage runner` (qemu).
- `src/main.rs` — `#![no_std]#![no_main]`; currently a freestanding `_start` spin-loop + spin-loop panic handler. Evolves to `entry_point!`, `kernel_main`, prod panic handler, `#[cfg(test)]` test panic handler, boots the executor. **deps:** everything via `blos` lib.
- `src/lib.rs` (not yet created) — crate root usable by tests: `pub fn init()` (gdt::init, interrupts::init_idt, PIC init, enable interrupts); `test_runner`, `Testable`, `QemuExitCode`, `exit_qemu()`, `hlt_loop()`, `test_panic_handler`; `extern crate alloc`.
- `src/vga_buffer.rs` — `Writer` over `0xb8000` (volatile), `ColorCode`, spin `Mutex<Writer>` in `lazy_static WRITER`; `print!`/`println!`. host unit test on buffer logic.
- `src/serial.rs` — `uart_16550::SerialPort` at 0x3F8 in a `lazy_static Mutex`; `serial_print!`/`serial_println!`.
- `src/config.rs` — central tunables: VGA `Color` scheme, `PIC_1_OFFSET`/`PIC_2_OFFSET`, `HEAP_START`/`HEAP_SIZE`; feature gates `shell`/`serial-log`.
- `src/gdt.rs` — `TSS` (IST[0]=double-fault stack), `GDT`+`Selectors`; `pub fn init()`; `DOUBLE_FAULT_IST_INDEX`.
- `src/interrupts.rs` — `lazy_static IDT` (breakpoint, double_fault→gdt IST, page_fault, timer, keyboard); `InterruptIndex`; `PICS` (pic8259, config offsets); `init_idt()`; timer/keyboard handlers push scancodes + send EOI.
- `src/memory.rs` — `unsafe fn init(phys_mem_offset) -> OffsetPageTable`; `BootInfoFrameAllocator`; `create_mapping`.
- `src/allocator.rs` — `#[global_allocator] LockedHeap`; `init_heap(mapper, frame_allocator)`.
- `src/task/mod.rs` — `Task`, `TaskId`. `src/task/executor.rs` — `Executor` (BTreeMap tasks, ArrayQueue task_queue, waker_cache), `spawn`, `run` (hlt idle), `TaskWaker`. `src/task/keyboard.rs` — `SCANCODE_QUEUE` (conquer-once), `add_scancode`, `ScancodeStream`, `print_keypresses`.
- `src/shell.rs` — line buffer + `dispatch(cmd)` help/echo/clear/mem/uptime/panic.
- `tests/basic_boot.rs`, `tests/heap_allocation.rs`, `tests/stack_overflow.rs`. `README.md`/`justfile` — build/run/test + customization docs.

## Dependency & data flow
`main.rs → lib(init) → gdt, interrupts(→gdt, config, task::keyboard), memory, allocator(→memory, config)`. Runtime: IRQ (interrupts.rs) → `SCANCODE_QUEUE` → `ScancodeStream` → `print_keypresses` → `shell.dispatch`. Timer IRQ increments global `TICKS` read by `shell uptime`. Shared state behind `spin::Mutex`; interrupt handlers avoid locks held by non-interrupt code (disable-interrupts-around-WRITER) to prevent deadlock. Tests link `blos` lib and use `serial` + `exit_qemu` for observable pass/fail.