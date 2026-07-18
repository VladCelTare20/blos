# Acceptance Criteria

_Every box must be checked (and verified) for the project to be COMPLETE._

All criteria verified on nightly `1.99.0` + custom `x86_64-blos` target, QEMU 10.1.

- [x] `cargo build` compiles the kernel with zero errors using the pinned nightly toolchain and custom x86_64-blos target.
- [x] `cargo fmt --all -- --check` reports no formatting diffs.
- [x] `cargo clippy --all-targets -- -D warnings` passes with no warnings. (Verified with `--all-features` too.)
- [x] Running the kernel image in `qemu-system-x86_64` boots successfully and prints a visible banner to the VGA text buffer. (Screenshot-verified.)
- [x] The kernel writes log output over the serial port (uart_16550) observable on QEMU stdio.
- [x] tests/basic_boot.rs passes: the kernel boots in QEMU, println! works, and it exits via the isa-debug-exit device with the success code.
- [x] A breakpoint (int3) exception is caught by the IDT handler and execution continues (verified by `breakpoint_exception_returns` #[test_case]).
- [x] tests/stack_overflow.rs passes: a deliberate kernel stack overflow triggers the IST double-fault handler and exits success rather than triple-faulting.
- [x] The 8259 PIC is remapped and hardware interrupts are enabled; the timer interrupt fires repeatedly without deadlocking the kernel (`timer_interrupt_keeps_ticking`).
- [x] Keyboard interrupts decode scancodes into characters via pc-keyboard and echo typed input to the screen. (Verified end-to-end: injected `help`/`mem`/`echo`/`uptime` via QEMU sendkey, screenshot-confirmed.)
- [x] src/memory.rs builds an OffsetPageTable and a BootInfoFrameAllocator from the bootloader memory map and can map a new page (heap init maps 100 KiB; create_example_mapping helper provided).
- [x] tests/heap_allocation.rs passes: Box allocation, a large Vec sum, and many sequential reallocations all succeed with the global allocator.
- [x] A spawned async future runs to completion under the cooperative executor (`spawned_future_runs_to_completion`; plus `self_waking_future_is_repolled_and_completes`).
- [x] The async keyboard task prints keypresses driven by the executor and scancode queue (`scancode_stream_roundtrip` drives the full IRQ→queue→wake→stream path).
- [x] The interactive shell recognizes and executes at least: help, echo, clear, mem, uptime, panic.
- [x] A src/config.rs module centralizes VGA colors, PIC offsets, and heap size, and cargo feature flags (`shell`, `serial-log`) toggle subsystems at build time.
- [x] Every `unsafe` block in the codebase is annotated with a `// SAFETY:` justification comment (verified via clippy `undocumented_unsafe_blocks`).
- [x] README.md documents exact build, run, and test commands and the project boots when following them.

**Test suite: 20/20 passing in QEMU** (14 lib unit + basic_boot + 4 heap_allocation + stack_overflow).
