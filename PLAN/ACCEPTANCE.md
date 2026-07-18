# Acceptance Criteria

_Every box must be checked (and verified) for the project to be COMPLETE._

- [ ] `cargo build` compiles the kernel with zero errors using the pinned nightly toolchain and custom x86_64-blos target.
- [ ] `cargo fmt --all -- --check` reports no formatting diffs.
- [ ] `cargo clippy --all-targets -- -D warnings` passes with no warnings.
- [ ] Running the kernel image in `qemu-system-x86_64` boots successfully and prints a visible banner to the VGA text buffer.
- [ ] The kernel writes log output over the serial port (uart_16550) observable on QEMU stdio.
- [ ] tests/basic_boot.rs passes: the kernel boots in QEMU, println! works, and it exits via the isa-debug-exit device with the success code.
- [ ] A breakpoint (int3) exception is caught by the IDT handler and execution continues (verified by a #[test_case]).
- [ ] tests/stack_overflow.rs passes: a deliberate kernel stack overflow triggers the IST double-fault handler and exits success rather than triple-faulting.
- [ ] The 8259 PIC is remapped and hardware interrupts are enabled; the timer interrupt fires repeatedly without deadlocking the kernel.
- [ ] Keyboard interrupts decode scancodes into characters via pc-keyboard and echo typed input to the screen.
- [ ] src/memory.rs builds an OffsetPageTable and a BootInfoFrameAllocator from the bootloader memory map and can map a new page.
- [ ] tests/heap_allocation.rs passes: Box allocation, a large Vec sum, and many sequential reallocations all succeed with the global allocator.
- [ ] A spawned async future runs to completion under the cooperative executor (verified by a #[test_case]).
- [ ] The async keyboard task prints keypresses driven by the executor and scancode queue.
- [ ] The interactive shell recognizes and executes at least: help, echo, clear, mem, uptime, panic.
- [ ] A src/config.rs module centralizes VGA colors, PIC offsets, and heap size, and at least one cargo feature flag toggles a subsystem at build time.
- [ ] Every `unsafe` block in the codebase is annotated with a `// SAFETY:` justification comment.
- [ ] README.md documents exact build, run, and test commands and the project boots when following them.
