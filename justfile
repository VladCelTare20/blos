# BlOS — common developer tasks. Run `just` to list recipes.
export PATH := env_var('HOME') + '/.cargo/bin:' + env_var('PATH')

# List available recipes
default:
    @just --list

# Build the kernel ELF
build:
    cargo build

# Build the bootable BIOS disk image
image:
    cargo bootimage

# Boot the kernel in QEMU (interactive shell; needs a display)
run:
    cargo run

# Boot headless, serial to the terminal (Ctrl-A X to quit QEMU)
run-headless: image
    qemu-system-x86_64 -drive format=raw,file=target/x86_64-blos/debug/bootimage-blos.bin -serial stdio -display none

# Run the full in-QEMU test suite
test:
    cargo test

# Format all code
fmt:
    cargo fmt --all

# Lint with warnings denied
clippy:
    cargo clippy --all-targets --all-features -- -D warnings

# Full quality gate: format check, clippy, and tests
check:
    cargo fmt --all -- --check
    cargo clippy --all-targets --all-features -- -D warnings
    cargo test

# Remove build artifacts
clean:
    cargo clean
