# Progress

Goal: Build me a full, professional, powerful and lightweight operating system in Rust! It must be as good as you can possibly code, even better, flexible and customisable, super secure and lightning fast! Bring all these features together smoothly, I want the closest thing to perfection! 

## 2026-07-18 — Environment setup + Scaffold task

**Sandbox environment note (important for every future turn):** the root filesystem
(`/`, `rl-root`) is essentially full (~30-50MB free) and the system has no nightly Rust,
no rustup, and no `qemu-system-x86_64` preinstalled. Fixed once, persistently, so it
should just work in future turns automatically:
- Installed `rustup` + nightly toolchain (rust-src, llvm-tools-preview, rustfmt, clippy)
  with `RUSTUP_HOME=/home/rust-toolchain/rustup` and `CARGO_HOME=/home/rust-toolchain/cargo`
  (the `/home` mount has hundreds of GB free; root does not). Also set
  `CARGO_TARGET_DIR=/home/rust-toolchain/target` so build artifacts never hit the full
  root disk.
- These are exported from `~/.bashrc` (PATH prepended with `$CARGO_HOME/bin`), which is
  sourced automatically since the harness initializes shells from the user's profile — do
  NOT delete/override this block, and do NOT install any large packages/caches under
  `/root` (root fs) — use `/home` for anything sizable.
- `dnf install -y rust-src qemu-kvm-core` was also run (system rust-src/std unused now that
  rustup provides its own, but `qemu-kvm-core` provides the emulator, installed as
  `/usr/libexec/qemu-kvm` not `/usr/bin/qemu-system-x86_64`). Symlinked
  `/usr/local/bin/qemu-system-x86_64 -> /usr/libexec/qemu-kvm` so `bootimage runner` /
  justfile / README can just call `qemu-system-x86_64` normally. Both `kvm` and `tcg` accel
  are available (`/dev/kvm` present); prefer `-accel kvm:tcg` (fall back to tcg) in any QEMU
  invocation for portability if this ever runs somewhere without `/dev/kvm`.
- Rust nightly target JSON specs now require `-Z json-target-spec`; this is set via
  `[unstable] json-target-spec = true` in `.cargo/config.toml` (nightly cargo honors
  `[unstable]` config-table entries without needing any CLI `-Z` flag or `RUSTC_BOOTSTRAP`
  hack, since it's a real nightly toolchain, not the stock stable `/usr/bin/cargo`).

**Task done:** Scaffold — `Cargo.toml` (bin crate `blos`, `panic = "abort"` for dev+release),
`rust-toolchain.toml` (pinned nightly + components), `x86_64-blos.json` (generated from
`rustc -Z unstable-options --print target-spec-json --target x86_64-unknown-none`, then
adapted: `panic-strategy=abort`, `disable-redzone=true`, PIE disabled), `.cargo/config.toml`
(`build.target`, `unstable.build-std=[core,compiler_builtins,alloc]`,
`unstable.json-target-spec=true`), `src/main.rs` (`#![no_std] #![no_main]`, `_start` +
`#[panic_handler]`, both spin-looping via `core::hint::spin_loop()` to satisfy clippy's
`empty_loop` lint), `.gitignore` (`/target`, bootimage output).

**Verification:** `cargo build`, `cargo fmt --all -- --check`, `cargo clippy --all-targets
-- -D warnings`, and `cargo test` all exit 0 from a fresh `bash -lc` shell (matching how
Looper invokes VERIFY.md). GREEN.
