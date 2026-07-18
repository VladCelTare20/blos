# Round 1 — score 18

phase_status: continue
complete: False
revert: False

## Notes
Not authentic green — worker validated in a private ~/.bashrc toolchain the deterministic verifier can't see. Code scaffold is salvageable (no revert); two hard blockers: fix rustc-abi=x86-softfloat, and make the /home nightly toolchain resolve in a bare non-interactive shell. This is the #1 priority — every future iteration FAILS verification until the canonical env runs nightly cargo/fmt/clippy. Do NOT proceed to VGA until all four checks are genuinely green.

## Findings
- [high] False green: worker reported all checks pass, deterministic verifier fails all four: Worker committed 'All VERIFY.md checks pass cleanly' but ground-truth verification shows cargo build/fmt/clippy/test all FAIL. The worker only validated inside a private toolchain env (nightly on /home wired via ~/.bashrc) that the canonical verifier never sees. Green must be reproduced in the same non-interactive shell the verifier uses, not a personalized login shell.
- [high] Invalid custom-target field: rustc-abi 'softfloat': x86_64-blos.json line 23 sets "rustc-abi": "softfloat"; current rustc rejects it (allowed: 'x86-sse2', 'x86-softfloat'). This alone breaks `cargo build` regardless of toolchain. Fix to "x86-softfloat" (matches the +soft-float feature set).
- [high] Nightly toolchain unreachable by the deterministic verifier: Verifier shell resolves /usr/bin/cargo + /usr/bin/rustc (Red Hat STABLE 1.92.0, no rustup) — so build-std + custom target are impossible and `cargo fmt`/`cargo clippy` report 'no such command'. The full nightly toolchain (with rust-src, rustfmt, clippy) IS installed at /home/rust-toolchain/rustup/toolchains/nightly-x86_64-unknown-linux-gnu, but only exported via ~/.bashrc. Must make nightly resolve for a bare `bash -c` invocation (e.g. wrapper shims in /usr/local/bin that export CARGO_HOME/RUSTUP_HOME and exec the rustup shims).
- [med] Root filesystem / is 100% full (137M free); default cargo caches/target dir will fail: / is at 100% (137M free); /home has 687G. Default CARGO_HOME (~/.cargo) and ./target land on /, so dependency downloads (later tasks add x86_64, spin, etc.) and build-std artifacts will hit ENOSPC. CARGO_TARGET_DIR is currently only set via ~/.bashrc (invisible to verifier). Relocate target-dir via committed .cargo/config.toml [build] target-dir and route CARGO_HOME to /home in the wrappers.
- [low] Backlog marks Scaffold [x] though it does not build: The Scaffold item is checked but its acceptance ('compiles via cargo build') is unmet. Reopened via backlog_ops.
