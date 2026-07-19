#!/usr/bin/env bash
# Build BlOS's Linux userland: each program here is an ordinary static-PIE musl Linux binary — the
# exact same file runs unchanged on real Linux. BlOS runs them through its Linux-ABI personality
# (see src/linux/). The built binaries are checked in under tests/fixtures/ as the integration-test
# programs; rebuild them with this script after editing a source.
#
# Requires: the rustc `x86_64-unknown-linux-musl` target (`rustup target add x86_64-unknown-linux-musl`).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
out="$here/../tests/fixtures"
target="x86_64-unknown-linux-musl"
flags=(--edition 2021 --target "$target" -C target-feature=+crt-static -C opt-level=z -C panic=abort)

build() {  # build <source.rs> <fixture-name>
  echo "  rustc $1 -> tests/fixtures/$2"
  rustc "${flags[@]}" "$here/$1" -o "$out/$2"
  strip "$out/$2"
}

echo "Building BlOS userland ($target, static-PIE):"
build coreutils.rs   linux_coreutils   # BusyBox-style multicall: ls, cat, echo, mkdir, wc, ...
build bsh.rs         linux_bsh         # interactive shell (REPL, PATH, redirection, pipelines)
build linux_sh.rs    linux_sh          # P4 fixture: minimal isatty/fork/exec shell
build linux_proc.rs  linux_proc        # P3 fixture: fork + execve + wait4
build linux_net.rs   linux_net         # P7 fixture: TCP client (socket/connect/read/write)
echo "Done. Sizes:"
ls -la "$out"/linux_{coreutils,bsh,sh,proc,net}
