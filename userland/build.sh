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

build() {  # build <source.rs> <fixture-name> [extra rustc flags...]
  echo "  rustc $1 -> tests/fixtures/$2"
  rustc "${flags[@]}" "${@:3}" "$here/$1" -o "$out/$2"
  strip "$out/$2"
}

echo "Building BlOS userland ($target, static-PIE):"
build coreutils.rs   linux_coreutils   # BusyBox-style multicall: ls, cat, echo, mkdir, wc, ...
build bsh.rs         linux_bsh         # interactive shell (REPL, PATH, redirection, pipelines)
build linux_sh.rs    linux_sh          # P4 fixture: minimal isatty/fork/exec shell
build linux_proc.rs  linux_proc        # P3 fixture: fork + execve + wait4
build linux_net.rs   linux_net         # P7 fixture: TCP client (socket/connect/read/write)
# Node-Stage-1 capstone: a REAL multi-threaded std program (musl pthreads/futex: mutex+condvar+join+
# TLS). Built panic=unwind (std's native config for this target) so it faithfully models a real
# pthreads program: a panicking worker unwinds to its thread boundary and is reported via join,
# rather than aborting the whole process as the file-wide panic=abort would. (Both link; unwind is
# the faithful choice and also yields a ~10× smaller binary.)
build pthreads.rs    pthreads          -C panic=unwind   # capstone: mutex/condvar/join/TLS across cores
# Node-Stage-1 Cornerstone 6: per-thread FPU (XMM/MXCSR) survives preemption. Distinct-per-thread
# f64 accumulators kept live in XMM across a long loop; a clobber across a switch ⇒ FPU_FAIL.
build fpu_threads.rs fpu_threads       -C panic=unwind   # cornerstone 6: per-thread FPU across switches
echo "Done. Sizes:"
ls -la "$out"/linux_{coreutils,bsh,sh,proc,net} "$out"/pthreads "$out"/fpu_threads
