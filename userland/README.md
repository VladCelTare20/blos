# BlOS userland

Real, unmodified **static-PIE musl Linux binaries** that BlOS runs through its Linux-ABI
personality (`src/linux/`). The same binaries run unchanged on real Linux — BlOS is running
standard Linux software, not BlOS-specific programs.

| source          | fixture                      | what it is |
|-----------------|------------------------------|------------|
| `coreutils.rs`  | `tests/fixtures/linux_coreutils` | BusyBox-style multicall coreutils (`ls cat echo pwd mkdir rmdir rm touch cp mv wc head tail env uname true false yes seq basename dirname sleep`), dispatched by `argv[0]` |
| `bsh.rs`        | `tests/fixtures/linux_bsh`   | an interactive shell: REPL, `PATH` lookup, `<`/`>`/`>>` redirection, `\|` pipelines, builtins (`cd pwd export exit help`), `fork`+`execve`+`wait4` |
| `linux_sh.rs`   | `tests/fixtures/linux_sh`    | P4 fixture: probes `isatty`, reads a line, forks/execs a child |
| `linux_proc.rs` | `tests/fixtures/linux_proc`  | P3 fixture: `fork` → child `execve`s itself → parent `wait4`s |
| `linux_net.rs`  | `tests/fixtures/linux_net`   | P7 fixture: a TCP client (`socket`/`connect`/`write`/`read`) |

## Why static-PIE (not the prebuilt BusyBox)

The official prebuilt BusyBox is a **non-PIE `ET_EXEC`** fixed at `0x400000`. BlOS's own kernel is
currently loaded at low addresses (~`0x200000`–`0x4DA000`), so a fixed-address binary there would
collide with the kernel. Supporting arbitrary fixed-address ELFs needs the kernel relocated to the
higher half (a large change tracked for a later phase). Static-**PIE** binaries self-relocate and
load high in the per-process user slot, which the loader already supports — so the userland is
built static-PIE. `rustc --target x86_64-unknown-linux-musl` produces exactly that.

## Rebuild

```sh
rustup target add x86_64-unknown-linux-musl   # once
./build.sh
```
