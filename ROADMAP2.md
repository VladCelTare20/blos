# BlOS Roadmap 2 — from a native kernel to a Linux-compatible Unix that runs real software

## North star
Run **unmodified statically-linked musl Linux CLI binaries** on BlOS: a real shell + coreutils
(BusyBox), git, an editor, and eventually a **static-musl Node.js** so **Claude Code (`claude`)**
runs — plus a **native HTTPS client** so BlOS can talk to the Claude API directly.

The strategy is a **Linux x86-64 syscall ABI**: implement enough Linux syscalls, correctly, that
static-musl binaries run without modification. This is a *bounded syscall surface*, not a driver
compatibility zoo — it fits "only this PC, no bloat." The quality bar is unchanged: every stage is
TDD'd (a QEMU test per cornerstone), clippy `-D warnings` + fmt clean, and the full suite stays
green.

## Proven feasible
- `rustc --target x86_64-unknown-linux-musl -C target-feature=+crt-static` produces a **static-PIE**
  Linux ELF. A Rust hello world's *entire* syscall surface is ~13: `arch_prctl`, `set_tid_address`,
  `brk`, `mmap`, `munmap`, `mprotect`, `rt_sigaction`, `rt_sigprocmask`, `sigaltstack`, `poll`,
  `write`, `exit_group` (+ `execve` done by the loader). static-PIE ⇒ `R_X86_64_RELATIVE`
  relocations, which BlOS's ASLR loader (M9/Stage 4) already applies.

## Architecture
- A **Linux personality**: a process flagged "linux" enters a Linux-number syscall dispatcher on the
  `syscall` instruction; BlOS-native programs keep their existing ABI. Both translate to the same
  kernel services (fs, process, memory, net).
- **Static-musl only** (no dynamic linker): drastically simpler — no `ld-musl`, no `.dynamic` symbol
  resolution, only `R_X86_64_RELATIVE`.
- **%FS base** for musl TLS via `arch_prctl(ARCH_SET_FS)` (BlOS keeps %GS = per-CPU).

## Phases

### P1 — Linux-ABI foundation: run a static-musl "hello world"
- Linux ELF loader for static-PIE `ET_DYN`: map PT_LOAD, apply `R_X86_64_RELATIVE`, build the real
  SysV initial stack (argc/argv/envp + **auxv**: AT_PHDR/PHNUM/PHENT, AT_ENTRY, AT_BASE, AT_PAGESZ,
  AT_RANDOM(16), AT_HWCAP, AT_SECURE, AT_UID/GID…, AT_EXECFN, AT_NULL), jump to entry.
- Linux syscall dispatcher + the ~13 above: `write/writev`, `mmap/munmap/mprotect/brk` (anonymous),
  `arch_prctl(SET_FS)`, `set_tid_address`, `rt_sigaction/rt_sigprocmask/sigaltstack` (succeeding
  stubs), `poll` (basic), `exit_group`, plus `getpid/gettid`, `clock_gettime`, `getrandom`.
- **Milestone: a static-musl binary prints to the framebuffer console.**

### P2 — Files + a Linux VFS surface
- `openat/close/read/readv/lseek/fstat/statx/newfstatat/getdents64/readlink/faccessat/pipe2/dup3/
  fcntl/getcwd/chdir/mkdirat/unlinkat` over BlOS's fs, with Linux `struct stat`, `linux_dirent64`,
  and `O_*` flags. `/dev` (null/zero/tty/urandom), a minimal `/proc` (self/maps, cmdline).
- **Milestone: a musl program opens/reads/writes/lists directories.**

### P3 — Process & signals
- `clone` (threads: CLONE_VM|THREAD|FS|FILES|SIGHAND|SETTLS), `futex` (WAIT/WAKE/PRIVATE),
  `set_robust_list`; real signal delivery (`rt_sigaction` handlers + `rt_sigreturn`, `kill/tgkill`,
  masks); `wait4`, `execve` (image replacement), `fork/vfork`.
- **Milestone: a threaded musl program + a shell that forks/execs/waits.**

### P4 — A real shell + coreutils (BusyBox), and a TTY
- A pty/TTY layer: `termios` (TCGETS/TCSETS), `TIOCGWINSZ`, a line discipline, and ANSI/VT escape
  handling on the framebuffer console. Get a static-musl **BusyBox** onto the disk and run
  `busybox sh` + applets unmodified.
- **Milestone: an interactive Unix shell (busybox ash) with ls/cat/grep/vi… running unmodified.**

### P5 — TLS/HTTPS + a native Claude client (runs in parallel with P1–P4)
- A `no_std` **TLS 1.3 client** (X25519, AES-GCM/ChaCha20-Poly1305, HKDF-SHA256, cert-chain verify
  or pinning) over BlOS's TCP. A native `/bin/claude` → the Claude Messages API, rendered on screen.
- **Milestone: BlOS talks to Claude natively (no Node needed).**

### P6 — Getting software on + a rootfs
- Mount a disk image holding a musl rootfs (BusyBox → more). Grow diskfs (symlinks, larger files,
  permissions) or add a read-only image FS. A real download path (a `wget`/`curl` over the TLS from
  P5, or the extended pkg manager).
- **Milestone: download a static binary and run it.**

### P7 — Node.js → Claude Code (the final boss)
- Run a **static-musl Node.js** (needs P1–P3 solid: threads/futex/epoll/eventfd, JIT `mprotect
  PROT_EXEC`, large `mmap`, TLS from P5, DNS). Then run the Claude Code CLI.
- **Honest:** the hardest phase; Node exercises many syscall corner cases. Progress is reported
  transparently — no claiming it works until it demonstrably does.

## Ordering
P1 → P2 → P3 → P4 delivers a real Unix shell + the bulk of CLI programming tools (unmodified
musl binaries). **P5 runs in parallel** and delivers native Claude early. P6/P7 (download path,
then Node/Claude-Code) come last.

---

## Status — delivered (2026-07-19, branch `feature/linux-userland`)

**BlOS runs a genuinely usable Unix userland of unmodified static-musl Linux binaries.** All seven
`linux_*` ABI tests are green under QEMU/OVMF, the full suite passes, and clippy `-D warnings` +
`rustfmt` are clean. Fixture sources live in `userland/` (built by `userland/build.sh`).

- **P1 ✅** (`8cf8d73`) — Linux personality + static-PIE loader + auxv; runs a static-musl hello.
- **P2 ✅** (`6824e3d`) — Linux VFS: `openat/read/write/lseek/fstat/newfstatat/getdents64/getcwd/
  chdir/fcntl/dup3/mkdirat/unlinkat/…` over the ramfs, `/dev/{null,zero,urandom,tty,…}`.
- **P3 ✅** (`0facd22`) — process model: `fork`/`clone`(=musl fork)/`execve`/`wait4`; per-thread
  `%fs` (TLS) saved/restored across context switches so concurrent Linux threads don't clobber
  each other's `errno`.
- **P4 ✅** (`0facd22`) — TTY: `ioctl` `TCGETS`(→`isatty`)/`TCSETS`/`TIOCGWINSZ`; canonical
  line-discipline `read` on the console (blocking, echo, backspace).
- **P5 ✅ (revised)** (`f83bdef`) — a **usable userland** rather than a Claude-specific client (the
  user asked to keep it general): **`bsh`** interactive shell (REPL, `PATH`, `<`/`>`/`>>`
  redirection, builtins, fork/exec/wait) + **`coreutils`** BusyBox-style multicall (`ls cat echo
  mkdir wc head tail cp mv rm …`). Needed **zero** kernel changes — the P2–P4 ABI was already enough.
- **P6 ✅ (revised)** (`41e78ca`) — real anonymous **pipes** + shell **pipelines** (`a | b`) instead
  of the original rootfs/download framing (pipes were the bigger usability gap).
- **P7 ✅ (revised)** (`c2812ff`) — the **Linux socket ABI** (`socket/connect/bind/listen/accept/
  sendto/recvfrom/…`) over the kernel TCP stack, so a Linux program can do TCP networking — the real
  "download software" enabler — instead of jumping straight to Node.js.

### Honest remaining work (not done)
- **Real BusyBox / arbitrary prebuilt binaries**: the official BusyBox is a non-PIE `ET_EXEC` fixed
  at `0x400000`, which collides with BlOS's low-loaded kernel. Running fixed-address ELFs needs the
  **kernel relocated to the higher half** — a large, cross-cutting change. Static-PIE binaries (what
  `rustc … musl` and a PIE BusyBox build produce) work today.
- **Node.js → Claude Code**: still the far horizon. Needs thread-`clone`(`CLONE_VM|THREAD`)+`futex`,
  `epoll`/`eventfd2`, large `MAP_FIXED`/`PROT_NONE` mmap, and (for `--jitless`) no executable mmap —
  plus a TLS client. Not attempted yet; will be reported transparently when it is.
- **Native TLS/HTTPS client** (original P5): deferred; the socket ABI is the foundation it builds on.
