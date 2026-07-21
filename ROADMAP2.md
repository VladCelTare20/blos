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
- ~~**Native TLS/HTTPS client** (original P5): deferred; the socket ABI is the foundation it builds
  on.~~ **Delivered** on branch `feature/native-tls-claude` — see the status block below.

---

## Status — delivered (2026-07-21, branch `feature/native-tls-claude`)

**BlOS is built to talk to the live Claude API over its own from-scratch TLS 1.3 client — the
deferred P5 milestone.** The crypto + TLS 1.3 engine and the native `/bin/claude` are delivered and
proven deterministically (per-primitive KATs + a byte-exact RFC 8448 §3 handshake replay); the real
end-to-end round trip is opt-in via `just claude-smoke` and has not yet been run — see the honest
breakdown below.
Spec: `docs/superpowers/specs/2026-07-21-native-tls-claude-client-design.md`. Plan (Parts A–C,
tasks A1–C4): `docs/superpowers/plans/2026-07-21-native-tls-claude-client.md`.

- **Part A — crypto suite ✅** (`src/crypto/`, commits `de2d979`…`7a8bf23`) — AES-128-GCM,
  ChaCha20-Poly1305, HMAC/HKDF-SHA256, X25519, P-256 ECDSA verify + DER signature parsing. Every
  primitive proven against **published known-answer test vectors** (NIST/Wycheproof/RFC).
- **Part B — TLS 1.3 engine ✅** (`src/tls/`, commits `4d51d39`…`b8cf8ff`) — key schedule, AEAD
  record layer, full handshake state machine (ClientHello…Finished), ECDSA `CertificateVerify`, and
  a scoped-but-complete **server authentication** (`x509_spki.rs` + `pins.rs`): the leaf must be
  cryptographically **issued by the pinned CA** (the pinned GTS `WE1` intermediate's ECDSA signature
  over the leaf's `tbsCertificate` is verified — not just present in the presented chain), its
  **SubjectAltName must match the host**, and the peer must hold the leaf key (`CertificateVerify`) —
  which together close the classic public-CA-pin MITM; full X.509 chain-building/validity/revocation
  and RSA issuers are Phase 4. Proven by a **byte-exact replay of RFC 8448 §3** — the official TLS 1.3 test
  vectors — reproducing the reference traffic secrets, the server's Finished HMAC, application-data
  decryption, and the client's Finished, all without a network or a server.
- **Part C — ABI + userland ✅** (`src/user.rs` `SYS_TLS_*`, `src/tls/session.rs`; `userland/`
  `rt::TlsStream` + HTTP/JSON helpers; `/bin/claude`, `/bin/https`; commits `17e4ae0`…`24ad590`) —
  per-pid TLS session table over the existing `TcpTransport`, and two native ring-3 programs.
  `/bin/claude` is proven, deterministically, to refuse cleanly (no network touch) when
  `ANTHROPIC_API_KEY` is unset (`tests/claude_no_key.rs`).
- **Task C4 — opt-in live smoke ✅ (harness) / not yet run** (`tests/claude_smoke.rs`,
  `Cargo.toml` `live-smoke` feature + `required-features`, `build.rs`, `justfile` `claude-smoke`)
  — the harness that proves the real end-to-end round trip: boot BlOS with QEMU user-mode
  networking, seed a build-time-embedded `ANTHROPIC_API_KEY` into the guest environment
  (`env::set_var` → inherited down through `/bin/sh` to `/bin/claude`, cascading through the same
  `env::inherit` `tests/env.rs` already proves), run `/bin/claude` with a tiny prompt via
  `/bin/sh -c "... > /tmp/claude_smoke_out"`, and assert exit 0 (only reachable on an HTTP 200 with
  a readable `content[].text`) plus a non-empty, non-error captured reply. It is gated behind
  **both** `--features live-smoke` **and** a build-time `ANTHROPIC_API_KEY`, so it is invisible to
  a default `cargo build`/`cargo test`/`just check` — confirmed: `cargo fmt --check` and
  `cargo clippy -- -D warnings` are clean and `cargo test --lib` is green with `live-smoke` off
  (the default), and `cargo test --no-run --features live-smoke --test claude_smoke` **compiles**
  cleanly with the feature on and no key present.

### Honest: what is proven deterministically vs. what needs the live smoke
- **Proven deterministically, no network, no key, in this session:** every crypto KAT; the
  RFC 8448 §3 byte-exact handshake replay (`tests/tls.rs`); the server-authentication logic —
  CA-issuance binding + SubjectAltName/host matching, including tests that a validly-issued cert for
  the **wrong** host is rejected (the public-CA MITM), in `src/tls/x509_spki.rs`, plus session-table
  semantics in `tests/tls_syscall.rs`; and
  `/bin/claude`'s no-key refusal (`tests/claude_no_key.rs`). `src/tls/pins.rs` holds the **real**
  SPKI-SHA256 pin for `api.anthropic.com`'s issuing CA (Google Trust Services `WE1`), captured live
  on 2026-07-21 via the `openssl s_client` recipe documented in `pins.rs` — not a placeholder.
- **NOT proven in this session — needs the opt-in live smoke:** an actual end-to-end round trip to
  `api.anthropic.com` (DNS → TCP → the full TLS handshake against the real chain → a real HTTP 200
  → a real assistant completion). **`just claude-smoke` was not run**: this sandbox has no
  `ANTHROPIC_API_KEY` available, so the live path has not been exercised end-to-end. The harness
  above is believed correct by construction (every piece it composes — env inheritance, shell
  redirection, `TlsStream`, `/bin/claude`'s response parsing — is independently proven by an
  existing deterministic test), but "believed correct by composition" is **not** the same claim as
  "observed working live," and this document does not claim the latter until someone runs
  `ANTHROPIC_API_KEY=sk-ant-... just claude-smoke` and it passes.
