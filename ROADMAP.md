# BlOS Roadmap — from research kernel to a usable, fast, stable OS

## Where we are (2026-07)
A real from-scratch x86_64 Rust kernel: SMP + preemptive scheduler, per-process
isolated address spaces with copy-on-write `fork`, fast `syscall`/`sysret`, an
e1000 NIC + TCP/IP (DHCP/DNS/TCP, reaches the internet via QEMU NAT), an
in-memory FS with disk-image persistence, ring-3 userspace (ELF loader, ~20
syscalls, blocking wait, a process table), and an interactive shell + a handful
of coreutils. **Missing for "a normal OS you install things on":** a real I/O
model (file descriptors/pipes), a shell that pipes/redirects, a way to get
programs onto the machine and run them dynamically, a package manager, a program
environment (libc/env/cwd/signals), users/init, a durable filesystem, and
real-hardware boot.

## Principle
Every milestone is designed cleanly, **TDD'd** (a QEMU integration test per
cornerstone), clippy `-D warnings` + fmt clean, verified against the full suite,
and committed to local `master`. Foundations before features.

## Milestones (in order)

### M1 — Unix I/O foundation: file descriptors
Per-process fd table; `open/close/read/write/lseek/dup/dup2`; fd 0/1/2 =
stdin/stdout/stderr; unify files, pipes, and sockets under one fd namespace;
`fork`/spawn inherit the fd table. **Unlocks everything below.**

### M2 — Pipes + a real shell
`pipe()`; the shell parses `|` `<` `>` `>>` `&`, does PATH lookup, `$?`,
background jobs, quoting, and simple scripts. **Makes the CLI feel real:
`ls | grep foo > out`.**

### M3 — Dynamic programs: install & run
Run ELFs from the filesystem robustly (fd-inheriting `exec`). Get binaries onto
the machine: a network fetch-to-file + import from the disk. Persist installed
programs (auto-load the FS from disk at boot). **"Install" = a program that lives
on disk, survives reboot, and runs — not baked into the kernel.**

### M4 — Package manager (`pkg`)
A package format (ELF + manifest: name/version/deps/sha256). `pkg
install/remove/list/update`; fetch from an HTTP repo (BlOS's own `httpd` can host
one); verify checksum, install to `/bin` (persisted), record a manifest. **A real
"install things" flow.**

### M5 — Program environment / libc
A stable, versioned syscall ABI; a minimal libc / richer `rt` (malloc, stdio,
string, env); per-process working directory (`chdir`/`getcwd`), environment
variables, basic signals (`kill`/`SIGCHLD`/exit-status). **Programs become easy
to write and portable to a normal cross-compiler.**

### M6 — Usability & multi-user
Users/groups/permissions, login, a minimal init/service manager (autostart
`httpd` etc.); TTY line-editing with history + tab-completion; more coreutils
(`grep/wc/head/tail/cp/mv/find/sort/uniq`); a small text editor.

### M7 — Real persistent filesystem
A proper on-disk FS: inodes, directories, block allocation, journaling for
crash-consistency — replacing snapshot-based blockfs. **Durable, growable
storage.**

### M8 — Real hardware / boot
UEFI boot; a framebuffer console; USB HID keyboard; AHCI/NVMe disk. **Boots on
real machines / modern QEMU (q35 + UEFI), not just legacy BIOS.**

### M9 — Lightning-fast & rock-stable
Profiling + benchmarks; syscall/scheduler/allocator tuning; ASLR + stack
canaries + syscall filtering; stress tests, a syscall fuzzer, fault injection,
soak tests. **Fast and unbreakable.**

## Execution
Start at M1 and go cornerstone by cornerstone, each committed. **M1–M4 reach
"install and run software you didn't compile in"; M5–M6 make it pleasant; M7–M9
make it real, fast, and stable.**

## Progress
- **M1 — file descriptors: DONE.** Per-process fd table; open/read/write/lseek/
  close/dup/dup2; fd 0/1/2 = stdin/stdout/stderr; console + files unified;
  fork/spawn inherit the table. (`tests/fd.rs`)
- **M2 — pipes + real shell: DONE.** `pipe()` (a ref-counted byte FIFO with
  EOF-on-close), and `/bin/sh` now runs `|` pipelines with `< > >>` redirection
  and `sh -c`. `cat` became a stdin filter. (`tests/pipe.rs`, `tests/shell_pipe.rs`)
- **M3 — dynamic install/run: DONE.** Two halves:
  - *Network install* — `serve`/`get` transfer a file over TCP length-prefixed +
    MTU-chunked (byte-exact, robust to the minimal TCP's lack of flow control);
    BlOS downloads a real 11 KB ELF over the network and runs it. (`tests/netinstall.rs`)
  - *Persistence* — a **base-image + writable-overlay** model (like squashfs +
    overlayfs): the disk stores only what the user created/installed, never the
    baked-in programs, so syncs are small and the kernel's own binaries are always
    the current version on every boot. `sync` (syscall 28 + `/bin/sync`) flushes the
    overlay; `blos::boot_filesystem()` restores it at boot then re-installs the base.
    A program installed at runtime survives a reboot **and runs**. (`tests/persist.rs`)
- **Next: M4 — package manager (`pkg`)** over the `serve`/`get` transport: a package
  format (ELF + manifest: name/version/deps/sha256), `pkg install/remove/list`,
  checksum-verify, install to `/bin`, auto-`sync`, record a manifest.
