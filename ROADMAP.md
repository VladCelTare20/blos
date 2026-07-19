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
- **M4 — package manager (`pkg`): DONE.** `pkg install/remove/list/info` over a network
  repository served by `repod`. A package's bytes are verified against the **SHA-256 +
  size** recorded in the repository index *before* they touch `/bin` — a corrupted or
  tampered package is refused, never installed. SHA-256 is a kernel primitive
  (`src/crypto.rs`, NIST known-answer tested; `SYS_SHA256`). Installs are recorded under
  `/var/pkg` and persisted with `sync`, so they survive a reboot. New syscalls:
  `sha256`, `mkdir`, `unlink`. (`tests/pkg.rs` — installs + runs a verified package,
  rejects a tampered one.)
  - *Kernel bug found + fixed while building this:* the userspace socket table used
    global slot-index handles, and `send`/`recv` took a socket out of the table during
    I/O — so two processes doing concurrent TCP on different cores could be handed the
    **same handle** and starve each other. Now handles are globally unique + never
    reused (`src/net/socket.rs`). Also enlarged the RX queue and made eviction drop bare
    ACK/FIN frames before data segments (`src/net/mod.rs`).
- **M5 — program environment: mostly DONE.**
  - *Working directory* (`tests/cwd.rs`): per-process cwd (`src/env.rs`), inherited by a
    child, dropped on exit; every path-taking syscall resolves relative paths against it
    (`fs::normalize_path`, unit-tested). `SYS_CHDIR`/`SYS_GETCWD`; `/bin/sh` `cd`/`pwd`.
  - *File metadata + move* (`tests/fileops.rs`): `SYS_STAT` (kind/size/mtime) and
    `SYS_RENAME` (`fs::rename` — move, overwrite a file, guarded against clobbering a
    directory or moving into its own subtree); `/bin/stat`, `/bin/mv`.
  - *Environment variables* (`tests/env.rs`): per-process env (`src/env.rs`), inherited by
    children but isolated per process; `SYS_GETENV`/`SYS_SETENV`/`SYS_ENVLIST`; `/bin/env`
    and `/bin/sh` `export NAME=value`.
  - *Deferred (deliberately):* real **signals** (`kill`/handlers/masks) — a proper design
    for a preemptive kernel is a milestone of its own; exit-status + wait already cover the
    SIGCHLD-style need. A `SYS_UNAME`/version syscall can cap the "versioned ABI" later.
- **M6 — usability: IN PROGRESS.**
  - *Text coreutils* (`tests/textutils.rs`): `wc`, `grep`, `head`, `tail`, `sort`, `uniq`,
    `cp` — pure userspace filters composing over the fd/pipe layer (no new kernel surface),
    driven through `sh -c` with pipes + redirection. Big input buffers live in static (BSS)
    memory via `rt::scratch()`, keeping the user stack small. (Also fixed a latent bug: the
    legacy `userspace.rs` demo loaded at 0x40_0000, which collides with the kernel image once
    enough programs are embedded and it grows past there — moved to the L4[1] user region.)
  - *Interactive line editing* (`tests/lineedit.rs`): `SYS_READKEY` returns raw keys (printable +
    navigation), so `/bin/sh` now has a real line editor — left/right/Home/End, insert/Backspace/
    Delete, Up/Down command history, and Tab completion of `/bin` commands and filesystem paths.
  - *Text editor* (`tests/edit.rs`): `/bin/edit` — a full-screen editor with cursor navigation,
    scrolling, insert/delete, and an Esc save/quit menu. Backed by `SYS_SCREEN_BLIT`/`_CURSOR`/
    `_DIMS` (a minimal random-access VGA API alongside the scrolling console).
  - *Multi-user login* (`tests/login.rs`): per-process uid (`src/env.rs`); `SYS_GETUID`/`SYS_SETUID`
    (setuid is root-gated, so a process can never escalate). `/bin/login` authenticates against
    `/etc/passwd` (`name:sha256hex:uid:home`) — SHA-256'd password — then **forks**, drops to the
    user's uid, sets `USER`/`HOME`/cwd, and runs their shell; `/bin/whoami` maps the uid back to a
    name; `/bin/init` keeps the login prompt running. **M6 complete.**
- **M7 — real on-disk filesystem: DONE.** A proper block filesystem (`src/diskfs.rs`) on a
  dedicated disk (ATA id 2; `ata.rs` generalized to both IDE channels), replacing the
  snapshot model for durable, growable storage.
  - *Structure* (`tests/diskfs.rs`): 4 KiB blocks; superblock, inode + data bitmaps, an inode
    table, data blocks. Inodes with 12 direct + one single-indirect pointer (files to ~4 MiB);
    directories are files of `name -> inode` entries; format/mount/write/read/mkdir/readdir/
    stat/unlink. Round-trips a 100 KB file (indirect blocks) and survives a remount.
  - *Journaling* (`tests/diskfs_journal.rs`): every mutation runs in a `Tx` (an in-memory
    block overlay giving read-your-writes) committed through a write-ahead log — changed
    blocks + a commit record to the journal, then applied to their homes. On mount a
    committed-but-unapplied transaction is **replayed**, an uncommitted one **discarded**
    (verified via crash-injection points). A power failure mid-op leaves the fs in its old or
    new state, never torn.
- **M8 — real hardware: AHCI (SATA) driver DONE; boot rewrite deferred.**
  - *AHCI DMA storage* (`tests/ahci.rs`): a real modern SATA controller driver (`src/ahci.rs`)
    alongside the legacy ATA PIO driver. It finds the controller on the PCI bus by class
    (mass-storage / SATA / AHCI prog-if), enables bus-mastering, maps the ABAR register window,
    puts the HBA in AHCI mode, and brings up the first present SATA disk: DMA memory for the
    port's command list + received-FIS + a command table, then the command engine. A transfer
    builds a Register H2D FIS carrying `READ/WRITE DMA EXT` (48-bit LBA), points a PRDT entry at a
    bounce buffer, rings the command-issue doorbell, and polls to completion — every byte crosses
    the bus by **DMA**, not port I/O. Verified with sector read/write round-trips over a QEMU
    `ich9-ahci` controller; wired into boot (`ahci: SATA disk online`).
  - *Deferred (deliberately):* **UEFI boot + a framebuffer console + USB HID** all require
    migrating off `bootloader` 0.9 (BIOS + VGA text) — a ground-up boot/console rewrite that would
    break the entire working system and its 60+ test harness at once. That is its own milestone;
    the AHCI driver is the real-hardware storage piece that lands *without* destabilizing anything.
- **M9 — lightning-fast & rock-stable: security/robustness hardening DONE.**
  - *User-pointer hardening* (`tests/fuzz.rs`): a syscall runs in the kernel (CPL 0), so a
    dereference of an unmapped-but-in-range user pointer faulted with the page-fault `USER_MODE` bit
    clear and **panicked the kernel** — any ring-3 program could crash the whole system with one bad
    pointer. Now `user_bytes`/`user_bytes_mut` walk the process's page tables
    (`process::user_range_mapped`, lock-free via a `phys_offset` atomic + `CR3`) and reject an
    unmapped/kernel-only/read-only pointer up front, turning a kernel panic into a clean syscall
    error. `/bin/fuzz` throws thousands of malformed syscalls — bad pointers, absurd lengths,
    garbage handles, unimplemented numbers — and the kernel survives every one (disabling the check
    reproduces the old panic, so the test is non-vacuous).
  - *Syscall filtering* (`tests/seccomp.rs`): a seccomp-style, irreversible, fork-inherited
    per-process syscall allow-mask (`seccomp(mask)`; `src/env.rs`). A forbidden syscall **kills** the
    process (`SECCOMP_EXIT_CODE`), never returns — a program can drop privileges it can never regain
    and can't escape by forking. An `any_filter` atomic keeps the unfiltered hot path to one load.
  - *Already covered by the existing suite:* stress (`alloc_stress`), leak-free process churn
    (`reclaim`), wedged-core recovery (`watchdog`), W^X enforcement (`wx`), core hotplug.
  - *Deferred (deliberately):* **ASLR** (userland programs are non-PIE, fixed-load — needs a
    position-independent userland toolchain first) and **kernel stack canaries** (low ROI in a
    single-address-space kernel; the fuzzer + W^X + pointer-validation already close the practical
    userspace→kernel attack surface).
- **The M8/M9 deferrals are now DONE** (built as four sequential, verified stages, `feature/uefi-framebuffer-usb`):
  - **Stage 1 — UEFI boot.** Migrated the whole kernel + all 66 tests off legacy BIOS
    (`bootloader` 0.9 / `bootimage`) to **UEFI** via `bootloader_api` 0.11 + a custom OVMF test
    runner (`boot-runner/`). All bootloader mappings are forced to the higher half so the userland
    slot L4[1] stays free; memory/ACPI ported to `MemoryRegions`/`rsdp_addr`.
  - **Stage 2 — framebuffer console.** `vga_buffer` rewritten from a VGA text driver into a
    framebuffer console (embedded 8×8 font, scaling, cursor, fast memory-move scrolling); boots to
    the banner + shell on screen. Verified by reading pixels back and by screenshot.
  - **Stage 3 — USB HID keyboard.** A from-scratch **xHCI** (USB 3) driver (`src/xhci.rs`):
    controller bring-up, command/event rings, port reset, slot enable, address device, EP0 control
    transfers to read descriptors + set boot protocol, interrupt-endpoint config, and HID-report →
    PS/2-scancode translation into the keyboard queue. Verified by enumeration test + live typing.
  - **Stage 4 — ASLR.** Userland rebuilt **position-independent** (PIE); `load_elf` relocates each
    program to a random base in L4[1] (RDTSC-seeded, ~22 bits) and applies its R_X86_64_RELATIVE
    relocations. Verified: the same program loads at different addresses each exec.
  - *Still deferred (honest):* USB **mouse**/hub/mass-storage (only the HID keyboard is driven);
    NVMe; SMP-parallel USB IRQ delivery (we poll). None block "a usable OS you install things on".
