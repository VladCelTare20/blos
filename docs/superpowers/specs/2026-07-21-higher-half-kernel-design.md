# Higher-Half Kernel Relocation — Design Spec

**Phase 2 of the "best of the best" program.** (P1 = native TLS 1.3 + `/bin/claude`, merged. P3 = Node.js → Claude Code. P4 = hardening + full X.509 PKI.)

**Date:** 2026-07-21
**Branch:** `feature/higher-half-kernel` (off `feature/linux-userland`)

---

## 1. Goal

Relocate the BlOS kernel from its current low virtual base (`0x200000`) into the canonical **higher half** (`0xFFFF_FFFF_8000_0000`, the top-2GB window), and flip the per-process address-space model to the textbook split:

> **Kernel owns the high half (L4 slots 256–511, shared read-only into every process). Userspace owns the entire low half (L4 slots 0–255, private per process).**

This frees the entire low canonical half — crucially the fixed address **`0x400000`** — for userspace, so that **non-PIE `ET_EXEC` Linux binaries load and run at their baked-in link address**. Success is proven by a non-PIE static binary executing at `0x400000` inside QEMU.

## 2. Motivation — the collision

Non-PIE (`-no-pie`) static Linux binaries — real BusyBox, musl `-static -no-pie` programs, and the road to Node — are `ET_EXEC` files whose load address is **fixed at `0x400000`** by the linker. "Non-PIE" means exactly that: the file carries no relocations, so the loader *cannot* move it. Today BlOS can only run PIE (`ET_DYN`) programs, which it relocates into `L4[1]` (`0x80_0000_0000`).

The blocker is that the kernel itself sits on the low half:

| Region | Current vaddr | L4 slot | Source |
|---|---|---|---|
| Kernel image (`.text`/`.rodata`/`.data`/`.bss`) | `0x200000` | **0** | rust-lld default (no linker script today) |
| AP trampoline (identity-mapped) | `0x8000` | **0** | `src/smp/mod.rs:157` |
| Kernel heap | `0x4444_4444_0000` | **136** | `src/config.rs:21` |
| Device MMIO (LAPIC/IOAPIC/AHCI/e1000/xHCI) | `0x6000_xx00_0000` | **192** | 5 driver constants |
| User region (PIE programs, private) | `0x80_0000_0000` | **1** | `src/user.rs:81` |
| Bootloader dynamic (phys map, stacks, bootinfo, framebuffer) | `≥ 0xFFFF_8000_0000_0000` | 256–511 | `src/lib.rs:69` — *already high* |

`AddressSpace::new` (`src/process.rs:326`) shares **every present kernel L4 entry except slot 1** into each new process. So slots 0, 136, and 192 leak into every userspace address space, and slot 0 makes `0x400000` unreachable by userspace. The kernel image *is* the wall standing on `0x400000`.

## 3. Chosen approach — canonical higher-half split

**Approach A (chosen).** Relink the kernel into the top-2GB (`0xFFFF_FFFF_8000_0000` — exactly what the target's `code-model: "kernel"` is designed for), move the kernel heap and device MMIO into a kernel-managed high band, and replace the per-process clone rule with the canonical high/low split. The bootloader's own dynamic mappings are *already* confined to the high half (`src/lib.rs:69`), so half the groundwork exists.

**Approach B (rejected) — move only the kernel image off slot 0.** Leaving the heap (slot 136) and MMIO (slot 192) low means they keep leaking into every process, and a process mapping into those slots would mutate the kernel's *shared* page-table subtree — a live correctness hazard. Cheap and wrong.

**Approach C (rejected) — keep the kernel low, relocate the binaries.** Impossible: non-PIE binaries carry no relocations and cannot be moved. Honoring their fixed `0x400000` *requires* vacating it. This is the entire reason the kernel must move.

## 4. Target memory map

```
0x0000_0000_0000_0000 ┬─ LOW HALF — userspace, PRIVATE per process (L4 0–255)
0x0000_0000_0040_0000 │    non-PIE ET_EXEC binaries load here (0x400000)   ← the prize
0x0000_0080_0000_0000 │    PIE / native-ABI programs        (USER_REGION, unchanged)
0x0000_00B0_0000_0000 │    Linux anonymous mmap             (MMAP_BASE, unchanged)
0x0000_00F0_0000_0000 │    user stack top                   (USER_STACK_TOP, unchanged)
0x0000_7FFF_FFFF_FFFF ┘
        ────────────────── non-canonical gap ──────────────────
0xFFFF_8000_0000_0000 ┬─ HIGH HALF — kernel, SHARED into every process (L4 256–511)
0xFFFF_8000_0000_0000 │    bootloader dynamic: phys map, kernel stack, bootinfo, framebuffer
0xFFFF_C000_0000_0000 │    kernel heap        (HEAP_START, moved here)
0xFFFF_D000_0000_0000 │    device MMIO        (moved here; per-device offsets preserved)
0xFFFF_FFFF_8000_0000 │    kernel image       (relinked here — top-2GB, matches code-model)
0xFFFF_FFFF_FFFF_FFFF ┘
```

`BOOT_CONFIG.dynamic_range_end` is tightened from `0xFFFF_FFFF_FFFF_F000` down to **`0xFFFF_C000_0000_0000`**, so the bootloader can never place a dynamic mapping in the kernel-managed heap/MMIO/image band above it. The phys-memory map still has slots 256–383 (64 TB of virtual space) — far more than any physical RAM needs.

## 5. Detailed design

### 5.1 Kernel link address (`kernel.ld` + rustflags)

The kernel is relinked at `0xFFFF_FFFF_8000_0000`. Two mechanisms, in preference order:

1. **Primary — `--image-base`.** Add to `.cargo/config.toml`:
   ```toml
   [target.x86_64-blos]
   rustflags = ["-C", "link-arg=--image-base=0xffffffff80000000"]
   ```
   `code-model: "kernel"` already constrains every symbol to the top-2GB window, which is exactly `[0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_FFFF_FFFF]`. No target-spec change is needed.

2. **Fallback — a minimal `kernel.ld`** (mirroring `userland/user.ld`) setting `. = 0xFFFFFFFF80000000 + SIZEOF_HEADERS;` before the first output section, wired via `-C link-arg=-Tkernel.ld`. Used only if `--image-base` interacts badly with build-std section placement.

**Success criterion (empirical, this is the risky step):** `readelf -l target/x86_64-blos/debug/blos` shows every `LOAD` segment `VirtAddr` in `0xFFFF_FFFF_8xxx_xxxx`, and the smallest boot test still reaches its serial checkpoint under QEMU. Cornerstone 1 tries mechanism 1, verifies boot, and falls back to mechanism 2 only if needed.

`x86_64-blos.json` needs **no change** — `code-model: "kernel"` and `position-independent-executables: false` are already correct for a top-2GB `ET_EXEC`.

### 5.2 Bootloader config (`src/lib.rs` `BOOT_CONFIG`)

Change one line — tighten the dynamic-mapping ceiling:

```rust
c.mappings.dynamic_range_end = Some(0xFFFF_C000_0000_0000);   // was 0xFFFF_FFFF_FFFF_F000
```

Update the doc comment (lines 56–65): the kernel image is now higher-half; userspace claims the entire low half, not just `L4[1]`; the bootloader's dynamic band is `[0xFFFF_8000_…, 0xFFFF_C000_…)`. The stale "asserts L4[1] is empty" sentence is removed (no such runtime assertion exists, and the invariant it describes is superseded).

The bootloader (`bootloader-x86_64-common-0.11.16`) maps an `ET_EXEC` kernel at its own `p_vaddr` (`load_kernel.rs:57-68`, `VirtualAddressOffset::zero()`) and tracks the kernel's occupied L4 entries so its dynamic allocator avoids them. No bootloader/`bootloader_api` patch is required.

### 5.3 Kernel heap (`src/config.rs`)

```rust
pub const HEAP_START: usize = 0xFFFF_C000_0000_0000;   // was 0x_4444_4444_0000
// HEAP_SIZE unchanged (16 MiB)
```

The heap is accessed only through runtime pointers, so its address is unconstrained by the code model — it just needs to be in a shared high slot above the bootloader band. `allocator::init_heap` maps the pages as before; no allocator logic changes.

### 5.4 Device MMIO (4 driver files)

Rebase the MMIO cluster from `0x6000_0000_0000` to `0xFFFF_D000_0000_0000`, preserving every per-device offset so the driver code keeps its existing structure:

| Device | Const | Old | New |
|---|---|---|---|
| LAPIC | `apic/mod.rs:15` | `0x6000_0000_0000` | `0xFFFF_D000_0000_0000` |
| IOAPIC | `apic/mod.rs:16` | `0x6000_0000_1000` | `0xFFFF_D000_0000_1000` |
| e1000 | `net/e1000.rs:63` | `0x6000_0100_0000` | `0xFFFF_D000_0100_0000` |
| AHCI ABAR | `ahci.rs:32` | `0x6000_0200_0000` | `0xFFFF_D000_0200_0000` |
| xHCI | `xhci.rs:31` | `0x6000_0300_0000` | `0xFFFF_D000_0300_0000` |

`memory::map_mmio` is unchanged; only the target virtual bases move.

### 5.5 Per-process address spaces (`src/process.rs`) — the core change

Replace the "share every present entry except `USER_L4_INDEX`" model with the canonical split, keyed on a single constant:

```rust
/// First kernel L4 slot. Slots [KERNEL_L4_START, 512) are the shared high-half kernel;
/// slots [0, KERNEL_L4_START) are private per-process userspace.
pub const KERNEL_L4_START: usize = 256;   // 0xFFFF_8000_0000_0000
```

- **`AddressSpace::new`** — copy present entries in `KERNEL_L4_START..512` from the kernel L4 (shared kernel); leave `0..KERNEL_L4_START` absent (private user).
- **`fork_cow`** — deep-clone (COW) every *present* low-half slot `0..KERNEL_L4_START`, not just slot 1 — a non-PIE child now has slot 0 populated, a PIE child slot 1, and a process could hold both. The high half stays a shared pointer copy.
- **`free`** — free the subtree under every present low-half slot; never touch high-half slots (kernel-owned).

`USER_L4_INDEX` (`src/user.rs:90`) is retained only where the native PIE loader hard-codes slot 1; it is no longer the arbiter of the kernel/user boundary. The invariant becomes: *a user vaddr is valid iff its L4 index `< KERNEL_L4_START`.*

### 5.6 SMP AP trampoline (`src/smp/mod.rs`)

The AP entry jump target is already a Rust function pointer (`ap_entry as *const () as u64`, `mod.rs:181-183`) and the CR3 is read at runtime (`Cr3::read()`), so both **follow the relink automatically** — no code change to the long-mode transition.

One hygiene step: after all APs are up, **unmap the `0x8000` trampoline identity page** from the kernel L4 so slot 0 is clean. Under the new split this page is never shared into processes anyway (we only copy slots ≥ 256), so this is defense-in-depth rather than a correctness requirement, but it keeps the kernel's own slot 0 empty and the invariant crisp. The trampoline page must remain mapped *during* bring-up (the real→long-mode code executes at physical `0x8000` with paging enabling under it).

### 5.7 Non-PIE `ET_EXEC` Linux loader (`src/linux/mod.rs`)

`linux::load` currently rejects anything that isn't `ET_DYN` (`mod.rs:549`). Add the `ET_EXEC` path:

- Accept `e_type == 2` (`ET_EXEC`) in addition to `3` (`ET_DYN`), x86-64 only.
- For `ET_EXEC`: map each `PT_LOAD` at its **literal `p_vaddr`** (load base `0`, delta `0`) — mirroring the native loader's fixed-executable path (`src/user.rs:1780-1792`) — instead of offsetting by `BASE = 0x88_0000_0000`.
- Entry point = `e_entry` verbatim. `AT_PHDR`/`AT_ENTRY`/`AT_PHNUM` computed from the literal addresses. `brk` starts at the page after the highest `p_vaddr + p_memsz`.
- The user stack (`USER_STACK_TOP = 0xF0_…`) and mmap region (`MMAP_BASE = 0xB0_…`) are unchanged and sit well above `0x400000`, so no collision. `PT_LOAD` mapping goes through the existing `map_user_range`.

### 5.8 Syscall pointer validation (`src/user.rs`)

A user pointer must validate iff it lies in the low canonical half; every high-half (kernel) address must be rejected. Today the syscall path validates arbitrary user pointers against the `USER_REGION_START..USER_REGION_END` window (`0x80_0000_0000..0x100_0000_0000`) — which would reject a legitimate non-PIE pointer at `0x400000`.

**Critical:** `USER_REGION_START`/`USER_REGION_END` must **not** be widened, because `aslr_base()` also uses `USER_REGION_START` as the PIE/native-ABI *placement* base — repurposing it would move where PIE programs load. The placement region and the validation window are distinct concepts.

The change: keep `USER_REGION_START`/`USER_REGION_END` (`0x80_0000_0000`/`0x100_0000_0000`) exactly as-is for PIE placement + ASLR, and introduce a separate low-half validation bound:

```rust
/// A user vaddr is valid iff `0x1000 <= a < USER_ADDR_END` (low canonical half; page 0
/// stays unmapped as a null guard, and the high half is kernel-only).
pub const USER_ADDR_END: u64 = 0x0000_8000_0000_0000;   // == KERNEL_L4_START << 39
```

The implementer locates the syscall-path pointer-validation sites (the ones that currently bound arbitrary user pointers to `USER_REGION_*`) and retargets them to `0x1000..USER_ADDR_END`. Sites that intentionally test membership in the PIE placement region keep using `USER_REGION_*`. The single behavioral change is that `0x400000`-range pointers now validate while kernel addresses still do not.

## 6. Testing strategy

Every cornerstone ends with the **full `just check`** green (fmt + clippy -D warnings + the in-QEMU test suite, ~78 test binaries). No cornerstone lands with a red suite. Specific gates:

- **C1 (relink):** `readelf -l` shows high `LOAD` vaddrs; boot test reaches its checkpoint.
- **C2 (heap/MMIO):** `heap_allocation`, and any driver-touching tests (net, ahci, xhci, apic paths exercised by smp/scheduler) green.
- **C3 (SMP):** `smp`, `scheduler`, `preempt`, `user_smp`, `user_preempt` green.
- **C4 (split):** `process`, `spawn`, `reclaim`, `wx`, `aslr`, `userspace`, `user_wait`, `fork`-path tests green. `tests/aslr.rs:60` and `tests/userspace.rs:16-19` updated/simplified now that the low half is free.
- **C5 (capstone, new test):** a purpose-built **non-PIE static** binary linked at `0x400000` (built `-static -no-pie`, added under `tests/fixtures/`) is spawned as a Linux process; the test asserts it executed *at* `0x400000` and produced its expected `write(2)` output before `exit`. This is the proof the whole phase exists to deliver.

## 7. Risks & mitigations

| Risk | Mitigation |
|---|---|
| `--image-base` interacts badly with build-std section layout | Fallback to a `kernel.ld` linker script (§5.1); C1 tests boot before proceeding |
| Bootloader places a dynamic mapping over the kernel band | `dynamic_range_end` tightened to `0xFFFF_C000_0000_0000` (§5.2); bootloader already avoids kernel-occupied L4 slots |
| Relink destabilizes the whole system at once | Strict 5-cornerstone sequence; full `just check` green + a commit at each; C1 (the scary one) is isolated and reversible |
| COW-fork regression from the multi-slot low-half clone | C4 runs the full fork/spawn/reclaim/wx suite; keep the high half a pure shared-pointer copy (never COW kernel slots) |
| A user program that legitimately used the old slot-1-only assumption | `USER_L4_INDEX`/PIE placement preserved; only the *boundary check* generalizes |

## 8. Out of scope (deferred)

- **Full BusyBox applet coverage / Node.js.** Getting arbitrary real static binaries fully functional is a *syscall-surface* problem (Phase 3), not a memory-model problem. Phase 2 proves the address space is correct and runs a controlled non-PIE binary; Phase 3 fills in the syscalls Node/BusyBox need.
- **KASLR** (randomizing the kernel base) — Phase 4 hardening.
- **Per-CPU higher-half stacks / guard-page redesign** beyond what the relink requires.
- Any change to the native BlOS ABI loader's PIE behavior.

## 9. Cornerstone sequence (implementation outline)

1. **Relink high; BSP boots single-core.** `--image-base` (or `kernel.ld` fallback) + `readelf` verification + boot test.
2. **Heap + MMIO → high band.** `HEAP_START` + 5 MMIO consts + `dynamic_range_end`.
3. **SMP survives the relink.** Verify AP bring-up; unmap the `0x8000` trampoline page post-bring-up.
4. **Per-process split flipped to high/low.** Rewrite `AddressSpace::new`/`fork_cow`/`free` around `KERNEL_L4_START`; widen syscall validation; update the two test assertions.
5. **Non-PIE `ET_EXEC` loader + capstone proof.** `linux::load` `ET_EXEC` path + a non-PIE `0x400000` fixture + a test that runs it.

Each cornerstone: implement → full `just check` green → task review → commit.
