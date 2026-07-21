# Higher-Half Kernel Relocation — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Relink the BlOS kernel into the higher half (`0xFFFF_FFFF_8000_0000`) and flip the per-process model so the kernel owns the high half (shared) and userspace owns the entire low half (private), freeing `0x400000` for non-PIE `ET_EXEC` Linux binaries.

**Architecture:** Five verified cornerstones, each ending green + committed: (1) relink the kernel high and prove the BSP boots; (2) move the heap and device MMIO into a kernel-managed high band; (3) confirm SMP survives the relink and unmap the trampoline page; (4) replace the per-process L4 clone/fork/free logic with the canonical high/low split and widen syscall pointer validation; (5) add the non-PIE `ET_EXEC` loader path and prove it by running a hand-built non-PIE binary at `0x400000`.

**Tech Stack:** Rust `#![no_std]` (nightly, `-Z build-std`), `x86_64` crate, `bootloader_api`/`bootloader` 0.11.16, custom `x86_64-blos` target (`code-model: "kernel"`), rust-lld, QEMU + OVMF test harness, GNU `as`/`ld`/`gcc` for the capstone fixture.

Spec: `docs/superpowers/specs/2026-07-21-higher-half-kernel-design.md`.

## Global Constraints

- **Every task ends with the full `just check` green** — `cargo fmt --check` + `cargo clippy -D warnings` + the in-QEMU test suite (~78 test binaries). No task lands with a red suite. Use targeted `cargo test --test <name>` for fast iteration within a task, then `just check` before commit.
- **Target memory model:** kernel image at `0xFFFF_FFFF_8000_0000`; kernel heap at `0xFFFF_C000_0000_0000`; device MMIO based at `0xFFFF_D000_0000_0000`; bootloader dynamic band ceiling at `0xFFFF_C000_0000_0000`. Kernel = L4 slots 256–511 (shared into every process); userspace = L4 slots 0–255 (private). The boundary constant is `KERNEL_L4_START = 256`.
- **Do not edit `x86_64-blos.json`** — `code-model: "kernel"` and `position-independent-executables: false` are already correct for a top-2GB `ET_EXEC`.
- **Do not widen `USER_REGION_START`/`USER_REGION_END`** — they drive PIE placement/ASLR, not just validation. Add a separate validation bound.
- **Never regress** the P1 TLS/`claude` stack or any existing test. The test CPU is `qemu64` (no AES-NI) — unrelated here but a standing invariant.
- Match existing code style, naming, and idiom (read neighbors first). Commit once per task.

## File Structure

| File | Change |
|---|---|
| `.cargo/config.toml` | Add kernel link-base rustflags (Task 1) |
| `kernel.ld` (maybe new) | Fallback linker script for the link base (Task 1, only if needed) |
| `src/lib.rs` | Tighten `BOOT_CONFIG.dynamic_range_end`; refresh the doc comment (Task 2) |
| `src/config.rs` | `HEAP_START` → high band (Task 2) |
| `src/apic/mod.rs`, `src/ahci.rs`, `src/net/e1000.rs`, `src/xhci.rs` | MMIO bases → high band (Task 2) |
| `src/smp/mod.rs` | Unmap the `0x8000` trampoline page after AP bring-up (Task 3) |
| `src/process.rs` | `KERNEL_L4_START`; rewrite `AddressSpace::new`/`fork_cow`/`free` (Task 4) |
| `src/user.rs` | `USER_ADDR_END` + retarget syscall pointer validation (Task 4) |
| `tests/aslr.rs`, `tests/userspace.rs` | Simplify now-obsolete `0x400000`-collision assertions (Task 4) |
| `src/linux/mod.rs` | Accept `ET_EXEC`, map at literal `p_vaddr` (Task 5) |
| `tests/fixtures/linux_nopie` (new) | Hand-built non-PIE `ET_EXEC` binary at `0x400000` (Task 5) |
| `tests/linux_nopie.rs` (new) + `Cargo.toml` | Capstone test (Task 5) |

---

### Task 1: Relink the kernel into the higher half; prove the BSP boots

**Files:**
- Modify: `.cargo/config.toml`
- Maybe create: `kernel.ld` (fallback only)

**Interfaces:**
- Consumes: nothing (first task).
- Produces: a kernel ELF whose `LOAD` segments are all at `0xFFFF_FFFF_8xxx_xxxx`, still booting on the BSP. Later tasks assume the kernel is higher-half.

This is the empirical, highest-risk step. The `--image-base` mechanism is tried first; the linker-script fallback exists only if build-std section placement misbehaves.

- [ ] **Step 1: Add the link-base rustflags.** In `.cargo/config.toml`, add a target block (the file currently has `[build]`, a `[target.'cfg(...)']` runner block, and `[unstable]` — add this alongside):

```toml
[target.x86_64-blos]
rustflags = ["-C", "link-arg=--image-base=0xffffffff80000000"]
```

- [ ] **Step 2: Rebuild the kernel and inspect the ELF.**

Run: `cargo build 2>&1 | tail -5 && readelf -l target/x86_64-blos/debug/blos | grep -E 'Type:|LOAD'`
Expected: `Type: EXEC`, and every `LOAD` line shows `VirtAddr 0xffffffff8xxxxxxx`. If instead the build fails with a linker/relocation error, or the vaddrs are wrong, go to Step 5 (fallback). Otherwise continue.

- [ ] **Step 3: Boot the smallest test to confirm the kernel runs high.**

Run: `cargo test --test stack_overflow 2>&1 | tail -20`
(Any always-present, fast boot test works; `stack_overflow` exercises the GDT/IST which live in the relinked image.)
Expected: the test reaches its serial checkpoint and passes (`[ok]`). A triple-fault/reset or a hang at boot means the relink broke the entry path — go to Step 5.

- [ ] **Step 4: Run the full gate.**

Run: `just check 2>&1 | tail -30`
Expected: fmt clean, clippy clean, all test binaries pass. If a specific subsystem test fails (heap/MMIO/SMP), that is expected to be addressed in Tasks 2–3 — record which fail, but the boot/exception/scheduler-independent tests must pass here. If *boot itself* fails broadly, go to Step 5.

- [ ] **Step 5 (fallback, only if Steps 2–4 failed on the link mechanism): use a linker script.** Create `kernel.ld`:

```ld
ENTRY(_start)
SECTIONS {
  . = 0xFFFFFFFF80000000 + SIZEOF_HEADERS;
  .text   : { *(.text .text.*) }
  .rodata : { *(.rodata .rodata.*) }
  .data   : { *(.data .data.*) }
  .bss    : { *(.bss .bss.* COMMON) }
}
```

Replace the rustflags value with `["-C", "link-arg=-Tkernel.ld"]`, rebuild, and repeat Steps 2–4. If sections are missing/mislaid, prefer `INSERT AFTER .text;` augmentation over a full rewrite so build-std's default layout is preserved. (Note: `_start` may not be the real entry symbol — check `readelf -h` for the current entry and use the matching `ENTRY(...)`, or omit `ENTRY` and rely on the default.)

- [ ] **Step 6: Commit.**

```bash
git add .cargo/config.toml kernel.ld 2>/dev/null; git add -A
git commit -F <msg-file>   # "feat(mem): relink the kernel into the higher half (0xFFFFFFFF80000000)"
```

---

### Task 2: Move the kernel heap and device MMIO into the high band

**Files:**
- Modify: `src/config.rs:21`, `src/lib.rs:70` (+ doc comment 56–65), `src/apic/mod.rs:15-16`, `src/net/e1000.rs:63`, `src/ahci.rs:32`, `src/xhci.rs:31`

**Interfaces:**
- Consumes: the higher-half kernel from Task 1.
- Produces: heap at `0xFFFF_C000_0000_0000`, MMIO cluster based at `0xFFFF_D000_0000_0000`, bootloader dynamic ceiling at `0xFFFF_C000_0000_0000`. All kernel-shared high slots.

- [ ] **Step 1: Move the heap base.** In `src/config.rs`:

```rust
/// Virtual address at which the kernel heap begins (kernel-managed high band, shared into
/// every process; above the bootloader's dynamic ceiling of 0xFFFF_C000_0000_0000).
pub const HEAP_START: usize = 0xFFFF_C000_0000_0000;
```
(`HEAP_SIZE` unchanged.)

- [ ] **Step 2: Tighten the bootloader dynamic ceiling.** In `src/lib.rs`:

```rust
c.mappings.dynamic_range_end = Some(0xFFFF_C000_0000_0000);
```
Update the `BOOT_CONFIG` doc comment (lines 56–65): the kernel image is now higher-half; userspace owns the entire low half (not just `L4[1]`); the bootloader's dynamic band is `[0xFFFF_8000_0000_0000, 0xFFFF_C000_0000_0000)` with the heap/MMIO/image band above it. Delete the stale "asserts L4[1] is empty" sentence.

- [ ] **Step 3: Rebase the MMIO cluster.** Preserve each per-device offset; only the base moves from `0x6000_0000_0000` to `0xFFFF_D000_0000_0000`:
  - `src/apic/mod.rs`: LAPIC `0xFFFF_D000_0000_0000`, IOAPIC `0xFFFF_D000_0000_1000`
  - `src/net/e1000.rs`: `0xFFFF_D000_0100_0000`
  - `src/ahci.rs`: `0xFFFF_D000_0200_0000`
  - `src/xhci.rs`: `0xFFFF_D000_0300_0000`

- [ ] **Step 4: Verify heap + drivers.**

Run: `cargo test --test heap_allocation 2>&1 | tail -10 && cargo test --test smp 2>&1 | tail -10`
Expected: both pass (heap works at the new base; SMP still brings up cores through the relocated LAPIC/IOAPIC).

- [ ] **Step 5: Full gate + commit.**

Run: `just check 2>&1 | tail -30` → all green.
```bash
git commit -am ...   # "feat(mem): move kernel heap + device MMIO into the high band"
```

---

### Task 3: Confirm SMP survives the relink; unmap the trampoline page

**Files:**
- Modify: `src/smp/mod.rs` (`boot_aps`, after the AP-up barrier)

**Interfaces:**
- Consumes: higher-half kernel + high heap/MMIO.
- Produces: kernel L4 slot 0 left empty after boot (trampoline `0x8000` unmapped). AP entry/CR3 need no change (already runtime-computed).

- [ ] **Step 1: Confirm APs still boot before changing anything.**

Run: `cargo test --test smp 2>&1 | tail -15 && cargo test --test user_smp 2>&1 | tail -15`
Expected: pass. (The AP entry jump `ap_entry as *const () as u64` and `Cr3::read()` follow the relink automatically; this confirms it.) If APs hang, the trampoline's page-table setup needs the higher-half kernel mapped during the long-mode transition — investigate `boot_aps`'s CR3 (it reuses the kernel L4, which already maps the kernel high, so this should just work).

- [ ] **Step 2: Unmap the trampoline identity page after bring-up.** In `src/smp/mod.rs`, after all APs have reported up (end of `boot_aps`, once the trampoline is no longer needed), unmap `TRAMPOLINE_PHYS` (`0x8000`) from the active (kernel) mapper and flush its TLB entry. Follow the existing `memory` API used for `identity_map`; use `Mapper::unmap` and `flush()`. Keep the mapping alive for the whole bring-up loop — only unmap once every AP is running.

```rust
// After every AP is up: the low identity page is no longer needed. Free slot 0 of the
// kernel L4 so the kernel's own low half is clean (userspace owns it per process).
let page = Page::<Size4KiB>::containing_address(VirtAddr::new(TRAMPOLINE_PHYS));
if let Ok((_frame, flush)) = mapper.unmap(page) {
    flush.flush();
}
```
(Do not deallocate the frame if the trampoline blob lives in reserved low memory the allocator never owned; just unmap. Match how `identity_map` obtained it.)

- [ ] **Step 3: Verify.**

Run: `cargo test --test smp 2>&1 | tail -10 && cargo test --test scheduler 2>&1 | tail -10 && cargo test --test preempt 2>&1 | tail -10`
Expected: all pass — cores still come up and schedule after the page is unmapped.

- [ ] **Step 4: Full gate + commit.**

Run: `just check 2>&1 | tail -30` → green.
```bash
git commit -am ...   # "refactor(smp): unmap the AP trampoline page after bring-up"
```

---

### Task 4: Flip the per-process model to the canonical high/low split

**Files:**
- Modify: `src/process.rs` (`AddressSpace::new` ~311-336, `fork_cow` ~358-401, `free` ~410-420; add `KERNEL_L4_START`)
- Modify: `src/user.rs` (add `USER_ADDR_END`; retarget syscall pointer validation)
- Modify: `tests/aslr.rs:60`, `tests/userspace.rs:16-19`

**Interfaces:**
- Consumes: everything kernel-side is now high (Tasks 1–3), so the low half is genuinely free.
- Produces: `KERNEL_L4_START` (pub const in `process`); processes privately own all present low-half slots; `0x400000` is user-mappable; user-pointer validation accepts `[0x1000, 0x0000_8000_0000_0000)`.

- [ ] **Step 1: Add the boundary constant.** In `src/process.rs`, near the top of the address-space code:

```rust
/// First kernel L4 slot. Slots `[KERNEL_L4_START, 512)` are the shared higher-half kernel;
/// slots `[0, KERNEL_L4_START)` are private per-process userspace. `0xFFFF_8000_0000_0000`.
pub const KERNEL_L4_START: usize = 256;
```

- [ ] **Step 2: Rewrite `AddressSpace::new`'s clone loop** to share only the high half:

```rust
new_l4.zero();
// Share the kernel's high half (slots 256..512) into every process; leave the low half
// (slots 0..256) private and empty — the process owns it (0x400000 and up).
for i in KERNEL_L4_START..512 {
    let entry = &kernel_l4[i];
    if entry.flags().contains(PageTableFlags::PRESENT) {
        new_l4[i].set_addr(entry.addr(), entry.flags());
    }
}
```
Update the method doc comment ("cloning the kernel's high-half entries, leaving the entire low half private").

- [ ] **Step 3: Generalize `fork_cow`** to COW every present low-half slot, not just `USER_L4_INDEX`. Replace the single-slot block (currently reading `parent_l4[user::USER_L4_INDEX]`) with a loop over `0..KERNEL_L4_START`. For each present low slot, build the COW child subtree; on any allocation failure, free the partially-built child and return `None` (preserve the existing all-or-nothing safety). Only after all slots succeed, mark the parent's low-half subtrees COW. Concretely:

```rust
// Collect the parent's present low-half roots.
let mut roots: heapless::Vec<(usize, PhysFrame, PageTableFlags), KERNEL_L4_START> =
    heapless::Vec::new();
{
    let parent_l4 = unsafe {
        &*((phys_offset + self.l4_frame.start_address().as_u64()) as *const PageTable)
    };
    for i in 0..KERNEL_L4_START {
        let e = &parent_l4[i];
        if e.flags().contains(PageTableFlags::PRESENT) {
            if let Ok(l3) = e.frame() {
                let _ = roots.push((i, l3, e.flags()));
            }
        }
    }
}
// Build all child subtrees first (no parent mutation yet).
let mut built: heapless::Vec<(usize, PhysFrame, PageTableFlags), KERNEL_L4_START> =
    heapless::Vec::new();
for &(i, parent_l3, uflags) in roots.iter() {
    match unsafe { build_cow_child(parent_l3, 3, fa, phys_offset) } {
        None => { unsafe { child.free(fa) }; return None; }
        Some(child_l3) => { let _ = built.push((i, child_l3, uflags)); }
    }
}
// Commit: link into the child, then COW-protect the parent.
{
    let child_l4 = unsafe {
        &mut *((phys_offset + child.l4_frame.start_address().as_u64()) as *mut PageTable)
    };
    for &(i, child_l3, uflags) in built.iter() {
        child_l4[i].set_addr(child_l3.start_address(), uflags);
    }
}
for &(_i, parent_l3, _f) in roots.iter() {
    unsafe { mark_parent_cow(parent_l3, 3, phys_offset) };
}
```
(If `heapless` is not already a dependency, use a fixed `[Option<…>; KERNEL_L4_START]` array or a small stack array — check `Cargo.toml` first and match the codebase's existing collection idiom. `KERNEL_L4_START` = 256 entries is fine on the kernel stack.)

- [ ] **Step 4: Generalize `free`** to free every present low-half slot:

```rust
let l4 = &*((self.phys_offset + self.l4_frame.start_address().as_u64()) as *const PageTable);
for i in 0..KERNEL_L4_START {
    let entry = &l4[i];
    if entry.flags().contains(PageTableFlags::PRESENT) {
        if let Ok(l3) = entry.frame() {
            free_table(l3, 3, self.phys_offset, fa);
        }
    }
}
fa.deallocate_frame(self.l4_frame);
```
Update the doc comment (the whole low half is private, not only `L4[USER_L4_INDEX]`).

- [ ] **Step 5: Add the validation bound + retarget checks.** In `src/user.rs`, add:

```rust
/// A user vaddr is valid iff `0x1000 <= a < USER_ADDR_END` — the low canonical half.
/// (Page 0 stays unmapped as a null guard; the high half is kernel-only.)
pub const USER_ADDR_END: u64 = 0x0000_8000_0000_0000; // == (KERNEL_L4_START as u64) << 39
```
Find the syscall-path sites that bound *arbitrary* user pointers to `USER_REGION_START..USER_REGION_END` and retarget them to `0x1000..USER_ADDR_END`. Leave `USER_REGION_START`/`USER_REGION_END` and `aslr_base()` untouched (PIE placement). Search: `grep -n 'USER_REGION_START\|USER_REGION_END' src/user.rs` and inspect each; only the *pointer-validity* checks change, not the *placement* uses.

- [ ] **Step 6: Update the two test assertions.**
  - `tests/userspace.rs:16-19`: the demo now *can* load at a low address. Either keep `LOAD_VADDR = 0x80_1000_0000` (still valid) and delete the obsolete collision comment, or add a second load at a low address to prove the low half works. Minimum: delete the now-false comment about `0x40_0000` colliding with the kernel.
  - `tests/aslr.rs:60`: the `(0x80_0000_0000..0x100_0000_0000)` range check still holds for PIE (placement unchanged), so leave the assertion but update any comment that claims the low half is kernel-reserved.

- [ ] **Step 7: Verify the process/fork/user suite.**

Run: `for t in process spawn reclaim wx aslr userspace user_wait user_smp; do echo "== $t =="; cargo test --test $t 2>&1 | tail -3; done`
Expected: every one passes. Fork/COW correctness (multi-slot) is exercised by the fork-path tests.

- [ ] **Step 8: Full gate + commit.**

Run: `just check 2>&1 | tail -30` → green.
```bash
git commit -am ...   # "feat(mem): canonical high/low per-process split (kernel high, user low)"
```

---

### Task 5: Non-PIE `ET_EXEC` loader + capstone proof

**Files:**
- Modify: `src/linux/mod.rs` (`load`, ~546-610)
- Create: `tests/fixtures/linux_nopie` (built binary), and its source `tests/fixtures/src/linux_nopie.S` (checked in for reproducibility)
- Create: `tests/linux_nopie.rs`; register `[[test]]` in `Cargo.toml`

**Interfaces:**
- Consumes: the free low half from Task 4.
- Produces: `linux::load` accepts `ET_EXEC` and maps at literal `p_vaddr`; a test proving a non-PIE binary runs at `0x400000`.

- [ ] **Step 1: Build the non-PIE fixture.** Create `tests/fixtures/src/linux_nopie.S` — a freestanding non-PIE program that `write(1, msg, len)` then `exit_group(0)`:

```asm
.intel_syntax noprefix
.globl _start
.section .text
_start:
    mov rax, 1              # SYS_write
    mov rdi, 1              # fd = stdout
    lea rsi, [rip + msg]
    mov rdx, msglen
    syscall
    mov rax, 231            # SYS_exit_group
    xor rdi, rdi
    syscall
.section .rodata
msg:   .ascii "nopie at 0x400000\n"
.set msglen, . - msg
```

Build it (host GNU toolchain; produces `ET_EXEC`, first `PT_LOAD` at `0x400000`, entry `0x401000`):
```bash
gcc -nostdlib -static -no-pie -o tests/fixtures/linux_nopie tests/fixtures/src/linux_nopie.S
readelf -h tests/fixtures/linux_nopie | grep -E 'Type:|Entry'   # expect EXEC, 0x401000
readelf -l tests/fixtures/linux_nopie | grep LOAD                # expect a LOAD at 0x400000
```

- [ ] **Step 2: Write the failing capstone test.** Create `tests/linux_nopie.rs` modeled on `tests/linux_hello.rs` (same boot/init/spawn/tap scaffold). Key differences: `include_bytes!("fixtures/linux_nopie")`, spawn via `Process::load_linux`, and assert the tap output contains `nopie at 0x400000`. Register it in `Cargo.toml`:

```toml
[[test]]
name = "linux_nopie"
harness = false
```

Run: `cargo test --test linux_nopie 2>&1 | tail -20`
Expected: FAIL — `load_linux` returns `None`/error because `linux::load` still rejects `ET_EXEC` (it never produces output → the 60k-tick watchdog fires).

- [ ] **Step 3: Add the `ET_EXEC` path to `linux::load`.** Accept `e_type ∈ {2, 3}`, and when `ET_EXEC` map at the literal `p_vaddr` (base 0):

```rust
let e_type = user::rd_u16(elf, 16);
if (e_type != 2 && e_type != 3) || user::rd_u16(elf, 18) != 0x3E {
    return None; // ET_EXEC (non-PIE) or ET_DYN (static-PIE), x86-64 only
}
// Non-PIE ET_EXEC loads at its baked-in link address (0x400000); ET_DYN relocates to BASE.
let base: u64 = if e_type == 2 { 0 } else { 0x0000_0088_0000_0000 };
```
Then replace the hard-coded `BASE` uses in the loop and auxv with `base` (`vaddr = base + …`, `brk_end` starts at `base`, `AT_PHDR = base + e_phoff`, `AT_ENTRY = base + e_entry`, `entry = base + e_entry`). Behavior for `ET_DYN` is unchanged (`base == 0x88_0000_0000`); `ET_EXEC` gets `base == 0`, i.e. literal addresses. The mapped pages are `USER_ACCESSIBLE`, and `0x400000`'s L4 slot 0 is now private/free per Task 4.

- [ ] **Step 4: Make the test pass.**

Run: `cargo test --test linux_nopie 2>&1 | tail -20`
Expected: PASS — the tap shows `nopie at 0x400000`, proving a non-PIE `ET_EXEC` executed at its fixed `0x400000`.

- [ ] **Step 5: Confirm no regression to the existing Linux (`ET_DYN`) path.**

Run: `cargo test --test linux_hello 2>&1 | tail -10`
Expected: still PASS (`base == 0x88_0000_0000` for `ET_DYN`, identical to before).

- [ ] **Step 6: Full gate + commit.**

Run: `just check 2>&1 | tail -30` → green (now ~79 test binaries).
```bash
git add tests/fixtures/linux_nopie tests/fixtures/src/linux_nopie.S tests/linux_nopie.rs
git commit -am ...   # "feat(linux): load non-PIE ET_EXEC at 0x400000 (+ capstone test)"
```

---

## Self-Review

- **Spec coverage:** §5.1 → T1; §5.2/5.3/5.4 → T2; §5.6 → T3; §5.5/5.8 → T4; §5.7 + §6-C5 → T5. All spec sections map to a task.
- **Types consistent:** `KERNEL_L4_START` (usize, `process`) used in T2 (implicitly via the band), T4 (split), and referenced by `USER_ADDR_END` (`(KERNEL_L4_START as u64) << 39 == 0x0000_8000_0000_0000`) in T4. `base`/`BASE` in T5 preserves the `ET_DYN` value.
- **No placeholders:** every step has concrete edits, commands, and expected output. T1 Step 5 and T4 Step 3 carry explicit fallbacks/idiom checks the implementer resolves against the real file, not TBDs.
- **Risk isolation:** the two riskiest changes (T1 relink, T4 fork rewrite) are each their own task with a full gate before the next builds on them.
