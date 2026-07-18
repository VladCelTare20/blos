# Hydra — Multi-core Work-Stealing Runtime with a Learned Balancer

**Status:** approved 2026-07-18 · **Target:** BlOS (`~/blos`) · **Codename:** Hydra
(many heads = per-core schedulers, one body = shared task pool).

## 1. Goal

Turn BlOS from a single-core cooperative kernel into the most powerful, *stable*
multi-core CPU manager achievable on this stack: boot every CPU core for real, run
tasks in true parallel with a lock-free work-stealing runtime, and steer placement with
a lightweight *learned* balancer. "Absolute best of the best, while maintaining full
stability" — so every stage lands with the OS still booting and all tests green.

## 2. Decided constraints (from brainstorming)

- **Real SMP** — actually boot the Application Processors (not simulated).
- **Work-stealing + learned heuristics** brain (not a fair-share scheduler, not a literal
  neural net).
- **Staged**: Stage 1 = SMP + work-stealing *async* runtime + learned balancer (the
  demonstrable beast); Stage 2 = preemptive kernel threads (stretch, only after Stage 1
  is rock-solid).
- **No floating point** in the kernel (SSE/soft-float disabled) → all learned math is
  integer / fixed-point, deterministic and testable.
- Substrate: `bootloader` 0.9 BIOS + `-Z build-std` custom `x86_64-blos` target, QEMU.

## 3. Architecture

### 3.1 SMP substrate (APIC, replacing the 8259 PIC)
- Locate ACPI RSDP (scan EBDA and `0xE0000–0xFFFFF` for `"RSD PTR "`), parse RSDT/XSDT →
  **MADT**: enumerate Local-APIC IDs (the cores) + the IO-APIC + LAPIC base.
- Map the Local-APIC MMIO page; enable the LAPIC (spurious-interrupt vector). Mask and
  retire the legacy 8259 PIC. Route the keyboard IRQ through the **IO-APIC** to the BSP.
- Each core's **LAPIC timer** becomes its own scheduler tick; EOI via the LAPIC.
- The exception IDT is shared across cores; **GDT/TSS (with the double-fault IST) become
  per-core**.

### 3.2 AP bring-up
- A hand-written **real-mode → long-mode trampoline** copied to a low physical page
  (< 1 MiB, page-aligned). It sets a per-AP stack, loads a GDT, enables protected mode →
  paging (adopts the BSP's `CR3`, which already maps the kernel + all physical memory) →
  long mode, then jumps to Rust `ap_entry(apic_id)`.
- For each AP in the MADT: allocate a kernel stack, publish it to the trampoline, send
  **INIT–SIPI–SIPI** via the LAPIC, and spin-wait on an atomic `CPUS_ONLINE` count.
- **Per-CPU block** reached via the `GS` base MSR (`IA32_GS_BASE`):
  `PerCpu { apic_id, current, run_queue: Worker, load_ewma, bandit, tss, ... }`.

### 3.3 Per-core work-stealing runtime (Stage 1 schedulable unit = async `Task`)
- **Chase-Lev deque** (hand-rolled, lock-free): owner pushes/pops the *bottom* (LIFO →
  cache-warm); thieves steal the *top* (FIFO). A shared **Injector** MPMC queue holds
  spawns and steal-overflow.
- Per-core loop: run local (pop bottom) → else **steal** from a policy-chosen victim →
  else pull the injector → else **park** (`hlt`), re-armed by a wake **IPI**.
- Wakers re-enqueue a task on its `last_core` (affinity); if that core is parked, send it
  a wake IPI.

### 3.4 The learned balancer (integer / fixed-point)
- **Cache-affinity placement:** each `Task` carries `last_core`; wakeups prefer it unless
  that core is hot (EWMA over threshold).
- **EWMA load** per core (Q16.16 fixed point), updated each tick from queue depth / busy
  fraction.
- **Multi-armed-bandit steal-victim selection:** ε-greedy (integer ε via a fast xorshift
  PRNG) with per-victim reward counters (stolen / attempted); optional integer-UCB bonus.
  The core *learns* which victims actually pay out, beating random victim choice.
- **Adaptive rebalance** (periodic, on the tick): when EWMA divergence between the hottest
  and coldest core exceeds a **self-tuning threshold**, migrate a bounded batch. The
  threshold hill-climbs on observed global throughput (increase aggressiveness while
  throughput rises, back off when it falls).
- All counters exported via a `sched` shell command + serial dump — the learning is
  *observable*, not a black box.

### 3.5 Integration & demonstration
- The shell and keyboard tasks run on the runtime (any core).
- A `bench` command spawns thousands of integer-compute tasks (with cooperative yields)
  and reports **throughput and speedup vs. one core**, plus steal/rebalance/affinity
  stats. Run under QEMU `-smp 8`.

### 3.6 Stage 2 — preemption (stretch, after Stage 1 is green)
- Real **kernel threads** (`stack + saved callee-saved context`) + **context-switch
  assembly**; LAPIC-timer preemption calls `schedule()`. Async executors become worker
  threads; CPU-bound threads are time-sliced. Work-stealing + the learned policy now
  govern threads.

## 4. Staged implementation order (each stage ends green + committed)

- **Stage 0 — APIC substrate.** RSDP+MADT parse; LAPIC enable; mask 8259; IO-APIC routes
  keyboard; LAPIC-timer tick. *Verify:* boots, keyboard works, timer ticks; existing tests
  adapted and green.
- **Stage 1 — AP bring-up.** Trampoline + INIT-SIPI-SIPI; per-CPU via GS; APs idle safely.
  *Verify:* "core N online" for all cores over serial; `CPUS_ONLINE == cpu_count` test.
- **Stage 2 — Work-stealing runtime.** Chase-Lev deque + injector + per-core loop + wake
  IPIs; shell/keyboard moved onto it. *Verify:* deque-invariant unit tests; every spawned
  task runs exactly once across cores (no loss / no double-run); parallel speedup in bench.
- **Stage 3 — Learned balancer.** Affinity + EWMA + bandit + adaptive rebalance + `sched`
  stats. *Verify:* deterministic math unit tests; balancer beats random on an imbalanced
  load; throughput/imbalance reported.
- **Stage 4 — Preemption (stretch).** Threads + context switch + timer preemption.
  *Verify:* a CPU-bound thread that never yields is still time-sliced; fairness holds.

## 5. Testing strategy

- **Deterministic units in QEMU:** Chase-Lev push/pop/steal invariants; fixed-point EWMA;
  bandit selection given seeded PRNG.
- **SMP integration in QEMU `-smp N`:** all cores online; N producers/M consumers deliver
  every task exactly once (atomic completion counter == spawned); no deadlock/parking bug
  (bounded-time completion).
- **Stability regression:** the full existing suite stays green at every stage (timer and
  keyboard tests migrated from PIC to APIC).
- **Stress:** thousands of tasks with random wakeups across max cores; assert consistency.

## 6. Risks & mitigations

| Risk | Mitigation |
|---|---|
| AP trampoline (real→long mode) | Bring up in isolation; prove "core N online" over serial before any scheduling. |
| 8259→APIC switch breaks IRQs | Enable APIC alongside; verify keyboard+timer deliver before removing PIC. |
| Lock-free deque memory ordering | Follow the published Chase-Lev algorithm exactly; heavy in-QEMU stress with max cores. |
| bootloader 0.9 low-memory / paging for trampoline | Adopt BSP `CR3` after a minimal identity step; place trampoline in a reserved low frame. |
| Crate breakage on nightly 1.99 | Prefer hand-rolled LAPIC/deque; adopt `acpi`/`x2apic`/`raw-cpuid` only if they build clean. |
| SMP data races | `PerCpu` via GS base; shared state is lock-free or spin-locked with documented ordering. |

## 7. New crates (pending build-check)

`acpi` (MADT parse), `x2apic` or hand-rolled LAPIC/IO-APIC, `raw-cpuid`. The **Chase-Lev
deque and the learned policy are hand-rolled** (`no_std`, full control — they are the core
value). Any crate that fights nightly 1.99 is replaced by a hand-rolled equivalent.

## 8. Non-goals (this run)

Userspace/ring-3, filesystem, networking, NUMA-distance modeling, CPU hotplug/offline,
power management (C-states beyond `hlt`), and x2APIC mode (xAPIC MMIO is sufficient in
QEMU). Clean seams are left for these.
