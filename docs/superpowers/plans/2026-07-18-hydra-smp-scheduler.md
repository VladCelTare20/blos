# Hydra SMP Scheduler Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans (inline — this is hardware bring-up needing tight, stateful QEMU iteration). Steps use `- [ ]` tracking.

**Goal:** Boot every CPU core for real and run tasks in true parallel via a lock-free work-stealing runtime steered by a learned balancer, without ever regressing stability.

**Architecture:** APIC replaces the 8259 PIC; APs are woken with a real-mode→long-mode trampoline + INIT-SIPI-SIPI; each core runs a Chase-Lev work-stealing scheduler over async tasks; an integer/fixed-point learned policy (affinity + EWMA + bandit + adaptive rebalance) governs placement and stealing. Staged, each stage green before the next.

**Tech Stack:** Rust nightly `#![no_std]`, `-Z build-std`, `bootloader` 0.9 BIOS, QEMU `-smp N`; new deps evaluated per-stage (`acpi`, `raw-cpuid`; LAPIC/IO-APIC and the deque hand-rolled).

## Global Constraints

- No floating point anywhere (SSE/soft-float disabled) — all math integer / fixed-point.
- Every `unsafe` block carries a `// SAFETY:` comment; `cargo clippy --all-targets --all-features -- -D warnings` and `cargo fmt --check` stay clean.
- Every stage ends with the **full existing test suite green** in QEMU and a commit.
- Run/verify with `export PATH=/root/.cargo/bin:$PATH; cd /root/blos`. SMP runs use QEMU `-smp 8`. Bring-up tasks are verified **empirically over serial** (the code is iterative; the *verification* is the contract).
- Default `-smp` for the shipped runner stays ≥ 4 so multi-core is exercised by default.

---

## Stage 0 — APIC substrate (still 1 core)

### Task 0.1: ACPI discovery (RSDP → MADT)
**Files:** Create `src/acpi.rs`; Modify `src/lib.rs` (`pub mod acpi;`), `Cargo.toml` (add `acpi`, `raw-cpuid` if they build clean; else hand-rolled RSDP scan + MADT walk).
**Produces:** `struct AcpiInfo { local_apic_addr: u64, io_apic_addr: u64, io_apic_gsi_base: u32, cpu_apic_ids: Vec<u8> }`, `fn discover(phys_mem_offset: VirtAddr) -> AcpiInfo`.
**Steps:** scan EBDA + `0xE0000..0x100000` for `"RSD PTR "` (checksum-validated); walk RSDT/XSDT to the MADT; collect Local-APIC entries (enabled cores), the IO-APIC address+GSI base, and the LAPIC base (MADT header or `IA32_APIC_BASE` MSR).
**Verify:** `serial_println!` the discovered CPU count + APIC addresses; boot under `-smp 8` and confirm 8 CPU APIC IDs and sane addresses. Commit.

### Task 0.2: Local APIC enable + retire the 8259 PIC
**Files:** Create `src/apic/mod.rs`, `src/apic/local.rs`; Modify `src/lib.rs`, `src/interrupts.rs` (stop initializing/using `PICS`; keep exception handlers).
**Produces:** `LocalApic` with `enable()`, `eoi()`, `id() -> u32`, `write_spurious(vec)`, register access helpers over the mapped MMIO page.
**Steps:** map the LAPIC MMIO frame writable (uncacheable ideally; writable is acceptable in QEMU); set the Spurious Interrupt Vector Register (bit 8 = enable, vector 0xFF); mask all 8259 lines (`0xFF` to both PIC data ports) so it no longer delivers.
**Verify:** boots to the shell with the PIC masked and the LAPIC enabled (no timer/keyboard yet); no faults. Commit.

### Task 0.3: IO-APIC routing for the keyboard
**Files:** Create `src/apic/io_apic.rs`; Modify `src/apic/mod.rs`, `src/interrupts.rs` (keyboard vector now delivered via LAPIC EOI).
**Produces:** `IoApic::set_irq(irq: u8, vector: u8, dest_apic_id: u8)`.
**Steps:** map the IO-APIC MMIO; program redirection entry for GSI 1 (keyboard) → the keyboard IDT vector, physical dest = BSP APIC id, unmasked. Keyboard IRQ handler now calls `LAPIC.eoi()` instead of `PICS.notify_end_of_interrupt`.
**Verify:** interactive keyboard still echoes in the shell (QEMU sendkey → screendump). Commit.

### Task 0.4: LAPIC timer as the tick
**Files:** Create `src/apic/timer.rs`; Modify `src/interrupts.rs` (timer vector uses LAPIC EOI), `src/lib.rs` `init()`.
**Produces:** `fn start_periodic(vector: u8, initial_count: u32, divide: u32)`.
**Steps:** set the LVT timer (periodic, vector), divide config, and initial count; the timer handler increments `TICKS` and `LAPIC.eoi()`s. Remove PIT reliance.
**Verify:** `timer_interrupt_keeps_ticking` test migrated to the LAPIC path passes; full suite green under `-smp 8`. Commit.

---

## Stage 1 — AP bring-up

### Task 1.1: Per-CPU infrastructure (GS base)
**Files:** Create `src/percpu.rs`; Modify `src/gdt.rs` (per-CPU GDT/TSS), `src/lib.rs`.
**Produces:** `struct PerCpu { apic_id: u32, cpu_index: usize, /* scheduler fields added in Stage 2/3 */ }`; `fn this_cpu() -> &'static PerCpu` (reads `IA32_GS_BASE`); `fn init_bsp()`, `fn init_ap(index, apic_id)`.
**Steps:** allocate one `PerCpu` per core (Vec, boxed, leaked to `'static`); on each core set `IA32_GS_BASE` MSR to its `PerCpu` address; per-core GDT+TSS (each needs its own IST double-fault stack).
**Verify:** BSP reads `this_cpu().apic_id` matching the LAPIC id. Commit.

### Task 1.2: AP trampoline (real → long mode)
**Files:** Create `src/smp/trampoline.s` (or `global_asm!` in `src/smp/mod.rs`), `src/smp/mod.rs`; Modify `src/lib.rs`.
**Produces:** a page-aligned trampoline copied to a reserved low frame; parameters block (per-AP `rsp`, shared `CR3`, entry `ap_entry`).
**Steps:** trampoline starts in 16-bit real mode: load GDT, set CR0.PE (protected), set up a minimal identity map or adopt the prebuilt `CR3`, enable PAE + LME (EFER) + paging, far-jump to 64-bit, load the AP's stack, `call ap_entry`. `ap_entry(apic_id)` sets GS base, loads the shared IDT + its GDT/TSS, enables its LAPIC + LAPIC timer, increments `CPUS_ONLINE`, then parks (`hlt` loop for now).
**Verify:** each AP prints `"core N online"` over serial (serial writer is already interrupt-safe); no triple faults. Commit.

### Task 1.3: INIT-SIPI-SIPI orchestration
**Files:** Modify `src/smp/mod.rs`, `src/main.rs` / `kernel_main` (call `smp::boot_aps` after heap+APIC).
**Produces:** `fn boot_aps(acpi: &AcpiInfo)`; `static CPUS_ONLINE: AtomicUsize`.
**Steps:** for each AP apic_id: allocate a kernel stack, publish it + entry into the trampoline params, send INIT then two SIPIs (vector = trampoline page >> 12) via the LAPIC ICR with the spec delays, wait until that AP bumps `CPUS_ONLINE`.
**Verify (test):** integration test asserts `CPUS_ONLINE == acpi.cpu_apic_ids.len()` under `-smp 8`; bounded-time (fails instead of hanging). Commit.

---

## Stage 2 — Work-stealing runtime

### Task 2.1: Chase-Lev work-stealing deque (hand-rolled, tested)
**Files:** Create `src/sched/deque.rs`; Modify `src/lib.rs` (`pub mod sched;`), `src/sched/mod.rs`.
**Produces:** `Worker<T>` (owner: `push`, `pop`) and `Stealer<T>` (`steal() -> Steal<T>`), backed by an atomic bottom/top + a growable (or fixed-capacity, power-of-two) buffer; `Steal { Empty, Retry, Success(T) }`.
**Interfaces:** `Worker::new() -> (Worker<T>, Stealer<T>)`, `Worker::push(&self, T)`, `Worker::pop(&self) -> Option<T>`, `Stealer::steal(&self) -> Steal<T>`. Memory ordering per the published Chase-Lev/Le et al. algorithm (Acquire/Release/SeqCst on the fence).
**Steps (TDD, runs in QEMU):**
- Test `push_then_pop_is_lifo`: push 1,2,3; pop → 3,2,1.
- Test `steal_is_fifo`: push 1,2,3; `steal()` → Success(1).
- Test `empty_pop_is_none` and `empty_steal_is_empty`.
- Test `pop_steal_race_single_element`: with one element, exactly one of a `pop` and a `steal` succeeds (deterministic single-thread simulation of the CAS).
- Implement; verify all pass; clippy/fmt clean. Commit.

### Task 2.2: Injector queue
**Files:** Create `src/sched/injector.rs`.
**Produces:** `Injector<T>` MPMC (`push`, `steal_batch_and_pop(&Worker<T>) -> Steal<T>`), a Michael-Scott or a spin-locked `VecDeque` (start with spin-locked VecDeque for correctness; note lock-free as a later optimization).
**Steps (TDD):** `push_then_pop`, `fifo_order`, `drains_to_worker`. Implement, verify, commit.

### Task 2.3: Per-core scheduler + spawn/steal/park + wake IPI
**Files:** Create `src/sched/runtime.rs`; Modify `src/percpu.rs` (add `Worker`, `Stealer` registry), `src/interrupts.rs` (add a wake-IPI vector handler), `src/task/*` (Task gains `last_core`).
**Produces:** `fn spawn(task: Task)`, `fn run(cpu_index) -> !` (the per-core loop), `static STEALERS: [Stealer; N]`, `fn wake_cpu(index)` (send IPI).
**Steps:** each core: pop local → else steal (round-robin victim for now; learned in Stage 3) → else injector → else park (`sti; hlt`) armed by the wake IPI. Spawning pushes to the injector (or the current core's worker) and wakes an idle core. Replace the single `Executor` in `kernel_main` and on APs with `run(cpu_index)`.
**Verify (test):** `-smp 8`, spawn 10_000 tasks each incrementing an `AtomicUsize`; assert the counter reaches 10_000 in bounded time (every task ran exactly once, no loss/dup across cores). Commit.

### Task 2.4: Integrate shell/keyboard + parallel benchmark
**Files:** Modify `src/main.rs`, `src/shell.rs` (add `bench` command).
**Produces:** `bench [n]` spawns `n` integer-compute tasks (with cooperative `yield_now().await`), times them via `TICKS`, and reports total time + tasks/tick.
**Verify:** shell still interactive across cores; `bench` shows higher throughput at `-smp 8` than `-smp 1` (screenshot). Commit.

---

## Stage 3 — Learned balancer (integer / fixed-point)

### Task 3.1: Fixed-point EWMA load + cache affinity
**Files:** Create `src/sched/policy.rs`; Modify `src/percpu.rs` (add `load_ewma: AtomicU64`), `src/sched/runtime.rs` (wakers prefer `last_core`).
**Produces:** `fn ewma_update(prev: u64, sample: u64, alpha_shift: u32) -> u64` (Q32.32: `prev - (prev>>k) + (sample>>k)`); affinity enqueue.
**Steps (TDD):** `ewma_converges_to_constant` (feeding constant S converges to S), `ewma_reacts_to_step`. Implement; wire per-tick load sampling + affinity wake. Verify. Commit.

### Task 3.2: Multi-armed-bandit steal-victim selection
**Files:** Modify `src/sched/policy.rs`, `src/sched/runtime.rs`.
**Produces:** `struct Bandit { reward: [u32; N], tries: [u32; N], rng: u64 }`, `fn choose_victim(&mut self, self_idx) -> usize` (ε-greedy: with integer ε via xorshift pick random, else argmax reward/tries), `fn record(&mut self, victim, stolen: bool)`.
**Steps (TDD):** `bandit_prefers_rewarding_victim` (seeded rng; after rewarding victim 3, choose_victim returns 3 > 90% of draws), `bandit_explores` (never fully starves an arm). Wire into the steal path. Verify. Commit.

### Task 3.3: Adaptive rebalance + self-tuning threshold
**Files:** Modify `src/sched/policy.rs`, `src/sched/runtime.rs` (periodic on tick).
**Produces:** `fn rebalance(loads: &[u64], threshold: u64) -> Option<(hot, cold, batch)>`; hill-climb: raise aggressiveness while throughput (completed/interval) rises, back off when it falls.
**Steps (TDD):** `rebalance_triggers_above_threshold`, `rebalance_noop_when_balanced`, `hill_climb_moves_toward_better_throughput`. Wire the bounded migration on the tick. Verify. Commit.

### Task 3.4: `sched` stats + balancer validation
**Files:** Modify `src/shell.rs` (`sched` command), `src/sched/runtime.rs` (counters).
**Produces:** per-core: tasks run, steals in/out, park count, EWMA load; global: rebalances, throughput.
**Verify:** an intentionally imbalanced spawn (all tasks to core 0) drains across cores and `sched` shows steals + rebalances; balancer-on beats balancer-off wall-clock on the imbalanced bench (screenshot). Commit.

---

## Stage 4 — Preemption (stretch; only after Stage 3 is rock-solid)

### Task 4.1: Kernel threads + context switch
**Files:** Create `src/sched/thread.rs`, `src/sched/switch.s`.
**Produces:** `struct Thread { stack, rsp }`, `unsafe fn switch(prev: *mut Context, next: *const Context)` (save/restore callee-saved + rsp + rflags), `fn spawn_thread(entry)`.
**Steps (TDD):** `two_threads_cooperatively_switch` (thread A yields to B and back, order asserted). Implement switch asm. Verify. Commit.

### Task 4.2: Timer-driven preemption + fairness
**Files:** Modify `src/interrupts.rs` (LAPIC timer calls `schedule()`), `src/sched/runtime.rs`.
**Produces:** preemptive `schedule()` picking the next runnable thread (local → steal), time-slice accounting.
**Verify (test):** spawn a thread that spins forever without yielding plus a thread that must make progress; assert the second thread advances (the first is preempted) under `-smp 1`. Commit. Update README + spec "Stage 2 done".

---

## Self-review notes

- **Spec coverage:** §3.1→S0, §3.2→S1, §3.3→S2, §3.4→S3, §3.6→S4, §5 testing folded into each task's Verify. Covered.
- **Types consistent:** `AcpiInfo`, `PerCpu`, `Worker/Stealer/Steal`, `Injector`, `Bandit`, `Thread/Context` names reused verbatim across tasks.
- **Bring-up honesty:** Stage 0/1 tasks specify register-level steps + empirical serial/screendump verification rather than final code, because real-mode/APIC bring-up is discovered against QEMU. Stage 2/3 algorithmic units carry concrete TDD.
