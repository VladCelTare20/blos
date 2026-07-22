# Linux Threads + Futex (Node Stage 1) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give BlOS's Linux personality real shared-address-space threads (`clone(CLONE_VM|CLONE_THREAD|…)`) + a `futex` syscall, so multi-threaded static-musl binaries (and eventually Node) run correctly.

**Architecture:** Five verified cornerstones, each green + committed: (1) the `tid`/`tgid` identity split + per-address-space live-thread refcount + real `set_tid_address`; (2) clone-as-thread; (3) the per-address-space `mm` lock for concurrency safety; (4) the `futex` syscall; (5) a real-pthreads capstone. Delicate kernel surgery on the working system — the mm-lock cornerstone is reviewed hardest.

**Tech Stack:** Rust `#![no_std]` kernel; the Linux-ABI personality (`src/linux/`, `src/user.rs`), the per-core scheduler (`src/sched/thread.rs`), the memory/AS layer (`src/process.rs`, `src/memory.rs`); static-musl Linux test fixtures (`rustc --target x86_64-unknown-linux-musl -C target-feature=+crt-static`); QEMU test harness.

Spec: `docs/superpowers/specs/2026-07-22-linux-threads-futex-design.md`. Ground-truth code map is in the spec's §2 + the design's file:line citations — trust those anchors.

## Global Constraints

- **Every task ends with the full `just check` green** (kernel fmt + clippy -D warnings + the in-QEMU suite). Targeted `cargo test --test <name>` while iterating; `just check` before commit.
- **Kernel work only** — the Linux personality + scheduler + mm layer. Fixtures are static-musl Linux binaries (built like the existing `tests/fixtures/linux_*`), NOT the native `userland/` crate. (This branch's `justfile` is the base kernel gate; userland linting is not relevant here.)
- **Identity split (correctness-critical):** scheduler-internal ids = per-thread `tid`; Linux "process" tables (`LINUX_PIDS`, fd, env/cwd, `BRK`/`MMAP_NEXT`, `wait4`) = per-group `tgid`. `getpid→tgid`, `gettid→tid`. Single-threaded ⇒ `tid==tgid` ⇒ refactor is a no-op (regression suite proves it).
- **Concurrency discipline:** the per-AS `mm` lock and the futex queue lock follow the SAME interrupt rule as the existing `SCHED`/`PROC_TABLE` locks (masked where a timer-preemption mid-critical-section could self-deadlock — see the project's documented lock invariants in memory/`project_blos`), and are **never held across a blocking wait** (release before block). Compare-and-block atomically under one lock (the proven `wait_for`/`proc_set_exit` shape) to avoid lost wakeups.
- **No regression:** the existing ~68+ integration suites (esp. `linux_hello`/`linux_shell`/`linux_pipe`/`linux_net`/`fork`/`reclaim`/`user_smp`) must stay green after every cornerstone.
- **Long-gate infra (this box):** the sandbox may SIGTERM a long foreground `just check`; run it DETACHED and block on a foreground PID poll (NOT the Monitor tool, NOT `fuser`; the `cat`→`bat` alias can corrupt a `$(…)` PID capture — grab `$!`). `cat` is aliased to `bat` — Write tool for content, `git commit -F <file>`, trailer `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`. Commit once per task.
- Match existing kernel style/idiom (read neighbors).

## File Structure

| File | Change |
|---|---|
| `src/sched/thread.rs` | `Slot.tgid`; `current_tid()`/`current_tgid()`; a `spawn_thread_in(cr3,…)`-shaped API; refcount hooks in the reclaim path; generalize `block_current`/`unblock` usage for futex (T1,T2,T4) |
| `src/user.rs` | `linux_clone` thread path; `terminate` (clear_child_tid wake + refcount decrement); `current_user_pid` call-site audit (T1,T2) |
| `src/linux/mod.rs` | `getpid/gettid` split; `set_tid_address` real; re-key `BRK`/`MMAP_NEXT` + tables by tgid; `SYS_FUTEX` dispatch; `exit_group` kills the group (T1,T2,T4) |
| `src/linux/futex.rs` (new) | the futex wait-queue + WAIT/WAKE/PRIVATE/bitset (T4) |
| `src/linux/thread.rs` (new, optional) | thread-group bookkeeping (tgid→member tids, clear_child_tid map) if it doesn't fit cleanly in mod.rs (T1) |
| `src/process.rs` | `AddressSpace` live-thread refcount + reclaim gating; per-AS `mm` lock plumbing; `cow_fault`/`user_range_mapped` under the lock (T1,T3) |
| `src/memory.rs` | `with_active_mapper`/mm-walk sites take the mm lock where needed (T3) |
| `tests/fixtures/` + `tests/*.rs` + `Cargo.toml` | static-musl fixtures + integration tests per cornerstone (T2–T5) |

---

### Task 1: `tid`/`tgid` identity split + AS live-thread refcount + real `set_tid_address`

Foundation only — still single-threaded, so this must be a **pure no-op for existing behavior** (regression suite green), just adding the model threads will use.

**Files:** `src/sched/thread.rs` (Slot + accessors + refcount hooks), `src/linux/mod.rs` (getpid/gettid/set_tid_address, tgid re-keying), `src/user.rs` (current_user_pid audit, terminate refcount), `src/process.rs` (AddressSpace refcount). Test: `tests/tgid.rs` + a fixture or reuse an existing single-threaded Linux fixture.

**Interfaces produced (T2/T4 depend on these):**
- `sched::thread::current_tid() -> u64` (== today's `current_user_pid()`), `current_tgid() -> u64`.
- `Slot { …, tid: u64, tgid: u64 }` (rename existing `pid`→`tid`; add `tgid`).
- `process::AddressSpace` gains a live-thread refcount: `as_refcount_inc(cr3)`, `as_refcount_dec_and_maybe_free(cr3, fa) -> freed: bool` (or an `Arc<AtomicUsize>`-style owner) — the exact mechanism chosen here and reused by T2's clone + `terminate`.
- `linux::set_thread_clear_child_tid(tid, uaddr)` + storage; consulted at exit.

- [ ] **Step 1: Add `tgid` to `Slot` + accessors.** In `src/sched/thread.rs`: rename `Slot.pid`→`tid` (mechanical, update all refs), add `tgid: u64`. `add_user_thread` sets `tgid = tid` (a new process is its own group). Add `pub fn current_tid()` (= running Slot's `tid`) and `pub fn current_tgid()` (= its `tgid`). Keep `current_user_pid()` as a deprecated alias returning `tid` during the transition, OR replace it wholesale in Step 2.

- [ ] **Step 2: Audit + re-point `current_user_pid()` call sites.** `grep -rn current_user_pid src/` — for EACH site decide process (→`current_tgid()`) vs. thread (→`current_tid()`): fd table, env/cwd, `LINUX_PIDS`, `BRK`/`MMAP_NEXT`, `wait4`/proc-table child bookkeeping, seccomp filter → **tgid** (process-scoped); scheduler block/reclaim/FORK_FRAMES keying → **tid**. Re-key `BRK`/`MMAP_NEXT` (`linux/mod.rs:197-198`) + `LINUX_PIDS` by tgid. Document each decision in the task report.

- [ ] **Step 3: `getpid`/`gettid`/`set_tid_address`.** `linux/mod.rs:299`: `SYS_GETPID => current_tgid()`, `SYS_GETTID => current_tid()`. Make `set_tid_address(tidptr)` (`:288`) record `tidptr` as the running thread's clear_child_tid (a `Mutex<BTreeMap<tid,u64>>` or a Slot field) and return `current_tid()`.

- [ ] **Step 4: AS live-thread refcount.** In `src/process.rs`: give `AddressSpace`/its cr3 a live-thread count (start 1 for a new process). `terminate` (`user.rs:1518`) decrements the current thread's group count; the `ORPHAN_PIDS`/`DEAD_CR3S` reclaim (`thread.rs:262-268`, `user::reap_dead`) frees the AS **only when the count reaches 0**. For a single-threaded process this is exactly today's behavior (count 1→0 on its only thread's exit). Add a clear_child_tid write+wake hook in `terminate` (a no-op until T4's futex exists — leave a stub `futex_wake(uaddr, 1)` call the futex cornerstone fills in, or write 0 now and wire the wake in T4).

- [ ] **Step 5: Regression proof.** `tests/tgid.rs`: run an existing single-threaded Linux fixture (e.g. reuse `linux_hello` or a tiny new fixture) and assert `getpid()==gettid()` and it still runs+exits cleanly; assert repeated spawn/exit still reclaims (no leak) — the refcount path is exercised with count 1.

Run: `for t in linux_hello linux_shell linux_pipe fork reclaim; do echo == $t ==; cargo test --test $t 2>&1 | tail -3; done` → all green (no regression). Then full `just check`.

- [ ] **Step 6: Commit.** `feat(sched/linux): tid/tgid identity split + address-space live-thread refcount`.

---

### Task 2: Clone-as-thread (`clone(CLONE_VM|CLONE_THREAD)`)

**Files:** `src/user.rs` (`linux_clone`), `src/sched/thread.rs` (a `spawn_thread_in(cr3, tgid, frame, fsbase)`-shaped API). Test: `tests/thread_clone.rs` + a fixture `tests/fixtures/thread_min` (a minimal 2-thread static-musl program) + its source.

**Interfaces:**
- Consumes: T1 (tgid, refcount, current_tgid).
- Produces: `linux_clone` handling `CLONE_VM|CLONE_THREAD`; a new thread sharing the caller's cr3/tgid/fd/env/brk but with its own tid/stack/%fs.

- [ ] **Step 1: Write the failing test + fixture.** `tests/fixtures/thread_min` = a static-musl program that `pthread_create`s ONE worker thread which writes a sentinel to a shared global, the main thread spins until it sees the sentinel (or `pthread_join`s it), then prints `THREAD_OK` + exits. (Rust `std::thread::spawn` + an `AtomicU64`/join — std uses musl pthreads. Keep it minimal: no condvar yet.) Build it like the existing `linux_*` fixtures (extend `userland/build.sh` or the fixture build). `tests/thread_clone.rs`: `Process::load_linux` it, tap for `THREAD_OK`. Run → **FAIL** (clone refuses CLONE_VM → pthread_create returns error → no THREAD_OK → watchdog).

- [ ] **Step 2: Add the scheduler thread-spawn primitive.** In `src/sched/thread.rs`, add a function shaped like `add_user_thread` but taking an **existing** `cr3` + a `tgid` + a full initial `TrapFrame` (stashed via FORK_FRAMES) + an `fsbase`: allocate a fresh kernel stack/RSP0, a fresh `tid` from `NEXT_PID`, install a Slot with `{cr3 (shared), tgid, fsbase, user: None}` and its FORK_FRAMES entry keyed by the new tid. (Reuse `install_slot`/`new_stack`/`user_thread_entry`.) Return the tid. It must NOT COW-clone anything.

- [ ] **Step 3: Implement the clone-thread path.** In `linux_clone` (`user.rs:429`), for `flags & CLONE_VM != 0`:
```
let child_stack = /* the clone arg (must be non-zero for a thread) */;
let mut child = *frame;                 // copy parent TrapFrame (fork-shape)
child.rax = 0;                          // child returns 0 from clone
child.rsp = child_stack;                // musl primed this stack
let tgid = sched::thread::current_tgid();
process::as_refcount_inc(current_cr3);  // one more live thread in the group
let tid = sched::thread::spawn_thread_in(current_cr3, tgid, child, tls /* r8 → fsbase */);
// CLONE_PARENT_SETTID: if flags & 0x100000, write tid to *ptid
// CLONE_CHILD_SETTID:  if flags & 0x1000000, write tid to *ctid (in the CHILD's view; same page, so write now)
// CLONE_CHILD_CLEARTID: if flags & 0x200000, set_thread_clear_child_tid(tid, ctid)
tid   // parent gets the new tid
```
Handle the SETTID/CLEARTID flags via the validated user-write path. Keep the non-CLONE_VM branch → `linux_fork` (unchanged). `current_cr3` = `Cr3::read()`.

- [ ] **Step 4: Make it pass.** `cargo test --test thread_clone` → PASS (`THREAD_OK`). Then confirm the shared address space is freed only after BOTH threads exit (extend the fixture or a reclaim assertion): repeated spawn of the 2-thread program leaves the frame count flat (no leak, no premature free) — mirror `tests/reclaim.rs`.

- [ ] **Step 5: No-regression + gate + commit.** `for t in fork reclaim linux_hello user_smp; do …; done` green; full `just check`. Commit: `feat(linux): clone(CLONE_VM|CLONE_THREAD) — real shared-address-space threads`.

---

### Task 3: Multi-core threads + per-address-space `mm` lock (concurrency safety) — REVIEWED HARDEST

**Two joined pieces (T2 revealed why both are needed here):** T2's threads are **core-pinned** to the leader's core (`spawn_thread_in` uses `this_sched`, and userspace threads never migrate), so with non-preemptible (IF=0) syscalls, two threads of one process never actually run concurrently — no true parallelism, and the mm races (and T2's FIX-2 AS-free-off-CPU window) can't yet manifest or be tested. Node/libuv/V8 need **real parallelism**, so this cornerstone (a) places a process's clone-threads on **different cores**, then (b) adds the per-AS `mm` lock that real cross-core concurrency now requires.

**Files:** `src/sched/thread.rs` (`spawn_thread_in` multi-core placement), `src/process.rs` (`mm` lock on the AS; `cow_fault`/`user_range_mapped` under it), `src/memory.rs` (`with_active_mapper` sites), `src/linux/mod.rs` (`sys_mmap`/`sys_brk`/`sys_mprotect` under the lock; tgid-keyed brk/mmap already from T1). Test: `tests/thread_mm.rs` + a fixture `tests/fixtures/thread_mm`.

**Interfaces:**
- Consumes: T1 (tgid, AS refcount), T2 (clone-threads, REAPER free-ordering).
- Produces: clone-threads scheduled across cores (real parallelism); a per-AS `mm` lock (keyed by tgid/cr3) held around all page-table reads/mutations for that process; concurrent threads serialize instead of racing.

- [ ] **Step 1: Enable multi-core thread placement.** Change `spawn_thread_in` (T2) to place a new clone-thread on a chosen core — least-loaded or round-robin across online cores (reuse the `spawn_user_on`/`spawn_thread_balanced` placement machinery), NOT always `this_sched`. Verify a process's threads actually run on **different physical cores** (a `SYS_GETCPU`-style check, like `user_smp`). This makes true parallelism real. **Watch the per-core RSP0 / TSS constraint** (a user thread's kernel stack/RSP0 lives in one core's TSS — placing at spawn is fine, like `spawn_user_on`; do not introduce migration).

- [ ] **Step 2: Failing/racing test.** `tests/fixtures/thread_mm` = a static-musl program (or raw-clone, since futex/join is Cornerstone 4 — use a spin/atomic barrier, not pthread_join) spawning K≥3 threads that each loop doing anonymous `mmap`s + writing every page + touching `brk`, concurrently; a shared verifier checks each region holds its thread's sentinel. `tests/thread_mm.rs` runs it with the threads on **different cores** (from Step 1). Run first WITHOUT the mm lock → expect intermittent corruption/fault (real cross-core race — note if flaky), which the lock fixes. This test also now genuinely exercises T2's FIX-2 (concurrent last-thread teardown vs. sibling reclaim on another core).

- [ ] **Step 3: Introduce the per-AS `mm` lock.** Add a lock owned per thread-group/address-space (e.g. a `Mutex` in a `tgid → MmState` map, or embedded in the AS owner). Hold it around: `sys_mmap`/`sys_munmap`/`sys_mprotect`/`sys_brk` (`linux/mod.rs`), and the syscall-driven `user_range_mapped`/`copy_to_user` page-table walks + `cow_fault` (`process.rs`). Follow the SCHED/PROC_TABLE interrupt discipline (mask where a mid-critical-section preemption could self-deadlock); NEVER hold across a block/frame-alloc-wait — structure so the lock covers only the table read/mutate. Re-confirm `BRK`/`MMAP_NEXT` are tgid-keyed (from T1) and mutated only under the lock.

- [ ] **Step 4: cow_fault under the lock.** The page-fault handler's `cow_fault` (`process.rs:180`) takes the faulting thread's mm lock before walking/mutating; a concurrent sibling fault on another core serializes. Verify no deadlock (a fault while the same thread holds the lock must not occur — audit; the lock must not be held across the frame-alloc that a fault may trigger).

- [ ] **Step 5: Green (race gone) + heavy verification.** `cargo test --test thread_mm` PASS **repeatably** (run several times to catch races). Confirm T2's FIX-2 holds under real multi-core (no premature-free UAF under concurrent teardown — the `thread_reclaim_order` + `thread_mm` combination now exercises it). No-regression: `for t in fork reclaim wx aslr user_smp process thread_clone thread_reclaim_order; do …; done` green. Full `just check`.

- [ ] **Step 6: Commit.** `feat(mm): multi-core threads + per-address-space mm lock (thread-safe page tables)`.

---

### Task 4: `futex` syscall

**Files:** Create `src/linux/futex.rs`; modify `src/linux/mod.rs` (`SYS_FUTEX` dispatch), `src/user.rs`/`terminate` (wire the clear_child_tid `futex_wake` stub from T1). Test: `tests/futex.rs` + a fixture `tests/fixtures/futex_pp`.

**Interfaces:**
- Consumes: T1–T3 (threads, mm-safety, block/unblock), the phys-translate walk.
- Produces: `linux::futex::{futex_wait, futex_wake}` + the `SYS_FUTEX` handler; `futex_wake(uaddr, n)` callable from `terminate` (clear_child_tid) and internally.

- [ ] **Step 1: Failing test.** `tests/fixtures/futex_pp` = a static-musl program: 2 threads ping-pong via a shared atomic + `syscall(SYS_futex, …WAIT/WAKE)` directly (or a std Mutex/Condvar hand-off), N rounds, print `FUTEX_OK`. `tests/futex.rs` runs it → FAIL (futex = -ENOSYS → hang/deadlock → watchdog).

- [ ] **Step 2: Implement `futex.rs`.**
```rust
// key by physical address (frame_phys, offset) so CLONE_VM siblings share a key
struct Waiter { thread: (u8, usize) /* block_current handle */, bitset: u32 }
static QUEUES: Mutex<BTreeMap<u64 /*phys key*/, Vec<Waiter>>> = …;

pub fn futex_wait(uaddr, val, timeout, bitset) -> Result {
    let key = translate(uaddr)?;                 // Cr3::read() manual walk → phys
    // atomically under QUEUES lock: read *uaddr (validated); if != val return -EAGAIN;
    // else push Waiter{block_current(), bitset}; drop lock; yield_now(); on wake re-check.
}
pub fn futex_wake(uaddr, n, bitset) -> woken_count {
    let key = translate(uaddr)?;
    // under QUEUES lock: pop up to n waiters whose bitset & arg != 0; unblock each.
}
```
Support `FUTEX_WAIT`(0)/`FUTEX_WAKE`(1) + `FUTEX_PRIVATE_FLAG`(128) (same phys key) + `FUTEX_WAIT_BITSET`(9)/`FUTEX_WAKE_BITSET`(10) (bitset filter; plain WAIT/WAKE ⇒ bitset all-ones). Optional `timeout` (via the existing tick clock; a timed-out waiter removes itself + returns `-ETIMEDOUT`). The compare-and-enqueue MUST be atomic under the queue lock (lost-wakeup safety, per the `wait_for` pattern). `*uaddr` read/write via the validated user-pointer path (no kernel fault).

- [ ] **Step 3: Dispatch + wire.** `linux/mod.rs`: `const SYS_FUTEX=202;` + a `dispatch` arm calling `futex::futex_op(a0..a5)`. Wire `terminate`'s clear_child_tid: write 0 to `*clear_child_tid` then `futex::futex_wake(clear_child_tid, 1, !0)` (musl `pthread_join` waits on the tid word).

- [ ] **Step 4: Green + tests.** `cargo test --test futex` PASS (ping-pong + a timeout case). No-regression. Full `just check`.

- [ ] **Step 5: Commit.** `feat(linux): futex syscall (WAIT/WAKE/PRIVATE/bitset, phys-keyed)`.

---

### Task 5: Real-pthreads capstone

**Files:** `tests/fixtures/pthreads` (a real multi-threaded static-musl program) + `tests/pthreads.rs`; `Cargo.toml` `[[test]]`.

**Interfaces:** Consumes T1–T4. Produces the stage's proof.

- [ ] **Step 1: The capstone fixture + test.** `tests/fixtures/pthreads` = a static-musl program (Rust `std` is ideal — it uses musl pthreads/futex): spawn N=8 threads; each acquires a `std::sync::Mutex`, increments a shared counter M=10_000 times, releases; use a `Condvar` for a start-gate (all threads wait until main signals go); `join` all; assert counter == N*M; print `PTHREADS_OK counter=<n>`. This exercises mutex (futex), condvar (futex wait/wake), TLS, and join (clear_child_tid futex wake) together. `tests/pthreads.rs` runs it, asserts `PTHREADS_OK` + the exact count. Register `[[test]]`.

- [ ] **Step 2: Green.** `cargo test --test pthreads` PASS with the exact expected counter (proves no lost updates / correct locking). Full `just check` (now with the pthreads test).

- [ ] **Step 3: Commit.** `feat(linux): real POSIX threads proven — mutex/condvar/join static-musl capstone`.

---

### Task 6: Per-thread FPU (SSE/XMM/MXCSR) state save/restore across context switches

**Why (surfaced by the capstone):** T5 enabled userspace SSE on all cores, but the context switch saves only GP registers + RFLAGS — **not XMM/MXCSR**. With SSE now live and threads time-slicing cores, a thread holding a live XMM value across a preemption gets it clobbered by a sibling. The capstone is green only because its hot path is integer-only; V8/Node use SSE/doubles pervasively, so this WILL corrupt fatally on the Node path. This completes threads correctly. Touches the crown-jewel context-switch path — review carefully.

**Files:** `src/sched/thread.rs` (per-`Slot` FPU area + FXSAVE/FXRSTOR at the switch site + new-thread FPU init), maybe `src/lib.rs` (a default-FPU template). Test: `tests/fpu_threads.rs` + a fixture `tests/fixtures/fpu_threads`.

**Interfaces:** Consumes T1–T5. Produces: each thread's XMM/MXCSR survives preemption/switch.

- [ ] **Step 1: Failing test.** `tests/fixtures/fpu_threads` = a static-musl std program: K≥4 threads, each seeds a distinct set of `f64`/SIMD values into locals, then loops doing floating-point work (that keeps values live in XMM across many iterations, forcing preemption windows — e.g. a long `fold`/accumulate) and finally checks its result equals the known-correct value for its seed; any mismatch = FPU state was clobbered across a switch. Print `FPU_OK`/`FPU_FAIL n`. `tests/fpu_threads.rs` runs it (preemption on, threads on multiple cores), taps `FPU_OK`. WITHOUT the save/restore this should intermittently corrupt (FPU_FAIL) — demonstrate it; then the fix makes it reliably `FPU_OK`.

- [ ] **Step 2: Per-thread FPU save area + init.** Add a 16-byte-aligned 512-byte FXSAVE area per `Slot` (a `#[repr(align(16))]` struct, or a `Box<[u8;512]>`). Initialize a new thread's area to a clean default FPU state (capture a template once at boot: `FNINIT` + set `MXCSR=0x1F80` + `FXSAVE` into a static template; copy it into each new Slot's area — so a fresh thread starts with a well-defined FPU/MXCSR).

- [ ] **Step 3: Save/restore at the switch site.** At the context-switch point (`yield_now`'s switch site, where CR3/RSP0/FS_BASE are already handled, thread.rs ~1176), **FXSAVE the outgoing thread's FPU into its Slot area and FXRSTOR the incoming thread's** — gated to user threads (the kernel is soft-float and emits no XMM, so a kernel↔kernel switch needs no FPU work; a user thread's XMM must be saved when switching AWAY so a sibling can't clobber it, and restored when switching back). Use the `x86_64` crate's fxsave/fxrstor or inline asm (`fxsave`/`fxrstor` on a 16-aligned pointer). Ensure the area pointer is 16-aligned and valid; runs with the switch's existing discipline.

- [ ] **Step 4: Green (corruption gone) + heavy verify.** `cargo test --test fpu_threads` reliably `FPU_OK` across several runs. Confirm the T5 `pthreads` capstone still green. No-regression: `for t in smp scheduler preempt user_smp thread_clone thread_mm futex pthreads fork reclaim; do …; done` green. Full `just check` green.

- [ ] **Step 5: Commit.** `feat(sched): per-thread FPU (SSE/XMM/MXCSR) state save/restore across context switches`.

---

## Self-Review
- **Spec coverage:** §3.1/3.2/3.5→T1; §3.3→T2; §3.6→T3; §3.4→T4; §4-capstone→T5. All map.
- **Type/interface consistency:** `tid`/`tgid` + `current_tid()`/`current_tgid()` (T1) used by T2/T4; the AS refcount (T1) used by T2's clone + `terminate`; `spawn_thread_in` (T2) built on T1's Slot; `futex_wake` (T4) called by T1/T2's clear_child_tid path (stubbed in T1, filled in T4); the mm lock (T3) wraps the mm ops threads (T2) exercise.
- **No placeholders:** each task has concrete interfaces, the load-bearing code (clone-thread frame, futex atomicity, refcount, mm lock), file:line anchors, fixtures, and exact assertions; implementers fill bodies from the ground-truth map.
- **Risk isolation:** the identity/refcount foundation (T1, no-op for existing behavior) and the mm lock (T3, reviewed hardest) are separated; each cornerstone is fully gated before the next; the capstone (T5) only passes if T1–T4 are all correct.
