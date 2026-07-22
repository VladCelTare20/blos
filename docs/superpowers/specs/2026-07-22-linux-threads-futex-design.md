# Linux Threads + Futex (Node Stage 1) — Design Spec

**Stage 1 of the Node path** (the program's north star: run the genuine Claude Code — a Node.js app — on BlOS, which is the only ToS-compliant way to use subscription auth). The Node path has six stages: **1 threads+futex** (this spec) → 2 epoll/eventfd → 3 mmap/mprotect+misc syscalls → 4 signals → 5 static-musl Node boots → 6 Claude Code runs.

**Date:** 2026-07-22
**Branch:** `feature/linux-threads` (off `feature/linux-userland` @ `6912fc3`)

---

## 1. Goal

Give BlOS's Linux personality **real shared-address-space threads** (`clone(CLONE_VM|CLONE_THREAD|…)`) and a **`futex`** syscall, so unmodified multi-threaded static-musl Linux binaries — and ultimately Node's libuv threadpool + V8 background threads — run correctly. Node's threading is built entirely on `pthread_create` (= thread-`clone` + `futex` for mutex/condvar/join), so this is the first hard prerequisite for Node.

**Success criterion:** a real multi-threaded static-musl program runs correctly on BlOS — N `pthread_create`d threads each mutate a **mutex-protected** shared counter and signal via a **condvar**, the main thread `pthread_join`s them all, and the final counter equals the expected sum. That single test exercises the entire chain: thread-clone, per-thread TLS, futex-backed mutex/condvar, `clear_child_tid` join wakeup, and last-thread address-space teardown.

## 2. Current state (verified — see the ground-truth map)

- `linux_clone` (`src/user.rs:429-442`) **refuses** any `CLONE_VM` or non-zero `child_stack` with `-ENOSYS`; otherwise it degrades to `linux_fork`.
- **No `futex`** anywhere (`grep futex` = 0 hits; syscall 202 falls through to `-ENOSYS`).
- `getpid == gettid == pid` (`src/linux/mod.rs:299`) — one scheduler pid is both the thread id and the thread-group id; no `tid`/`tgid` distinction exists.
- `set_tid_address` (`src/linux/mod.rs:288`) is a no-op stub (ignores `tidptr`, returns `pid`); no `clear_child_tid`.
- The scheduler **already** supports multiple `Slot`s (threads) with an arbitrary `Slot.cr3` and saves/restores each thread's `%fs` base across context switches (`src/sched/thread.rs:199,213,840-845`) — so running two threads under one address space needs **no scheduler change**. Fork's "returns-twice" full-`TrapFrame` resume machinery (`FORK_FRAMES`/`take_fork_frame`/`resume_fork`, `src/user.rs:322-346`) is the shape a thread-clone reuses.
- **Address-space lifetime is 1-cr3-per-1-pid with no refcount** (`AddressSpace`, `src/process.rs:311-314`; reclaim via `ORPHAN_PIDS`/`DEAD_CR3S`, `src/sched/thread.rs:262-268`). A shared address space would be freed when the *first* sharing thread exits.
- The memory layer is **documented as assuming a single-threaded process**: lock-free page-table walks from `Cr3::read()` (`with_active_mapper`, `memory.rs:186-187`; `user_range_mapped`/`cow_fault`, `process.rs:264-266`) and pid-keyed `BRK`/`MMAP_NEXT` (`linux/mod.rs:197-198`). Concurrent threads under one `cr3` break these assumptions.

## 3. Design

### 3.1 Thread identity — `tid` vs `tgid`
`Slot` (`src/sched/thread.rs:183-214`) gains a `tgid: u64` alongside its existing per-thread id (which becomes the `tid`). A normal process (or a `fork`/`spawn` child) has `tgid == tid`. A `CLONE_THREAD` child **copies its parent's `tgid`** but gets a fresh `tid` (from `NEXT_PID`). Dispatch: `getpid → tgid`, `gettid → tid` (`linux/mod.rs:299`).

**The identity split, made precise (correctness-critical):** the **scheduler's** per-Slot id stays the **`tid`** — everything scheduler-internal (blocking/unblocking, reclaim, `FORK_FRAMES`/`resume_fork` keying, Slot lookup) keys by `tid`, since those are per-thread. Every **Linux-personality** table that models "the process" — `LINUX_PIDS`, the fd table, env/cwd, `BRK`/`MMAP_NEXT`, `wait4`'s child bookkeeping — is **re-keyed by `tgid`**, so all threads of a group share one fd table, cwd, brk, etc. (matching Linux). Concretely: add `current_tid()` (the running Slot's own id, == today's `current_user_pid()`) and `current_tgid()` (its group), and audit **every** current `current_user_pid()` call site, switching the ones that mean "the process/thread-group" to `current_tgid()` and leaving the ones that mean "this thread" on `current_tid()`. For a single-threaded process the two are equal, so this refactor is a no-op there (the regression suite proves it).

### 3.2 `set_tid_address` + `CLONE_CHILD_CLEARTID`
`set_tid_address(tidptr)` records `tidptr` as the running thread's `clear_child_tid`. On thread exit, if set, the kernel writes `0` to `*clear_child_tid` (in user memory) and issues a `FUTEX_WAKE` on that address — this is exactly how musl's `pthread_join` wakes (it futex-waits on the child's tid word). `CLONE_CHILD_CLEARTID` (passed by musl) sets it at clone time; `CLONE_PARENT_SETTID`/`CLONE_CHILD_SETTID` write the new tid to `ptid`/`ctid` at creation.

### 3.3 Clone-as-thread (`linux_clone`)
For `flags & CLONE_VM != 0` (the pthread case — musl sends `0x3D0F00`):
- Build a **fork-shaped child `TrapFrame`** exactly as `linux_fork` does (`user.rs:408-409`: copy the parent frame, `rax = 0`), **except** set `child_frame.rsp = child_stack` (musl has pre-primed that stack with the entry fn + arg) and do **not** COW-clone the address space.
- Spawn a new Slot against the **parent's own `cr3`** (via an `add_user_thread`-shaped call that takes an existing cr3), with `tgid = parent.tgid`, a fresh `tid`, its own kernel stack/RSP0, and `fsbase = tls` (the `r8` arg, per `CLONE_SETTLS`) instead of inheriting the parent's.
- Stash the child frame via the existing `FORK_FRAMES`/`resume_fork` path keyed by the new `tid`, so `user_thread_entry` resumes it "returns-twice" style (child continues at the post-`clone` `rip` with `rax=0` on its own stack — musl's `__clone` asm then calls the thread body).
- Increment the address space's live-thread refcount (§3.5). Handle `SETTID`/`CLEARTID` (§3.2). Return the new `tid` to the parent.
- Non-`CLONE_VM` clones keep degrading to `linux_fork` (unchanged).

### 3.4 `futex` (`SYS_FUTEX = 202`)
A new syscall + a kernel wait-queue:
- **Key by physical address.** Translate `uaddr` (user vaddr) → (physical frame, offset) via the existing manual page-table walk (`cow_fault`-style, from `Cr3::read()` + `memory::phys_offset()`), so sibling `CLONE_VM` threads that map the same page block/wake on the same key regardless of vaddr aliasing. (`FUTEX_PRIVATE` is the common case and can use the same physical key.)
- **Wait-queue:** a global `Mutex<BTreeMap<PhysKey, Vec<Waiter>>>` where `Waiter` holds a parked thread handle (`block_current()`'s `(apic_id, slot)`) + its bitset. Follows the exact `wait_for`/`proc_set_exit` discipline (`user.rs:187-270`): compare-and-block **atomically under the queue lock** to avoid lost wakeups.
- **Operations:** `FUTEX_WAIT` (translate; under the lock, read `*uaddr` and if it `== val` enqueue + block, else return `-EAGAIN`; support the optional `timeout`), `FUTEX_WAKE(n)` (wake up to `n` waiters at the key), and the `FUTEX_PRIVATE_FLAG` + `FUTEX_WAIT_BITSET`/`FUTEX_WAKE_BITSET` variants musl uses (bitset filtering). Reading `*uaddr` goes through the validated user-pointer path (must not fault the kernel).
- **Requeue** (`FUTEX_CMP_REQUEUE`) is used by glibc condvars; musl's condvar uses `FUTEX_WAIT`/`WAKE` — implement `WAIT`/`WAKE`/bitset first (sufficient for musl); `REQUEUE` only if a target binary needs it (deferred, logged if hit).

### 3.5 Thread-group address-space lifetime (refcount)
`AddressSpace` (`src/process.rs:311`) gains a **live-thread refcount** shared across a thread group (an `Arc`-like count keyed by cr3, or a count stored per-tgid). Semantics: creating the group = 1; each `CLONE_THREAD` child `+1`; each thread's `terminate` `-1`; the address space's page tables are freed **only when the count hits 0** (the last thread out). The `ORPHAN_PIDS`/`DEAD_CR3S` reclaim path (`thread.rs:262-268`, `user::reap_dead`) is gated on this count so a sibling's exit never frees the shared space. `exit_group` (musl's `_exit`/`exit_group`) terminates **all** threads of the group (kills every Slot with the matching `tgid`).

### 3.6 Concurrency safety — the per-address-space `mm` lock (the delicate part)
Once two threads run concurrently under one `cr3` (possibly on different cores), BlOS's single-threaded memory assumptions become races. The fix mirrors Linux's `mmap_lock`: a **per-address-space `mm` lock** (keyed by tgid/cr3) held around every operation that reads or mutates that process's page tables or mm bookkeeping — `mmap`/`munmap`/`mprotect`/`brk`, the COW page-fault handler (`cow_fault`), and `user_range_mapped`/`copy_to_user` walks driven by syscalls. Discipline:
- The lock follows the **same interrupt rule** as the existing `SCHED`/`PROC_TABLE` locks (taken with interrupts masked where a timer preemption mid-critical-section could self-deadlock — see the project's documented lock invariants), and is **never held across a blocking wait** (a thread that must block — e.g. a futex or a fault needing a frame — releases first).
- `BRK`/`MMAP_NEXT` (`linux/mod.rs:197-198`) are re-keyed by `tgid` and mutated only under the mm lock.
- `cow_fault` in the page-fault handler takes the faulting thread's mm lock before walking/mutating its tables (a concurrent sibling fault on another core serializes rather than corrupting).
This is the highest-risk change; it is its own cornerstone with the heaviest review + concurrency stress tests.

## 4. Testing strategy
Every cornerstone ends with the **full `just check` green** (kernel fmt + clippy -D + the in-QEMU suite). Test fixtures are **static-musl Linux binaries** built with the existing toolchain (`rustc --target x86_64-unknown-linux-musl -C target-feature=+crt-static`, or C via a musl toolchain if needed for raw `clone`/`pthread`), added under `tests/fixtures/` like the existing `linux_*` fixtures, and run through `Process::load_linux` + the tap. Specific gates:
- **tid/tgid + refcount:** existing Linux tests (`linux_hello`, `linux_shell`, …) still pass (no regression); `getpid`/`gettid` return correctly for a single-threaded process (both = tgid = tid).
- **clone-thread:** a minimal 2-thread program (raw `clone` or a controlled pthreads pair, no heavy mmap concurrency) — both threads run, observe shared memory writes, and exit; the last thread out frees the address space (a reclaim/leak assertion over repeated spawns, like `reclaim`).
- **mm-safety:** a program that spawns several threads which concurrently `mmap`/touch/`brk` (and, via `user_smp`-style placement, on **different cores**) without corruption; repeated to catch races.
- **futex:** a futex ping-pong (thread A `FUTEX_WAIT`, thread B writes + `FUTEX_WAKE`); a timeout path.
- **capstone (the proof):** the real multi-threaded static-musl program (mutex + condvar + `pthread_join`, correct sum) runs green.

## 5. Risks & mitigations
| Risk | Mitigation |
|---|---|
| A shared address space freed under a live sibling | Per-AS live-thread refcount (§3.5); reclaim gated on count==0; sibling-exit reclaim test |
| Concurrent threads race the single-threaded mm layer | Per-AS `mm` lock (§3.6, Linux `mmap_lock` model); concurrency stress test on multiple cores |
| Lock held across a blocking wait → deadlock | mm/futex locks released before any block; follow the documented `SCHED`/`PROC_TABLE` interrupt discipline |
| Lost futex wakeup (wake between compare and block) | Compare-and-enqueue atomically under the queue lock (the proven `wait_for`/`proc_set_exit` pattern) |
| Thread-clone trap-frame wrong → child crashes | Reuse fork's exact "returns-twice" `resume_fork` machinery; only `rsp`/`cr3`/`fsbase` differ; minimal-2-thread test first |
| Re-keying pid→tgid misses a table → cross-thread state corruption | Enumerate every pid-keyed table (fd/env/cwd/brk/mmap/LINUX_PIDS/wait4) in the plan; regression suite |
| Destabilizing the whole working OS | Strict cornerstone sequence, full `just check` green + commit each; the mm-lock cornerstone reviewed hardest |

## 6. Out of scope (this stage / deferred)
- `epoll`/`eventfd`/`timerfd`/non-blocking I/O (Node Stage 2).
- `mmap` `MAP_FIXED`/real `mprotect`/`PROT_EXEC`, `madvise`/`mremap`/etc. (Node Stage 3) — Stage 1 only adds the **mm lock** for thread-safety, not new mmap features.
- Full signal delivery (Node Stage 4).
- `FUTEX_CMP_REQUEUE`, PI-futexes, robust-list processing beyond `set_robust_list` stub (add only if a target binary needs them).
- Real Node / Claude Code (Stages 5-6).

## 7. Cornerstone sequence (implementation outline)
1. **tid/tgid model + AS refcount** — `Slot.tgid`; `getpid→tgid`/`gettid→tid`; re-key process tables by tgid; `AddressSpace` live-thread refcount + reclaim gating; real `set_tid_address` (record clear_child_tid). Single-threaded still; no regression.
2. **Clone-as-thread** — `linux_clone` `CLONE_VM|CLONE_THREAD` path (fork-shaped frame, `rsp=child_stack`, shared cr3, `fsbase=tls`, tgid copy, SETTID/CLEARTID); minimal 2-thread proof + last-thread-frees-AS.
3. **mm concurrency lock** — per-AS `mm` lock around mmap/brk/mprotect/cow_fault/user-range walks; tgid-keyed brk/mmap; multi-core concurrency stress test.
4. **futex** — `SYS_FUTEX` wait-queue (phys-keyed), WAIT/WAKE/PRIVATE/bitset + timeout; ping-pong + timeout tests.
5. **Real-pthreads capstone** — a static-musl mutex+condvar+join program runs correctly (the stage's proof).

Each cornerstone: implement → full `just check` green → task review → commit. Built subagent-driven, the mm-lock cornerstone reviewed hardest.
