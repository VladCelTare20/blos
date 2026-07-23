# Linux epoll/eventfd/timerfd + non-blocking I/O + timer wheel (Node Stage 2) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Dispatch opus for the delicate-concurrency tasks (1, 2, 3, 4, 7, 9, 11) and sonnet for the mechanical ones (5, 6, 8 scaffolding, 10, 12), per each task's **Model** line.

**Goal:** Give BlOS's Linux personality libuv's event-loop backend — a timer wheel, `epoll_create1`/`epoll_ctl`/`epoll_wait`, `eventfd2`, `timerfd_create`/`timerfd_settime`, honored `O_NONBLOCK`, a real `poll`/`ppoll`, and a real `nanosleep` — so a genuine epoll-driven concurrent-I/O program runs correctly and an idle `epoll_wait` truly sleeps (no busy-poll).

**Architecture:** Wakeup-based readiness (architecture B). A per-object `Readiness` predicate + waiter registry lets producers wake consumers; a shared `wait_on` primitive blocks a thread on a set of readiness objects and/or a timer-wheel deadline and is woken by any of them — this single primitive backs blocking pipe/socket/eventfd/timerfd reads, `poll`, and `epoll_wait`. A **timer wheel** (1 ms granularity = the scheduler quantum) backs `nanosleep`, timerfd, and all timeouts, and replaces futex's busy-poll timed-wait. A **unified `ingest(frame)` classifier** routes every inbound Ethernet frame to either a per-connection RX buffer (TCP data → readiness-woken) or the existing `RX_QUEUE` (control), called from all drain sites; a **background NIC-poller thread** drives it so sockets become readable with no thread spinning in `recv`.

**Tech Stack:** Rust `#![no_std]` + `alloc`, x86_64, `spin::Mutex`, existing BlOS scheduler (`block_current`/`unblock`/`current_handle`), LAPIC one-shot timer, e1000 (polled RX).

## Global Constraints

These bind EVERY task. A reviewer treats a violation as a Critical finding.

- **Lock-order DAG (acyclic, acquire downward only).** Existing: `QUEUES > mm > MEMORY`, `QUEUES > SCHED`, `mm > MEMORY`. NEW leaf locks introduced by this plan and their fixed positions:
  - `TIMERS` (timer wheel) — leaf; `TIMERS > SCHED` (service_expired collects under TIMERS, drops, then `unblock`). Never nested under mm/QUEUES.
  - `READY` (each per-object `Readiness`) — leaf; `READY > SCHED` (wake collects under the readiness lock, drops, then `unblock`). Multiple `Readiness` locks are NEVER held simultaneously.
  - `CONN_RX` (net RX registry) and each `ConnRx.buf` — net-layer leaves; their readiness wake is `READY > SCHED`. `CONN_RX`/`ConnRx.buf`/`Readiness` are acquired one at a time, never nested with each other, never with `NIC` held across a block.
  - `TIMERS` and `READY` are acquired **sequentially, never nested** (a `wait_on` registers on readiness objects and a timer entry with separate lock acquisitions).
- **Every lock section runs with interrupts off** (`x86_64::instructions::interrupts::without_interrupts`), and **no lock is ever held across `yield_now()` / `block_current()` / any blocking call.** Wake pattern is always: collect handles under the lock, drop the lock, then `unblock` each (the `futex_wake` shape — see Appendix B).
- **Lost-wakeup defense** (the futex discipline, Appendix B): a waiter enqueues itself and calls `block_current()` BEFORE its final readiness re-check; a producer makes-ready UNDER its lock BEFORE waking. `block_current()` may be taken while holding a single leaf lock (like `futex::arm` holds `QUEUES` across `block_current`), but a re-check-after-block that re-parks (`block_current` again on a spurious wake) must be done under the same leaf lock, mirroring `futex_wait`'s `None => block_current()` arm.
- **RELEASING invariant (Stage 1, don't regress):** `RELEASING[core]` is read AND written only under the per-core `SCHED` lock. No task in this plan touches `RELEASING` — use `block_current`/`unblock`/`current_handle` only.
- **A userspace CPU exception kills the process, never the kernel** (`on_user_fault` → `terminate_group`). Don't regress. New syscalls must not panic on bad user input — validate and return `-EINVAL`/`-EFAULT`/`-EBADF`.
- **All userspace memory access goes through the bounds-checked helpers** `crate::user::user_bytes(ptr,len)` (read), `crate::user::user_bytes_mut(ptr,len)` (write), `crate::user::write_user(ptr,&[u8])` (write struct), each of which enforces `[0x1000, USER_ADDR_END = 0x0000_8000_0000_0000)`. Never dereference a raw user pointer.
- **AS freed only from the last thread's own off-CPU reclaim** (Stage 1, don't regress). This plan spawns ONE new kernel thread (the NIC poller) that runs forever and never exits — it must be `tgid == 0` (kernel thread, `spawn`/`spawn_thread_balanced` path), never a user thread.
- **The gate is `just check`** (244 test cases green at branch base `0f2a61e`). Run it detached and PID-poll to a clean completion — the sandbox SIGTERMs long foreground gates (Appendix C). Test QEMU is `qemu64` (no AES-NI); irrelevant here but do not add AES-dependent code. `cat` is aliased to `bat` on this box — use the Write tool or `git commit -F <file>`, never a `cat > file <<EOF` heredoc.
- **Syscall numbers** (verified non-colliding with existing constants; add to `src/linux/mod.rs` alongside the `SYS_*` block at lines 25–112): `SYS_EPOLL_WAIT=232`, `SYS_EPOLL_CTL=233`, `SYS_PPOLL=271`, `SYS_EPOLL_PWAIT=281`, `SYS_TIMERFD_CREATE=283`, `SYS_TIMERFD_SETTIME=286`, `SYS_TIMERFD_GETTIME=287`, `SYS_EVENTFD2=290`, `SYS_EPOLL_CREATE1=291`. Already defined: `SYS_POLL=7`, `SYS_NANOSLEEP=35`, `SYS_FUTEX=202`, `SYS_CLOCK_GETTIME=228`.
- **errno:** add `pub(crate) const EBADF: i64 = 9;` to `src/linux/mod.rs` (currently only a private copy in vfs.rs). `EWOULDBLOCK == EAGAIN == 11` (already `pub(crate)` in mod.rs).

See **Appendix A** (verified signatures/file:line) and **Appendix B** (the futex template to mirror) before implementing any task.

---

## File Structure

- Create `src/linux/timer.rs` — the timer wheel (Task 1). Owner: deadline queue + `sleep_ns`/`sleep_until` + `service_expired` + `register`/`cancel` + `has_pending`.
- Create `src/linux/ready.rs` — `Readiness` type + `wait_on` primitive (Task 3). Owner: per-object readiness + multi-object/timeout blocking.
- Create `src/net/rx.rs` — `ConnRx` + `CONN_RX` registry + `ingest`/`ingest_available` (Task 7). Owner: per-connection RX buffering + frame classification.
- Modify `src/linux/mod.rs` — `mod timer; mod ready;` decls, new `SYS_*` constants, `EBADF`, dispatch arms, `sys_poll`/`sys_ppoll` real impl, `SYS_NANOSLEEP` real impl.
- Modify `src/linux/vfs.rs` — new `Obj` variants (`EventFd`, `TimerFd`, `Epoll`), `nonblock` on `FdEntry`, pipe retrofit, eventfd/timerfd/epoll read-write + syscall bodies, `obj_readiness`/`obj_ready` helpers, O_NONBLOCK plumbing.
- Modify `src/linux/futex.rs` — replace busy-poll timed-wait with timer-wheel park (Task 2).
- Modify `src/sched/thread.rs` — `on_timer_tick` hook (service wheel + keep-ticking) (Task 1).
- Modify `src/net/mod.rs`, `src/net/tcp.rs`, `src/net/socket.rs` — route drains through `ingest`, move TCP rcv path to `ConnRx`, spawn poller (Tasks 7–8).
- Create `userland/src/bin/epoll_echo.rs` (or the fixture layout `userland/build.sh` expects) + `tests/linux_epoll.rs` — capstone (Task 12).

---

# CORNERSTONE 1 — Timer wheel + real nanosleep

### Task 1: Timer wheel module + on_timer_tick hook + real nanosleep

**Model:** opus (delicate: tickless re-arm + lost-wakeup park).

**Files:**
- Create: `src/linux/timer.rs`
- Modify: `src/linux/mod.rs` (add `pub(crate) mod timer;`; replace `SYS_NANOSLEEP => 0` at ~line 337 with a real call)
- Modify: `src/sched/thread.rs` (`on_timer_tick`, ~line 1206)
- Test: `tests/linux_timer.rs` (new)

**Interfaces (Produces):**
```rust
// src/linux/timer.rs
pub(crate) enum TimerAction { Wake { handle: (u8, usize) } }   // extended in Task 6
pub(crate) fn now_tsc() -> u64;                                 // = crate::apic::rdtsc()
pub(crate) fn ns_to_tsc(ns: u64) -> u64;                        // via crate::apic::tsc_hz(), clamp if uncalibrated
pub(crate) fn register(deadline_tsc: u64, action: TimerAction) -> u64;  // returns TimerId
pub(crate) fn cancel(id: u64);                                  // remove by id if still pending (no-op if fired)
pub(crate) fn sleep_ns(ns: u64);                               // park current thread ~ns (>=1 tick), wheel-woken
pub(crate) fn service_expired();                               // pop deadline<=now, drop lock, run actions
pub(crate) fn has_pending() -> bool;                           // any timer queued
```
- Internals: `static TIMERS: Mutex<BTreeMap<u64 /*deadline_tsc*/, Vec<(u64 /*id*/, TimerAction)>>>`, `static NEXT_TIMER_ID: AtomicU64`. Duplicate deadlines share a `Vec`. `has_pending` = `!TIMERS.lock().is_empty()`.

**Design notes (must follow):**
- `sleep_ns` mirrors `futex_wait`'s untimed park (Appendix B), with the wheel as the sole waker:
  1. compute `deadline = now_tsc() + ns_to_tsc(ns).max(1 tick)`.
  2. Under `without_interrupts` + `TIMERS.lock()`: if `now_tsc() >= deadline` return immediately; else `let h = block_current();` (sets blocked under SCHED, nested `TIMERS > SCHED`) then push `(id, Wake{h})`. Record `id`.
  3. `crate::apic::timer_rearm();` (guarantee this core ticks at least once so the wheel is serviced).
  4. loop: `yield_now();` then under `without_interrupts` + `TIMERS.lock()`: if our `id` is no longer queued → **woken, return**; else `block_current()` again (re-park under the lock — a fire cannot slip in) and loop; before looping, `crate::apic::timer_rearm();`.
  - `service_expired()` removes our entry and `unblock`s us, which clears the queued state — so "still queued?" is the wake condition, exactly like futex `is_queued`.
- `service_expired()`: under `TIMERS.lock()`, drain every entry whose key `<= now_tsc()` into a local `Vec<TimerAction>` (remove the keys), drop the lock, then for each `Wake { handle }` call `crate::sched::thread::unblock(handle)`. Never hold `TIMERS` across `unblock`.
- `on_timer_tick` hook (edit the verbatim body in Appendix A §7): call `crate::linux::timer::service_expired();` as the FIRST statement. Then, in the path where the function would otherwise return WITHOUT re-arming (the tickless fall-through after `has_other_ready()` is false), add: `if crate::linux::timer::has_pending() { crate::apic::timer_rearm(); }`. Do not add a second `timer_rearm` on the `has_other_ready` path (it already re-arms). Net effect: a core with a pending timer keeps ticking at 1 kHz and services the wheel within 1 ms; a fully idle core with no timers stays tickless.
- `SYS_NANOSLEEP`: read the relative `struct timespec` (16 bytes: `tv_sec` u64 + `tv_nsec` u64) from `a0` via `crate::user::user_bytes(a0, 16)`; compute `ns = sec*1_000_000_000 + nsec` (saturating); call `timer::sleep_ns(ns)`; return `0`. NULL `a0` → `-EINVAL`. (Leave `a1` remaining-time writeback NULL-safe: if `a1 != 0`, write a zeroed 16-byte timespec.)

**Steps:**
- [ ] **Step 1 — failing test.** Create `tests/linux_timer.rs`: a static-musl fixture (or reuse an existing minimal fixture harness — see `tests/linux_net.rs` for the pattern) that calls `nanosleep({0, 50_000_000})` (50 ms) and prints a marker. Kernel harness records `crate::interrupts::TICKS` (or `apic::uptime`) before/after the guest runs the sleep and asserts the elapsed ticks are `>= ~45` and `<= ~200` (sleep actually elapsed, not a no-op that returns instantly, and not a hang). Also assert the guest is not busy-pegged: the test completes well within the tick budget. If writing a full guest fixture is heavy for step 1, first write a **kernel-internal** unit test `#[test_case]` that calls `timer::sleep_ns(50_000_000)` from a kernel thread and asserts `TICKS` advanced ~50 — put it in an existing kernel test module. Run: `just check` (or the targeted test). Expected: FAIL (nanosleep is a no-op / `timer` module absent).
- [ ] **Step 2 — implement `src/linux/timer.rs`** per the interfaces + design notes above. Add `pub(crate) mod timer;` to `src/linux/mod.rs`.
- [ ] **Step 3 — hook `on_timer_tick`** (service_expired first + keep-ticking-if-pending) and wire `SYS_NANOSLEEP`.
- [ ] **Step 4 — run the test**, iterate until it passes and the whole `just check` is green. Confirm no core is busy-pegged (the pthreads/futex tests still complete in their tick budgets).
- [ ] **Step 5 — commit** (`git commit -F` a message file; end with the Co-Authored-By trailer).

---

### Task 2: Replace futex busy-poll timed-wait with a timer-wheel park

**Model:** opus (concurrency; must not reintroduce lost wakeups).

**Files:**
- Modify: `src/linux/futex.rs` (the `deadline`/`Poll` busy-loop, Appendix A §13; `arm`; helpers)
- Test: existing `tests/*` futex/pthreads coverage + a new timed-wait assertion.

**Design:** Today a timed futex wait uses `current_handle()` (stays runnable) and busy-`yield_now()`s until `now_tsc() >= deadline`. Change it to PARK: the timed waiter uses `block_current()` (like the untimed path) AND registers a `timer::register(deadline, Wake{handle})`. It is then woken by EITHER `futex_wake` (dequeues it from `QUEUES` + `unblock`) OR the timer wheel (`unblock`). The re-check loop distinguishes:
- If dequeued from `QUEUES` → return `0` (real wake). Cancel the timer (`timer::cancel(id)`) to avoid a stale entry.
- If still queued AND `now_tsc() >= deadline` → dequeue self, return `-ETIMEDOUT`.
- Else (spurious) → re-`block_current()` under `QUEUES` and loop.

Because the waiter is now parked (not spinning), the timer wheel must be what re-runs it — so `arm` for the timed case must `block_current()` (not `current_handle()`) and register the timer while holding `QUEUES` is NOT required (the timer registration can follow, since the timer only ever `unblock`s — a benign extra wake that the loop re-checks). Keep the `QUEUES`-atomic enqueue for the futex-word side exactly as-is. Store the returned `TimerId` so the wake path can `cancel` it.

**Steps:**
- [ ] **Step 1 — failing test.** Add a guest (or kernel) test: a futex `WAIT` with a 40 ms timeout on a word that is never woken returns `-ETIMEDOUT` after ~40 ms, and (assert) the waiting core is not pegged (TICKS-based: other work progresses during the wait). Run: expected FAIL only if you first assert "not pegged" via a co-scheduled counter that must advance — the current busy-poll would starve it less on a multi-core box, so make the assertion robust (e.g. a second thread increments a counter to N while the first is in the timed wait; assert it reached N). Expected: the *new* park behavior needed for a clean assertion.
- [ ] **Step 2 — implement** the park+timer conversion in `futex.rs`. Preserve the `QUEUES > mm`/`QUEUES > SCHED` order and the compare-and-enqueue atomicity.
- [ ] **Step 3 — run** the full pthreads/futex suite (the Stage-1 capstone: 8 threads × 10000 futex-mutex increments = 80000) — must stay exactly green. Plus the new timed-wait test.
- [ ] **Step 4 — commit.**

---

# CORNERSTONE 2 — Readiness + waiter mechanism + pipe retrofit

### Task 3: `Readiness` type + `wait_on` primitive

**Model:** opus (the core concurrency primitive; the whole cornerstone stack rests on it).

**Files:**
- Create: `src/linux/ready.rs` (add `pub(crate) mod ready;` to `src/linux/mod.rs`)
- Test: exercised by Task 4 (pipe). Optionally a kernel `#[test_case]` with two kernel threads.

**Interfaces (Produces):**
```rust
// src/linux/ready.rs
pub(crate) struct Readiness { /* Mutex<Vec<(u8,usize)>> waiters */ }
impl Readiness {
    pub(crate) const fn new() -> Self;                  // usable in Arc::new at runtime
    pub(crate) fn wake(&self);                          // collect waiters under lock, drop, unblock each
}
/// Block the current thread until `ready()` returns true or `deadline` (TSC) passes.
/// Registers on every object in `objs` and (if Some) a timer-wheel deadline; woken by any.
/// Returns true if `ready()` became true, false if it timed out.
pub(crate) fn wait_on(objs: &[&Readiness], ready: &mut dyn FnMut() -> bool, deadline: Option<u64>) -> bool;
```

**Design (must mirror the futex discipline — Appendix B):**
- `wait_on`:
  1. `if ready() { return true; }` fast path (also check deadline-already-passed → return false).
  2. Register: for each `obj` in `objs`, under `without_interrupts` + `obj` lock, push `current_handle()`... — **NO.** Use `block_current()` once to get the handle+park, then register that handle everywhere. Concretely, to keep the lost-wakeup fence: (a) for each `obj`, lock/push a placeholder handle from `current_handle()`, unlock; (b) if `deadline`, `timer::register(deadline, Wake{handle})`; (c) under `without_interrupts` set the park with `block_current()` (returns the same handle — `current_handle()` and `block_current()` return the identical `(apic_id, slot)` for the running thread); (d) **re-check** `ready()`/deadline: if satisfied, cleanup (remove handle from all `objs`, `timer::cancel`) and return without yielding; (e) `yield_now()`.
  3. On resume: cleanup (remove our handle from every `obj` under its lock; `timer::cancel(id)`), then re-evaluate: `if ready() return true; if deadline passed return false; else` re-arm (re-register + re-park) and loop. Keep it a loop so spurious wakes re-block.
- **Handle identity:** `current_handle()` (no block) and `block_current()` (park) both return `(apic_id, current_slot)` for the calling thread — register the value from `current_handle()` on the objects, then `block_current()` to actually park; they match because a userspace/kernel thread never migrates while running (Appendix A §3). This lets you enqueue on the readiness objects BEFORE parking without a TOCTOU on the handle.
- `Readiness::wake`: `let hs = { let mut g = lock(); core::mem::take(&mut g.waiters) }; for h in hs { unblock(h); }` — collect + drop + unblock. Leaving the list empty is fine; the woken waiter re-registers if it re-blocks. (Because `wake` drains ALL waiters each time, a woken-but-still-not-ready waiter re-adds itself in `wait_on`'s loop.)
- Document the lock position (`READY` leaf, `READY > SCHED`, never held across `yield`/`block`, never nested with another `READY`/`TIMERS`/`mm`).

**Steps:**
- [ ] **Step 1 — failing test** deferred to Task 4 (pipe is the natural first consumer). For this task, add a kernel `#[test_case]` (if the harness supports spawning two kernel threads — see `spawn`/`spawn_thread_balanced`, Appendix A §9): thread A `wait_on([&r], || FLAG.load(), None)`; thread B sets `FLAG` then `r.wake()`; assert A returns `true` and (via a tick counter) A did NOT busy-spin (it was parked). Expected: FAIL (module absent).
- [ ] **Step 2 — implement** `ready.rs`.
- [ ] **Step 3 — run** the kernel test (or proceed to Task 4 which validates via pipe). `just check` green.
- [ ] **Step 4 — commit.**

---

### Task 4: Retrofit pipe read/write to `Readiness` (no more busy-yield)

**Model:** opus (rewrites the two verbatim busy-loops in Appendix A §6 without regressing EOF/EPIPE).

**Files:**
- Modify: `src/linux/vfs.rs` (`struct Pipe` ~94, `pipe_read` ~857, `pipe_write` ~888)
- Test: `tests/linux_pipe_wake.rs` (new) + existing pipe tests stay green.

**Design:**
- Add to `struct Pipe`: `rd: Readiness` (readers waiting for data/EOF), `wr: Readiness` (writers waiting for space/reader-gone). Keep the `buf: Mutex<VecDeque<u8>>` + reader/writer `AtomicUsize` counts.
- `pipe_read`: replace the busy-yield loop with: compute `readable = !buf.empty() || writers==0`; if not readable → `wait_on(&[&pipe.rd], || readable_now(), None)`; on wake drain bytes; **after draining, `pipe.wr.wake()`** (freed space). Preserve: `writers==0 && empty` → return `0` (EOF).
- `pipe_write`: replace the busy-yield loop with: if `readers==0` → return written-or-`-EPIPE`; if full → `wait_on(&[&pipe.wr], || space_now() || readers==0, None)`; write bytes; **after writing, `pipe.rd.wake()`**. Preserve partial-write and `-EPIPE` semantics.
- The readiness predicate closures capture `&pipe`; take the `buf` lock only to read length inside the closure (never hold `buf` across `wait_on`). Order: `buf` lock is a leaf taken briefly; `wait_on` acquires `READY` — never hold `buf` and `READY` simultaneously across a block.

**Steps:**
- [ ] **Step 1 — failing test.** `tests/linux_pipe_wake.rs`: a static-musl guest forks/threads a reader that blocks on an empty pipe and a writer that sleeps ~30 ms then writes; assert the reader receives the bytes AND (kernel-side) the reader was PARKED not spinning — assert a co-scheduled counter thread reached its target during the block, or assert total ticks are bounded. Run: expected FAIL if you assert "reader parked" (today it busy-yields). Also keep the existing pipe correctness (a `bsh` pipeline test, if present) green.
- [ ] **Step 2 — implement** the pipe retrofit.
- [ ] **Step 3 — run** new + existing pipe tests; `just check` green.
- [ ] **Step 4 — commit.**

---

# CORNERSTONE 3 — eventfd + timerfd

### Task 5: eventfd

**Model:** sonnet (mechanical once Readiness exists; clear counter semantics).

**Files:**
- Modify: `src/linux/vfs.rs` (new `Obj::EventFd(Arc<EventFd>)`, read/write dispatch, `sys_eventfd2`), `src/linux/mod.rs` (`SYS_EVENTFD2=290` const + dispatch arm)
- Test: `tests/linux_eventfd.rs` (new)

**Design:**
```rust
struct EventFd { count: Mutex<u64>, rd: Readiness, wr: Readiness, semaphore: bool }
```
- `eventfd2(initval: u32, flags)`: `EFD_SEMAPHORE=1`, `EFD_NONBLOCK=0o4000` (→ set FdEntry.nonblock in Task 10; accept+store here), `EFD_CLOEXEC=0o2000000`. Alloc an fd with `Obj::EventFd(Arc::new(...))`. Return fd.
- read (8 bytes required, else `-EINVAL`): if `count==0` → block on `rd` (or `-EAGAIN` if nonblock). If `semaphore`: return `1`, `count -= 1`. Else: return `count`, `count = 0`. After decrement, `wr.wake()` (now writable). Readable iff `count != 0`.
- write (8 bytes): add `v` saturating; reject `v == u64::MAX` (`-EINVAL`); if `count + v` would overflow `u64::MAX-1` → block on `wr` (or `-EAGAIN`). After add, `rd.wake()`. Writable iff `count < u64::MAX-1`.

**Steps:**
- [ ] **Step 1 — failing test** `tests/linux_eventfd.rs`: guest creates an eventfd; a writer thread sleeps then writes `1`; a reader blocks in `read` and unblocks with the value; also test semaphore mode (write 5, read returns 1 five times). Expected: FAIL.
- [ ] **Step 2 — implement.**
- [ ] **Step 3 — run**, `just check` green.
- [ ] **Step 4 — commit.**

---

### Task 6: timerfd

**Model:** opus (touches the timer wheel; periodic re-arm + Weak lifecycle).

**Files:**
- Modify: `src/linux/timer.rs` (extend `TimerAction`), `src/linux/vfs.rs` (`Obj::TimerFd`, read, syscalls), `src/linux/mod.rs` (consts + dispatch)
- Test: `tests/linux_timerfd.rs` (new)

**Design:**
- Extend `enum TimerAction { Wake { handle }, TimerfdFire { tf: Weak<TimerFd> } }`. In `service_expired`, a `TimerfdFire` action upgrades the `Weak`; if alive: increment `expiry`, `rd.wake()`, and if periodic (`interval != 0`) re-`register(now + interval, TimerfdFire{weak})`. If the `Weak` is dead (fd closed) → drop silently (self-cleaning; no explicit cancel needed on close, though close should `cancel(id)` best-effort).
```rust
struct TimerFd { st: Mutex<TfState>, rd: Readiness }
struct TfState { expiry: u64, interval_tsc: u64, armed_id: Option<u64> }
```
- `timerfd_create(clockid, flags)`: accept `TFD_NONBLOCK`/`TFD_CLOEXEC`; alloc fd.
- `timerfd_settime(fd, flags, new: *const itimerspec, old: *mut itimerspec)`: parse `itimerspec` = `{ it_interval: timespec, it_value: timespec }` (32 bytes). `it_value==0` disarms (cancel armed_id). Else `deadline = now + ns_to_tsc(value)`; `interval_tsc = ns_to_tsc(it_interval)`; `armed_id = register(deadline, TimerfdFire{Arc::downgrade(&tf)})`. `TFD_TIMER_ABSTIME=1` → treat value as absolute against `now_unix`-derived base (or, given `clock_gettime` ns=0, approximate relative — document the limitation). Write `old` if non-NULL.
- read (8 bytes): if `expiry==0` → block on `rd` (or `-EAGAIN`); else return `expiry`, reset `expiry=0`.
- `timerfd_gettime`: write current remaining + interval.

**Steps:**
- [ ] **Step 1 — failing test** `tests/linux_timerfd.rs`: one-shot 40 ms timerfd → `read` blocks then returns `1` after ~40 ms; periodic 20 ms → `read` three times returns ticks and elapsed ~60 ms; disarm via `settime(0)` makes a nonblocking read `-EAGAIN`. Expected: FAIL.
- [ ] **Step 2 — implement** (timer.rs enum + vfs.rs).
- [ ] **Step 3 — run**, `just check` green.
- [ ] **Step 4 — commit.**

---

# CORNERSTONE 4 — Background NIC poller + per-connection RX buffering

### Task 7: `ConnRx` registry + unified `ingest` + TcpConnection::recv → ConnRx

**Model:** opus (the biggest structural change; must keep all 9 net tests green).

**Files:**
- Create: `src/net/rx.rs`
- Modify: `src/net/mod.rs` (`receive`/`poll_reply`/`transmit` loopback route through `ingest`; add `mod rx;`), `src/net/tcp.rs` (`TcpConnection::recv`, `parse_segment`, move `rcv_nxt` handling), `src/net/socket.rs` (register/unregister `ConnRx` on connect/accept/close)
- Test: ALL existing net tests (`net`, `transport`, `tcp_server`, `linux_net`, `user_httpd`, `socket_life`, `user_net`, `netinstall`, `pkg`) stay green.

**Design (the coherent atomic change — read Appendix A §RX carefully):**
```rust
// src/net/rx.rs
struct ConnRx { buf: Mutex<VecDeque<u8>>, rd: Readiness, rcv_nxt: AtomicU32, fin: AtomicBool }
static CONN_RX: Mutex<BTreeMap<ConnKey, Arc<ConnRx>>>;  // ConnKey = (local_port, remote_ip, remote_port)
pub(crate) fn register(key, initial_rcv_nxt) -> Arc<ConnRx>;
pub(crate) fn unregister(key);
pub(crate) fn lookup(key) -> Option<Arc<ConnRx>>;
/// Classify ONE frame: TCP data for a registered ConnRx → append in-order, advance rcv_nxt, send ACK, wake rd;
/// everything else (ARP, ICMP, DHCP, DNS, TCP control/handshake, unknown tuple) → push to RX_QUEUE.
pub(crate) fn ingest(frame: Vec<u8>);
/// Drain the NIC ring under the NIC lock, calling ingest on each frame. Safe to call from many sites.
pub(crate) fn ingest_available();
```
- **`ingest` is the single classifier.** Move the in-order-accept + ACK-send + `rcv_nxt`-advance logic (currently inside `TcpConnection::recv`/`parse_segment`, tcp.rs) into `ingest` so it runs in poller context. A FIN sets `fin=true` + wakes. Segments that don't match a registered `ConnRx` (including handshake SYN/SYN-ACK/ACK and control ACKs) go to `RX_QUEUE` unchanged — so `poll_reply`-based paths (arp_resolve, ping, DHCP, DNS, connect/accept handshakes) keep working.
- **All drain sites route through `ingest`:** `poll_reply` (Appendix A) replaces its `while let Some(f)=receive(){push_rx(f)}` with `ingest_available()` (then scans `RX_QUEUE` as before). `transmit`'s loopback branch (`push_rx(frame)` when dest==own MAC) becomes `ingest(frame)`. Each frame is pulled from the ring exactly once (all under the `NIC` lock) and classified exactly once.
- **`TcpConnection::recv`** becomes: look up its `Arc<ConnRx>`; `ingest_available()` (make progress even with no poller yet — keeps this task independently testable); drain `buf`; if empty and `!fin` and blocking → `wait_on(&[&conn_rx.rd], || !buf.empty() || fin, Some(now + 1ms))` (the 1 ms fallback deadline re-polls `ingest_available` on each wake so correctness never depends on the poller — the poller in Task 8 just removes the latency). If empty and `fin` → return 0 (peer closed). Nonblocking + empty → `-EAGAIN` (Task 10).
- **Register `ConnRx`** in `net::socket::connect` and `accept` right when the tuple/`rcv_nxt` is known (before returning), `unregister` in `close`/`close_owned_by`. Preserve the take-socket-out-of-table `recv`/`send` discipline that `socket_life` depends on for reclaim (the `ConnRx` is a separate `Arc`, so the socket can still be removed from `SOCKETS` during I/O; `recv` reads the `ConnRx` `Arc` it captured).
- **TX (`snd_nxt`, send) stays in `TcpConnection`** — unchanged, caller-driven.

**Steps:**
- [ ] **Step 1 — failing test.** First add a focused kernel/guest test `tests/linux_socket_wake.rs` skeleton that will be completed in Task 8; for THIS task the gate is: **all existing net tests still pass** after the ingest rework. Write a small unit `#[test_case]` for `ingest` classification (feed a synthetic ARP frame → lands in `RX_QUEUE`; feed a synthetic in-order TCP data segment for a registered `ConnRx` → lands in its `buf` + `rd` woken). Run: expected FAIL (rx module absent).
- [ ] **Step 2 — implement** `rx.rs` + reroute drains + move recv to `ConnRx`. Keep `parse_segment`/eth/ip helpers reused (don't duplicate).
- [ ] **Step 3 — run the FULL net suite** (`net`, `transport`, `tcp_server`, `linux_net`, `user_httpd`, `socket_life`, `user_net`, `netinstall`, `pkg`). ALL must stay green. This is the highest-risk task — expect iteration. Verify loopback (`tcp_server`, `socket_life`) and cross-core busy-poll pairs (`linux_net`, `user_httpd`) specifically.
- [ ] **Step 4 — commit.**

---

### Task 8: Background NIC-poller thread

**Model:** sonnet (mechanical once `ingest_available` exists; but verify the kernel-thread lifecycle).

**Files:**
- Modify: `src/net/mod.rs` (spawn the poller at net init), possibly `src/main.rs`/`src/lib.rs` (ordering)
- Test: `tests/linux_socket_wake.rs` (complete it)

**Design:**
- Add `extern "C" fn nic_poller() -> !` that loops: `crate::net::rx::ingest_available();` then `crate::linux::timer::sleep_ns(1_000_000);` (1 ms). It must be a KERNEL thread (`tgid == 0`) — spawn via `crate::sched::runtime::spawn_thread_balanced(nic_poller)` (Appendix A §9) once, after the e1000 is initialized and SMP is up. Guard against double-spawn (a `static STARTED: AtomicBool`).
- Because RX is polled (no IRQ) and `sleep_ns(1ms)` keeps a core ticking (Task 1), the poller drains + wakes socket readiness every ~1 ms with the core sleeping between — no busy spin.

**Steps:**
- [ ] **Step 1 — failing test** `tests/linux_socket_wake.rs`: a kernel TCP peer (on an AP, like `linux_net`) connects to a guest server socket; the guest blocks in `read`/`wait_on` (NOT calling recv in a spin) while the poller delivers the bytes; assert the guest wakes with the data AND a co-scheduled counter advanced (guest was parked, poller did the work). Expected: FAIL without the poller (the guest's own `ingest_available` 1 ms fallback would still eventually deliver — so assert specifically that delivery latency is ~poller-driven and the guest thread is not the one polling; make the assertion the "reader parked while a *different* thread/core delivered" property).
- [ ] **Step 2 — implement** the poller + spawn wiring.
- [ ] **Step 3 — run**; `just check` green; net suite still green.
- [ ] **Step 4 — commit.**

---

# CORNERSTONE 5 — epoll

### Task 9: epoll_create1 / epoll_ctl / epoll_wait / epoll_pwait

**Model:** opus (multi-object wait + level-triggered ready computation + packed struct I/O).

**Files:**
- Modify: `src/linux/vfs.rs` (`Obj::Epoll(Arc<Epoll>)`, `obj_readiness`/`obj_ready` helpers, epoll bodies), `src/linux/mod.rs` (consts + dispatch)
- Test: `tests/linux_epoll_basic.rs` (new)

**Design:**
```rust
struct Epoll { interest: Mutex<BTreeMap<i32 /*fd*/, EpollItem>> }
struct EpollItem { events: u32, data: u64 }   // requested events (EPOLLIN=1, EPOLLOUT=4, ...) + opaque data
```
- Helpers on the fd table: `fn obj_readiness(obj: &Obj) -> Option<&Readiness>` (pipe.rd/eventfd.rd/timerfd.rd/socket ConnRx.rd; None for regular files = always-ready), and `fn obj_ready(obj: &Obj, want: u32) -> u32` returning the subset of `want` currently satisfied (EPOLLIN if readable, EPOLLOUT if writable; regular files/sockets-writable per predicate).
- `epoll_create1(flags)` → alloc `Obj::Epoll`.
- `epoll_ctl(epfd, op, fd, *event)`: `EPOLL_CTL_ADD=1`/`MOD=3`/`DEL=2`. Read the packed 12-byte `struct epoll_event { u32 events; u64 data; }` (data at offset 4, NO padding) via `user_bytes`. Update the interest map. `-EEXIST`/`-ENOENT`/`-EBADF` as Linux.
- `epoll_wait(epfd, *events, maxevents, timeout_ms)`:
  1. Snapshot the interest map. Compute the ready set by looking up each watched fd's current `Obj` in the fd table and calling `obj_ready`. (Level-triggered: recomputed every call.)
  2. If ready set non-empty OR `timeout_ms == 0` → write up to `maxevents` packed `epoll_event`s (events + stored data) via `user_bytes_mut`, return count.
  3. Else gather the `&Readiness` of every watched fd and `wait_on(objs, || any_ready(), deadline)` where `deadline = (timeout_ms<0) ? None : Some(now + ms)`. On wake, recompute; loop.
- `epoll_pwait(...sigmask...)` → identical, ignore the sigmask args (signals are Stage 4).
- **Careful:** `obj_readiness` must return references that live long enough for `wait_on` — hold the fd table lock only to clone the `Arc`s (pipe/eventfd/timerfd/socket are all `Arc<_>` inside `Obj`), collect owned `Arc`s into a `Vec`, drop the table lock, then borrow `&arc.rd` for `wait_on`. Never hold the `TABLES` lock across `wait_on`.

**Steps:**
- [ ] **Step 1 — failing test** `tests/linux_epoll_basic.rs`: guest creates an epoll, adds a pipe-read-end + an eventfd + a timerfd; `epoll_wait(timeout=-1)` blocks; a writer thread writes the eventfd → `epoll_wait` returns exactly that fd with EPOLLIN and the right `data`; a 30 ms timerfd later reports ready; `epoll_wait(timeout=0)` on nothing-ready returns 0. Expected: FAIL.
- [ ] **Step 2 — implement.**
- [ ] **Step 3 — run**, `just check` green.
- [ ] **Step 4 — commit.**

---

# CORNERSTONE 6 — O_NONBLOCK + real poll

### Task 10: O_NONBLOCK plumbing → EAGAIN

**Model:** sonnet (mechanical; touches many construction sites — Appendix A §2/§9/§10).

**Files:**
- Modify: `src/linux/vfs.rs` (`FdEntry` + every constructor + openat/pipe2/socket/fcntl + pipe/eventfd/socket read-write would-block paths)
- Test: `tests/linux_nonblock.rs` (new)

**Design:**
- Add `nonblock: bool` to `struct FdEntry` (Appendix A §2). Add `const O_NONBLOCK: u32 = 0o4000;`. Update EVERY `FdEntry` construction: `Table::new` (0/1/2 = false), `Table::alloc` (thread a flag; default false), `dup3`, `fcntl F_DUPFD`. Update `Table::alloc` signature to accept `nonblock` OR add a post-alloc setter — simplest: `alloc(obj, cloexec, nonblock)`.
- Set `nonblock` from: `openat` flags `& O_NONBLOCK`, `pipe2` flags, `socket` type `& SOCK_NONBLOCK`, `eventfd2`/`timerfd_create` flags, `fcntl(F_SETFL, arg & O_NONBLOCK)`. `fcntl(F_GETFL)` returns the stored flags (at least `O_NONBLOCK` when set; OR in `O_RDWR`=2 as a reasonable base).
- Would-block behavior: pipe read empty (writers>0), pipe write full, eventfd read 0 / write overflow, socket recv empty (`!fin`) → return `(-EAGAIN) as u64` when the fd is `nonblock`, instead of calling `wait_on`. Reads/writes must plumb the fd's `nonblock` down to the read/write helper (the dispatch already peeks the `Obj`; also peek `nonblock`).

**Steps:**
- [ ] **Step 1 — failing test** `tests/linux_nonblock.rs`: nonblocking read on an empty pipe → `-EAGAIN` (errno 11); nonblocking eventfd read when 0 → EAGAIN; after a write, the read succeeds. Expected: FAIL (currently blocks or ignores).
- [ ] **Step 2 — implement.**
- [ ] **Step 3 — run**, `just check` green.
- [ ] **Step 4 — commit.**

---

### Task 11: real poll / ppoll

**Model:** opus (multi-fd wait; user-array marshalling).

**Files:**
- Modify: `src/linux/mod.rs` (replace `SYS_POLL => 0` stub ~332; add `SYS_PPOLL=271`)
- Test: `tests/linux_poll.rs` (new)

**Design:**
- `poll(fds: *mut pollfd, nfds, timeout_ms)`: `struct pollfd { i32 fd; i16 events; i16 revents; }` (8 bytes each). Read the array via `user_bytes_mut` (writable — revents written back). For each: look up the fd's `Obj`, compute `revents` via `obj_ready` (mask against requested `events`; POLLIN=1, POLLOUT=4, POLLERR/POLLHUP as applicable; negative fd → revents 0). If any `revents != 0` OR `timeout_ms == 0` → write revents back, return the count. Else `wait_on` over the fds' readiness + `deadline`, recompute, loop. Write revents; return count (0 on timeout).
- `ppoll` → same with a `struct timespec` timeout + ignored sigmask.

**Steps:**
- [ ] **Step 1 — failing test** `tests/linux_poll.rs`: `poll` on a pipe read-end with POLLIN, timeout 100 ms, returns 1 with POLLIN after a writer writes ~20 ms in; `poll` with timeout 0 on nothing-ready returns 0. Expected: FAIL (stub returns 0 always).
- [ ] **Step 2 — implement.**
- [ ] **Step 3 — run**, `just check` green.
- [ ] **Step 4 — commit.**

---

# CORNERSTONE 7 — Capstone

### Task 12: epoll echo-server static-musl capstone + test harness

**Model:** sonnet (fixture + harness are mechanical; leans on all prior tasks).

**Files:**
- Create: the epoll-echo fixture under `userland/` (match the layout `userland/build.sh` already uses for `linux_net`'s fixture — Appendix A §net-tests references `tests/fixtures/linux_net`)
- Create: `tests/linux_epoll.rs`
- Modify: `userland/build.sh` (add the new fixture), the test registry/`justfile` if new tests need listing

**Design:**
- Fixture (`-static -no-pie` musl or the Rust `x86_64-unknown-linux-musl -C target-feature=+crt-static` path used by existing fixtures): an epoll echo server that:
  - creates a listening socket, sets it nonblocking, `epoll_ctl ADD` (EPOLLIN);
  - creates an `eventfd` (self-wakeup) and a periodic `timerfd` (~20 ms), adds both to the epoll;
  - loops `epoll_wait(timeout=-1)`: on the listener → `accept` (nonblocking), add client (EPOLLIN); on a client → read + echo back, on EOF close+DEL; on the timerfd → read it (drain) + bump a tick counter; on the eventfd → drain + (used to signal shutdown after N echoes);
  - writes a success marker (e.g. to `/tmp` or stdout the harness taps) once it has echoed the expected payloads across ≥2 concurrent connections and observed ≥1 timer tick, then exits 0.
- Harness `tests/linux_epoll.rs` (model on `tests/linux_net.rs`): run the fixture as the guest; a kernel-side driver on an AP opens ≥2 concurrent TCP connections (loopback), sends distinct payloads, asserts each is echoed back byte-exact; asserts the guest exits 0 within the tick budget; asserts the guest did NOT peg a core during idle waits (the idle `epoll_wait` slept — assert via a bounded-ticks / co-scheduled-counter check).

**Steps:**
- [ ] **Step 1 — failing test.** Build the fixture + write `tests/linux_epoll.rs`. Run: expected FAIL (fixture not built / behavior incomplete).
- [ ] **Step 2 — implement/iterate** the fixture until the harness passes.
- [ ] **Step 3 — run the FULL `just check`** — all prior 244 + the new Stage-2 tests green.
- [ ] **Step 4 — commit.**

---

## Final whole-branch review + merge

After Task 12: dispatch the final whole-branch code review (most-capable model) with a review package `scripts/review-package 0f2a61e HEAD` (base = spec commit; note the branch itself started at `104baae`, use `git merge-base feature/linux-userland HEAD`). Review lens = the Global Constraints above (lock-order DAG, lost-wakeup discipline, RELEASING/AS-free/terminate_group non-regression, no-lock-across-block, user-pointer bounds). Fix Critical/Important with ONE fix subagent carrying the full findings list. Then `superpowers:finishing-a-development-branch` → merge `feature/linux-epoll` into `feature/linux-userland` (`--no-ff`).

---

## Appendix A — Verified signatures (file:line, as of branch base `0f2a61e`)

**Scheduler (`src/sched/thread.rs`):**
- `pub fn block_current() -> (u8, usize)` @905 — sets `blocked=true` under SCHED lock, returns `(apic_id, slot)`; caller must `yield_now()` and re-check.
- `pub fn unblock((apic_id, slot): (u8, usize))` @933 — clears blocked; WAKE IPI if remote; `wake_one_idle()`. Idempotent/harmless on a non-blocked thread.
- `pub fn current_handle() -> (u8, usize)` @921 — same handle, no block. Threads never migrate while running, so the value is stable.
- `Slot` @255 (fields incl. `tid`, `tgid`, `fpu`, `blocked`, `cr3`, `fsbase`). Kernel thread ⇒ `tid==0, tgid==0, user==None, kstack_top==0`.
- `static SCHED: [Mutex<Option<Scheduler>>; MAX_APIC]` @335; `RELEASING` @112 (read+write under SCHED lock — DON'T touch).
- **§7 `on_timer_tick` @1206 (verbatim):**
  ```rust
  pub fn on_timer_tick() {
      if !PREEMPT_ENABLED.load(Ordering::Relaxed) { crate::apic::timer_rearm(); return; }
      if preempt_disabled() { crate::apic::timer_rearm(); return; }
      if has_other_ready() {
          crate::apic::timer_rearm();
          PREEMPTIONS[apic::local::id() as usize].fetch_add(1, Ordering::Relaxed);
          yield_now();
      }
  }
  ```
- **§9 Kernel-thread spawn:** `pub fn spawn(entry: extern "C" fn() -> !)` @974 (calling core); `pub fn spawn_on(apic_id: u8, entry: extern "C" fn() -> !)` @1039; wrapper `crate::sched::runtime::spawn_thread_balanced(entry: extern "C" fn() -> !)` @runtime.rs:179 (least-loaded core — USE THIS for the poller). Entry must diverge; a kernel thread ends via `exit()`. The poller never exits.
- `pub fn current_tid() -> u64` @827, `pub fn current_tgid() -> u64` @841.
- **§3** timer: `crate::apic::timer_rearm()` @apic/mod.rs:122 (arms one-shot to `now+PERIOD_TSC`); `crate::apic::rdtsc()` @apic/mod.rs:38 (pub(crate)); `crate::apic::tsc_hz() -> u64` @apic/mod.rs:44 (0 until calibrated — clamp). Timer is TICKLESS one-shot; `TICKS` counter @interrupts.rs bumped in `timer_interrupt_handler` @187 → `on_timer_tick`.

**Syscall dispatch (`src/linux/mod.rs`):**
- `pub(crate) fn dispatch(frame: &mut crate::user::TrapFrame)` @240; `pid = current_tgid()` @245; `nr = frame.rax` @246; args `rdi,rsi,rdx,r10,r8,r9` @247; `match nr { ... }` → `frame.rax = ret` @357. Each arm yields `u64`; error = `(-ERRNO) as u64`.
- Stubs to replace: `SYS_POLL => 0` @332; `SYS_NANOSLEEP => 0` @337. `sys_clock_gettime` @566 (real time via `crate::time::now_unix()`, ns hardcoded 0).
- errno `pub(crate) const` @118–128: `EPERM=1, ENOENT=2, ECHILD=10, EAGAIN=11, ENOEXEC=8, EFAULT=14, ENOMEM=12, ENOSYS=38, EINVAL=22, ENOTTY=25, ETIMEDOUT=110`. **Add `EBADF=9`.**
- `read_cstr(ptr) -> Option<String>` @362.

**User memory (`src/user.rs`):** `user_bytes(ptr,len)->Option<&'static [u8]>` @1237; `user_bytes_mut(ptr,len)->Option<&'static mut [u8]>` @1257; `write_user(vaddr,&[u8])->bool` @2336; `pub const USER_ADDR_END=0x0000_8000_0000_0000` @87. All bounds-check `[0x1000, USER_ADDR_END)`.

**VFS (`src/linux/vfs.rs`):**
- `enum Obj` @52 (Stdin/Stdout/Stderr/File/Dir/Null/Zero/Random/PipeRead(ReadEnd)/PipeWrite(WriteEnd)/Socket(SockState)). Add `EventFd(Arc<EventFd>)`, `TimerFd(Arc<TimerFd>)`, `Epoll(Arc<Epoll>)`.
- `struct FdEntry { obj: Obj, cloexec: bool }` @133 — **add `nonblock: bool`**; constructors at `Table::new` @146, `Table::alloc` @172, `dup3` @729, `fcntl F_DUPFD` @767.
- `static TABLES: Mutex<BTreeMap<u64,Table>>` @182; `with_table(pid,f)` @184 (spin + `without_interrupts`, auto-creates); `Table::alloc(obj,cloexec)->i32` @172 (lowest-free).
- `struct Pipe { buf: Mutex<VecDeque<u8>>, readers: AtomicUsize, writers: AtomicUsize }` @94; `PIPE_CAPACITY=64*1024` @101. `pipe_read` @857, `pipe_write` @888 (busy-yield loops — replace). `TTY_INBUF: Mutex<Vec<u8>>` @278; `console_read` @284 (blocks in `keyboard::read_line` — already efficient, leave).
- `enum SockState { New, Bound(u16), Listening(u16), Connected(usize) }` @82; `socket_read` @1051 → `crate::net::socket::recv(handle, SOCK_TIMEOUT_MS=5000)`.
- `fcntl` @746 (F_GETFL|F_SETFL => 0 @766 — replace). open flags @38 (no O_NONBLOCK — add `O_NONBLOCK=0o4000`). `SOCK_NONBLOCK=0o4000` @934. openat @329, pipe2 @833, socket @954 (all accept+ignore O_NONBLOCK/SOCK_NONBLOCK).

**Net (§RX):**
- `static RX_QUEUE: Mutex<VecDeque<Vec<u8>>>` @net/mod.rs:43; `push_rx` @58; `receive()->Option<Vec<u8>>` @109 (pulls one frame off the e1000 ring; sole ring-advancer); **`poll_reply` @288** (drains `receive()`→`push_rx` then scans RX_QUEUE with predicate + TSC deadline — reroute its drain through `ingest_available`); `rdtsc()` @279 pub(crate); `transmit` loopback `push_rx` @101 (→ `ingest`).
- `net::socket::recv(handle, timeout_ms)` @socket.rs:72 (removes Socket from table, does I/O, re-inserts — preserve for reclaim); `static SOCKETS: Mutex<BTreeMap<u64,Socket>>` @socket.rs:28; `struct Socket { owner, conn }` @23; `NEXT_HANDLE: AtomicU64` @30 (never reused); `close_owned_by(pid)` @89.
- `struct TcpConnection { remote_ip, remote_mac, remote_port, local_mac, local_port, snd_nxt, rcv_nxt }` @tcp.rs:116 (NO rx buffer); `recv` @225, `parse_segment` @69.
- e1000 IRQ masked (`IMC=0xFFFFFFFF` @e1000.rs:166), NO IDT entry — RX advances only via `receive()`. `E1000::receive` @259. `NIC: Mutex<Option<E1000>>` @net/mod.rs:36 (sole serializer of the ring).
- **Net tests to keep green:** `net`, `transport`, `tcp_server`, `linux_net`, `user_httpd`, `socket_life`, `user_net`, `netinstall`, `pkg` (see Appendix A source for what each asserts — loopback, cross-core busy-poll pairs on AP+BSP, ephemeral-port reclaim).

## Appendix B — The futex template (mirror this shape for `wait_on`/`sleep_ns`)

`futex::arm` (compare-and-enqueue atomic under the leaf lock, with `block_current` held under it):
```rust
without_interrupts(|| {
    let mut q = QUEUES.lock();
    // ... read/compare condition under the lock ...
    let handle = crate::sched::thread::block_current();   // park UNDER the lock — a waker cannot slip in
    q.entry(key).or_default().push(Waiter { handle, .. });
})
```
`futex_wait` loop (re-check after yield; re-park under the lock on spurious wake):
```rust
loop {
    crate::sched::thread::yield_now();
    let step = without_interrupts(|| {
        let mut q = QUEUES.lock();
        if !is_queued(&q, key, handle) { return Step::Woken; }   // a waker dequeued us
        crate::sched::thread::block_current();                    // re-park under the lock
        Step::Poll
    });
    if let Step::Woken = step { return 0; }
}
```
`futex_wake` (collect under the lock, DROP, then unblock):
```rust
let woken = without_interrupts(|| {
    let mut q = QUEUES.lock();
    /* collect matching handles, remove from queue */ Some(handles)
});
for h in &woken.unwrap_or_default() { crate::sched::thread::unblock(*h); }
```
Lock order (futex.rs:26): `QUEUES > mm > MEMORY`, `QUEUES > SCHED`. Your new locks slot in as `TIMERS > SCHED`, `READY > SCHED`, acquired IF=0, never across a block.

## Appendix C — Infra (this box)

- `just check` is the gate (244 cases at base). Run it DETACHED and PID-poll to a clean exit — the sandbox SIGTERMs long foreground gates. A QEMU screen-clear can overwrite scrollback; verify pass/fail via the harness exit code (`CHECK_EXIT=0`) and, if in doubt, re-run the single affected `tests/<name>.rs`.
- `cat` is aliased to `bat`; use the Write tool or `git commit -F <msgfile>`, never a `cat > file <<EOF` heredoc.
- Toolchain: nightly + `build-std` in `~/.cargo/bin`. Test QEMU is `qemu64` (no AES-NI).
