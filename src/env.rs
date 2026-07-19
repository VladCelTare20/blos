//! Per-process **environment**: the working directory each process resolves relative paths
//! against. A child inherits its parent's cwd on spawn/fork; it is dropped on exit. Mirrors the
//! file-descriptor table's per-pid, interrupts-off locking discipline (the map is reached only
//! from syscalls, which run with interrupts masked).
//!
//! This is the seam where richer process state (environment variables, umask, …) will live.

use crate::fs;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use core::sync::atomic::{AtomicBool, Ordering};
use lazy_static::lazy_static;
use spin::Mutex;

lazy_static! {
    /// Each process's current working directory, by pid. A pid with no entry defaults to `/`.
    static ref CWD: Mutex<BTreeMap<u64, String>> = Mutex::new(BTreeMap::new());
    /// Each process's environment variables (name → value), by pid.
    static ref ENV: Mutex<BTreeMap<u64, BTreeMap<String, String>>> = Mutex::new(BTreeMap::new());
    /// Each process's user id, by pid. A pid with no entry is root (uid 0).
    static ref UID: Mutex<BTreeMap<u64, u32>> = Mutex::new(BTreeMap::new());
    /// Each process's **syscall allow-mask**, by pid: bit *n* set ⇒ syscall *n* is permitted. A pid
    /// with no entry is unfiltered (every syscall allowed). Installed irreversibly via `seccomp`,
    /// inherited by children — a sandbox a process voluntarily locks itself (and its descendants)
    /// into, and can only ever narrow. See [`set_filter`]/[`syscall_allowed`].
    static ref FILTER: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());
}

/// True once *any* process has installed a syscall filter. The syscall hot path checks this single
/// relaxed atomic and, while it is false (the overwhelmingly common case), skips the per-pid filter
/// lookup entirely — so filtering costs unfiltered workloads nothing but one load. It never resets:
/// a filter's guarantee must hold for the life of every process that inherited it.
static ANY_FILTER: AtomicBool = AtomicBool::new(false);

/// Run `f` with the syscall-filter map locked and interrupts off (see the module note).
fn with_filter<R>(f: impl FnOnce(&mut BTreeMap<u64, u64>) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut FILTER.lock()))
}

/// Whether *any* process anywhere has a syscall filter installed — the cheap gate the dispatcher
/// reads before doing per-process filter work.
pub fn any_filter() -> bool {
    ANY_FILTER.load(Ordering::Relaxed)
}

/// Whether process `pid` has already locked in a syscall filter (filters are one-way).
pub fn is_filtered(pid: u64) -> bool {
    with_filter(|m| m.contains_key(&pid))
}

/// Install an irreversible syscall allow-`mask` for `pid`. Bit *n* permits syscall *n*; `SYS_EXIT`
/// (bit 0) is forced on so a sandboxed process can always still terminate. Fails (returns false,
/// changing nothing) if a filter is already installed — a filter can only ever be *narrowed* by a
/// fresh child, never widened or replaced in place.
pub fn set_filter(pid: u64, mask: u64) -> bool {
    let installed = with_filter(|m| {
        if m.contains_key(&pid) {
            return false;
        }
        m.insert(pid, mask | 1); // bit 0 = SYS_EXIT, always permitted
        true
    });
    if installed {
        ANY_FILTER.store(true, Ordering::Relaxed);
    }
    installed
}

/// Whether process `pid` may invoke syscall number `nr`. An unfiltered process may call anything; a
/// filtered one may call only the syscalls whose bit is set (and `nr >= 64`, beyond the mask, is
/// always denied under a filter).
pub fn syscall_allowed(pid: u64, nr: u64) -> bool {
    with_filter(|m| match m.get(&pid) {
        None => true,
        Some(&mask) => nr < 64 && (mask >> nr) & 1 == 1,
    })
}

/// Run `f` with the uid map locked and interrupts off.
fn with_uid<R>(f: impl FnOnce(&mut BTreeMap<u64, u32>) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut UID.lock()))
}

/// Process `pid`'s user id (0 = root, the default).
pub fn get_uid(pid: u64) -> u32 {
    with_uid(|u| u.get(&pid).copied().unwrap_or(0))
}

/// Set process `pid`'s user id to `uid`. Only **root** (current uid 0) may change it (a `login`
/// program authenticates as root and then drops to the user's uid); a non-root process may only
/// re-assert its own uid. Returns whether it was allowed — so a program can never escalate.
pub fn set_uid(pid: u64, uid: u32) -> bool {
    let current = get_uid(pid);
    if current != 0 && uid != current {
        return false;
    }
    with_uid(|u| {
        u.insert(pid, uid);
    });
    true
}

/// Run `f` with the cwd map locked and interrupts off (see the module note).
fn with_cwd<R>(f: impl FnOnce(&mut BTreeMap<u64, String>) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut CWD.lock()))
}

/// Run `f` with the environment map locked and interrupts off.
fn with_env<R>(f: impl FnOnce(&mut BTreeMap<u64, BTreeMap<String, String>>) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut ENV.lock()))
}

/// The value of process `pid`'s environment variable `name`, if set.
pub fn get_var(pid: u64, name: &str) -> Option<String> {
    with_env(|e| e.get(&pid)?.get(name).cloned())
}

/// Set process `pid`'s environment variable `name` to `value` (creating the process's environment
/// on first use).
pub fn set_var(pid: u64, name: &str, value: &str) {
    with_env(|e| {
        e.entry(pid)
            .or_default()
            .insert(name.to_string(), value.to_string());
    });
}

/// Every environment variable of process `pid` as `NAME=value` lines, sorted by name.
pub fn env_lines(pid: u64) -> String {
    with_env(|e| {
        let mut out = String::new();
        if let Some(vars) = e.get(&pid) {
            for (k, v) in vars {
                out.push_str(k);
                out.push('=');
                out.push_str(v);
                out.push('\n');
            }
        }
        out
    })
}

/// Process `pid`'s current working directory (an absolute path; `/` if it has none set).
pub fn get_cwd(pid: u64) -> String {
    with_cwd(|c| c.get(&pid).cloned().unwrap_or_else(|| "/".to_string()))
}

/// Change process `pid`'s working directory to `path` (resolved against its current cwd). Returns
/// whether it succeeded — it fails, leaving the cwd unchanged, if the target is not a directory.
pub fn set_cwd(pid: u64, path: &str) -> bool {
    let abs = resolve(pid, path);
    // The target must be an existing directory (checked outside the cwd lock; different lock).
    if fs::stat(&abs).map(|m| m.kind == fs::FileKind::Dir) != Ok(true) {
        return false;
    }
    with_cwd(|c| {
        c.insert(pid, abs);
    });
    true
}

/// Resolve `path` against process `pid`'s cwd into a canonical absolute path (see
/// [`fs::normalize_path`]). Every path-taking syscall runs its argument through this, so a
/// program can use relative paths.
pub fn resolve(pid: u64, path: &str) -> String {
    fs::normalize_path(&get_cwd(pid), path)
}

/// Give child process `child` a copy of `parent`'s working directory *and* environment variables.
/// Called before the child runs, so it starts where its parent was with the same environment — the
/// basis for `cd`/`export` in a shell affecting the programs it launches.
pub fn inherit(parent: u64, child: u64) {
    let cwd = get_cwd(parent);
    with_cwd(|c| {
        c.insert(child, cwd);
    });
    with_env(|e| {
        if let Some(vars) = e.get(&parent).cloned() {
            e.insert(child, vars);
        }
    });
    let uid = get_uid(parent);
    with_uid(|u| {
        u.insert(child, uid);
    });
    // A child inherits its parent's syscall filter — a sandbox cannot be escaped by forking.
    with_filter(|m| {
        if let Some(&mask) = m.get(&parent) {
            m.insert(child, mask);
        }
    });
}

/// Drop process `pid`'s environment (cwd + variables + uid + syscall filter) — called on exit.
pub fn exit_process(pid: u64) {
    with_cwd(|c| {
        c.remove(&pid);
    });
    with_env(|e| {
        e.remove(&pid);
    });
    with_uid(|u| {
        u.remove(&pid);
    });
    with_filter(|m| {
        m.remove(&pid);
    });
}
