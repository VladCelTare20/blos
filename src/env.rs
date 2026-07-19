//! Per-process **environment**: the working directory each process resolves relative paths
//! against. A child inherits its parent's cwd on spawn/fork; it is dropped on exit. Mirrors the
//! file-descriptor table's per-pid, interrupts-off locking discipline (the map is reached only
//! from syscalls, which run with interrupts masked).
//!
//! This is the seam where richer process state (environment variables, umask, …) will live.

use crate::fs;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use lazy_static::lazy_static;
use spin::Mutex;

lazy_static! {
    /// Each process's current working directory, by pid. A pid with no entry defaults to `/`.
    static ref CWD: Mutex<BTreeMap<u64, String>> = Mutex::new(BTreeMap::new());
}

/// Run `f` with the cwd map locked and interrupts off (see the module note).
fn with_cwd<R>(f: impl FnOnce(&mut BTreeMap<u64, String>) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut CWD.lock()))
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

/// Give child process `child` a copy of `parent`'s working directory. Called before the child
/// runs, so it starts where its parent was — the basis for `cd` in a shell affecting the programs
/// it launches.
pub fn inherit(parent: u64, child: u64) {
    let cwd = get_cwd(parent);
    with_cwd(|c| {
        c.insert(child, cwd);
    });
}

/// Drop process `pid`'s environment (called on exit).
pub fn exit_process(pid: u64) {
    with_cwd(|c| {
        c.remove(&pid);
    });
}
