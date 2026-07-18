//! Userspace programs, compiled from the `userland/` crate to static ELFs and embedded here by
//! the build script. [`install`] drops them into the filesystem so the shell (or a userspace
//! parent) can `exec`/`spawn` them by path.

/// The `hello` program: greets from ring 3 and reports its pid + core.
pub static HELLO: &[u8] = include_bytes!(env!("USERLAND_HELLO"));

/// Every embedded program as `(filesystem path, ELF bytes)`.
pub const PROGRAMS: &[(&str, &[u8])] = &[("/bin/hello", HELLO)];

/// Write every embedded program into the filesystem under `/bin`. Call once, after the
/// filesystem is up, so programs can be run by path.
pub fn install() {
    let _ = crate::fs::mkdir_all("/bin");
    for (path, bytes) in PROGRAMS {
        let _ = crate::fs::write(path, bytes);
    }
}
