//! Userspace programs, compiled from the `userland/` crate to static ELFs and embedded here by
//! the build script. [`install`] drops them into the filesystem so the shell (or a userspace
//! parent) can `exec`/`spawn` them by path.

/// The `hello` program: greets from ring 3 and reports its pid + core.
pub static HELLO: &[u8] = include_bytes!(env!("USERLAND_HELLO"));
/// The `sh` program: a userspace shell that reads commands and launches programs.
pub static SH: &[u8] = include_bytes!(env!("USERLAND_SH"));
/// The `mkfile` program: writes a file through a syscall.
pub static MKFILE: &[u8] = include_bytes!(env!("USERLAND_MKFILE"));
/// The `echo` program: prints its arguments.
pub static ECHO: &[u8] = include_bytes!(env!("USERLAND_ECHO"));
/// The `cat` program: prints a file.
pub static CAT: &[u8] = include_bytes!(env!("USERLAND_CAT"));
/// The `ls` program: lists a directory.
pub static LS: &[u8] = include_bytes!(env!("USERLAND_LS"));
/// The `write` program: writes a word of text to a file.
pub static WRITE: &[u8] = include_bytes!(env!("USERLAND_WRITE"));
/// The `ping` program: ICMP-echoes a host.
pub static PING: &[u8] = include_bytes!(env!("USERLAND_PING"));
/// The `nslookup` program: resolves a hostname via DNS.
pub static NSLOOKUP: &[u8] = include_bytes!(env!("USERLAND_NSLOOKUP"));
/// The `fetch` program: a TCP/HTTP client.
pub static FETCH: &[u8] = include_bytes!(env!("USERLAND_FETCH"));
/// The `httpd` program: a userspace HTTP server.
pub static HTTPD: &[u8] = include_bytes!(env!("USERLAND_HTTPD"));
/// The `nettest` program: opens two connections and leaks them (socket-lifecycle test).
pub static NETTEST: &[u8] = include_bytes!(env!("USERLAND_NETTEST"));
/// Exercises the `syscall`/`sysret` fast path (see `tests/fast_syscall.rs`).
pub static SYSCT: &[u8] = include_bytes!(env!("USERLAND_SYSCT"));
/// Verifies SysV `argc`/`argv` on the stack (see `tests/argv.rs`).
pub static ARGVTEST: &[u8] = include_bytes!(env!("USERLAND_ARGVTEST"));
/// Exercises copy-on-write `fork` (see `tests/fork.rs`).
pub static FORKTEST: &[u8] = include_bytes!(env!("USERLAND_FORKTEST"));
/// Exercises the file-descriptor layer (see `tests/fd.rs`).
pub static FDTEST: &[u8] = include_bytes!(env!("USERLAND_FDTEST"));
/// Exercises pipes across `fork` (see `tests/pipe.rs`).
pub static PIPETEST: &[u8] = include_bytes!(env!("USERLAND_PIPETEST"));
/// Serves a file over TCP (the install-over-network server; see `tests/netinstall.rs`).
pub static SERVE: &[u8] = include_bytes!(env!("USERLAND_SERVE"));
/// Downloads a file over TCP (the install-over-network client).
pub static GET: &[u8] = include_bytes!(env!("USERLAND_GET"));
/// Flushes the persistent overlay to disk so this session's files survive a reboot.
pub static SYNC: &[u8] = include_bytes!(env!("USERLAND_SYNC"));
/// Serves a package repository over TCP (the `pkg` server; see `tests/pkg.rs`).
pub static REPOD: &[u8] = include_bytes!(env!("USERLAND_REPOD"));
/// The package manager: install/remove/list programs from a repository, with SHA-256 verification.
pub static PKG: &[u8] = include_bytes!(env!("USERLAND_PKG"));
/// Exercises the per-process working directory (see `tests/cwd.rs`).
pub static CWDTEST: &[u8] = include_bytes!(env!("USERLAND_CWDTEST"));
/// The `stat` program: prints a file's type, size, and mtime.
pub static STAT: &[u8] = include_bytes!(env!("USERLAND_STAT"));
/// The `mv` program: renames/moves a file.
pub static MV: &[u8] = include_bytes!(env!("USERLAND_MV"));
/// Exercises `stat`/`rename` (see `tests/fileops.rs`).
pub static FILEOPS: &[u8] = include_bytes!(env!("USERLAND_FILEOPS"));
/// The `env` program: prints the environment variables.
pub static ENV: &[u8] = include_bytes!(env!("USERLAND_ENV"));
/// Exercises environment variables (see `tests/env.rs`).
pub static ENVTEST: &[u8] = include_bytes!(env!("USERLAND_ENVTEST"));
/// The `wc` coreutil: count lines/words/bytes.
pub static WC: &[u8] = include_bytes!(env!("USERLAND_WC"));
/// The `grep` coreutil: print lines matching a substring.
pub static GREP: &[u8] = include_bytes!(env!("USERLAND_GREP"));
/// The `head` coreutil: print the first N lines.
pub static HEAD: &[u8] = include_bytes!(env!("USERLAND_HEAD"));
/// The `tail` coreutil: print the last N lines.
pub static TAIL: &[u8] = include_bytes!(env!("USERLAND_TAIL"));
/// The `sort` coreutil: sort lines.
pub static SORT: &[u8] = include_bytes!(env!("USERLAND_SORT"));
/// The `uniq` coreutil: collapse adjacent duplicate lines.
pub static UNIQ: &[u8] = include_bytes!(env!("USERLAND_UNIQ"));
/// The `cp` coreutil: copy a file.
pub static CP: &[u8] = include_bytes!(env!("USERLAND_CP"));
/// The `edit` program: a full-screen text editor.
pub static EDIT: &[u8] = include_bytes!(env!("USERLAND_EDIT"));
/// The `whoami` program: prints the current user's name.
pub static WHOAMI: &[u8] = include_bytes!(env!("USERLAND_WHOAMI"));
/// The `login` program: authenticates a user and starts their shell.
pub static LOGIN: &[u8] = include_bytes!(env!("USERLAND_LOGIN"));
/// The `init` program: the first user process; keeps the login prompt running.
pub static INIT: &[u8] = include_bytes!(env!("USERLAND_INIT"));
/// `/bin/fuzz` — a syscall fuzzer / kernel-robustness self-test.
pub static FUZZ: &[u8] = include_bytes!(env!("USERLAND_FUZZ"));
/// `/bin/sectest` — exercises the seccomp-style syscall filter.
pub static SECTEST: &[u8] = include_bytes!(env!("USERLAND_SECTEST"));
/// `/bin/aslrprobe` — reports its own randomized load address (for the ASLR test).
pub static ASLRPROBE: &[u8] = include_bytes!(env!("USERLAND_ASLRPROBE"));
/// `/bin/tlsutiltest` — exercises `rt`'s no-alloc HTTP/JSON helpers (see `tests/tlsutil.rs`).
pub static TLSUTILTEST: &[u8] = include_bytes!(env!("USERLAND_TLSUTILTEST"));
/// `/bin/claude` — a native Claude Messages API client over the kernel TLS stack (see
/// `tests/claude_no_key.rs`).
pub static CLAUDE: &[u8] = include_bytes!(env!("USERLAND_CLAUDE"));
/// `/bin/https` — a curl-lite HTTPS client over the kernel TLS stack.
pub static HTTPS: &[u8] = include_bytes!(env!("USERLAND_HTTPS"));

/// Every embedded program as `(filesystem path, ELF bytes)`.
pub const PROGRAMS: &[(&str, &[u8])] = &[
    ("/bin/hello", HELLO),
    ("/bin/sh", SH),
    ("/bin/mkfile", MKFILE),
    ("/bin/echo", ECHO),
    ("/bin/cat", CAT),
    ("/bin/ls", LS),
    ("/bin/write", WRITE),
    ("/bin/ping", PING),
    ("/bin/nslookup", NSLOOKUP),
    ("/bin/fetch", FETCH),
    ("/bin/httpd", HTTPD),
    ("/bin/nettest", NETTEST),
    ("/bin/sysct", SYSCT),
    ("/bin/argvtest", ARGVTEST),
    ("/bin/forktest", FORKTEST),
    ("/bin/fdtest", FDTEST),
    ("/bin/pipetest", PIPETEST),
    ("/bin/serve", SERVE),
    ("/bin/get", GET),
    ("/bin/sync", SYNC),
    ("/bin/repod", REPOD),
    ("/bin/pkg", PKG),
    ("/bin/cwdtest", CWDTEST),
    ("/bin/stat", STAT),
    ("/bin/mv", MV),
    ("/bin/fileops", FILEOPS),
    ("/bin/env", ENV),
    ("/bin/envtest", ENVTEST),
    ("/bin/wc", WC),
    ("/bin/grep", GREP),
    ("/bin/head", HEAD),
    ("/bin/tail", TAIL),
    ("/bin/sort", SORT),
    ("/bin/uniq", UNIQ),
    ("/bin/cp", CP),
    ("/bin/edit", EDIT),
    ("/bin/whoami", WHOAMI),
    ("/bin/login", LOGIN),
    ("/bin/init", INIT),
    ("/bin/fuzz", FUZZ),
    ("/bin/sectest", SECTEST),
    ("/bin/aslrprobe", ASLRPROBE),
    ("/bin/tlsutiltest", TLSUTILTEST),
    ("/bin/claude", CLAUDE),
    ("/bin/https", HTTPS),
];

/// Whether `path` names one of the kernel's baked-in programs. These form the immutable **base
/// image**: they are (re)written fresh from the kernel on every boot ([`install`]), so the
/// persistent overlay ([`crate::blockfs`]) deliberately excludes them — the disk stores only what
/// the user created or installed, and a kernel upgrade's newer binaries always win.
pub fn is_base(path: &str) -> bool {
    PROGRAMS.iter().any(|&(p, _)| p == path)
}

/// Write every embedded program into the filesystem under `/bin`. Call once, after the
/// filesystem is up, so programs can be run by path.
pub fn install() {
    let _ = crate::fs::mkdir_all("/bin");
    for (path, bytes) in PROGRAMS {
        let _ = crate::fs::write(path, bytes);
    }
}
