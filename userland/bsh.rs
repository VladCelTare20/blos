//! `bsh` — a small but real interactive shell for BlOS's Linux userland. It is an ordinary
//! static-PIE musl Linux program: a REPL that reads a command line from the terminal, applies
//! redirections, resolves the command against `PATH`, then `fork`s + `execve`s it and `wait`s —
//! exactly as it would on Linux. Builtins (`cd`, `pwd`, `exit`, `export`, `help`) run in-process.
//!
//! Process control uses raw syscalls (rather than `std::process::Command`, which wants an
//! exec-error pipe we don't provide yet), so the shell depends only on the kernel ABI.

use std::arch::asm;
use std::io::{self, Write};

// --- raw syscalls ---------------------------------------------------------------------------

#[inline]
unsafe fn sc0(n: u64) -> u64 {
    let r;
    asm!("syscall", inlateout("rax") n => r, lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}
#[inline]
unsafe fn sc1(n: u64, a: u64) -> u64 {
    let r;
    asm!("syscall", inlateout("rax") n => r, in("rdi") a,
         lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}
#[inline]
unsafe fn sc3(n: u64, a: u64, b: u64, c: u64) -> u64 {
    let r;
    asm!("syscall", inlateout("rax") n => r, in("rdi") a, in("rsi") b, in("rdx") c,
         lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}
#[inline]
unsafe fn sc4(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    let r;
    asm!("syscall", inlateout("rax") n => r, in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d,
         lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}

const SYS_OPENAT: u64 = 257;
const SYS_DUP3: u64 = 292;
const SYS_CLOSE: u64 = 3;
const SYS_FORK: u64 = 57;
const SYS_EXECVE: u64 = 59;
const SYS_WAIT4: u64 = 61;
const SYS_EXIT: u64 = 60;
const AT_FDCWD: u64 = -100i64 as u64;

fn fork() -> i64 {
    unsafe { sc0(SYS_FORK) as i64 }
}
fn wait4(pid: i64, status: &mut i32) -> i64 {
    unsafe { sc4(SYS_WAIT4, pid as u64, status as *mut i32 as u64, 0, 0) as i64 }
}
fn child_exit(code: i32) -> ! {
    unsafe { sc1(SYS_EXIT, code as u64) };
    loop {}
}
fn open(path: &str, flags: u64, mode: u64) -> i64 {
    let c = cstr(path);
    unsafe { sc4(SYS_OPENAT, AT_FDCWD, c.as_ptr() as u64, flags, mode) as i64 }
}
fn dup2(old: i64, new: i64) {
    unsafe { sc3(SYS_DUP3, old as u64, new as u64, 0) };
}
fn close(fd: i64) {
    unsafe { sc1(SYS_CLOSE, fd as u64) };
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() + 1);
    v.extend_from_slice(s.as_bytes());
    v.push(0);
    v
}

/// `execve` with argv/envp built from Rust strings. Only returns on failure.
fn execve(path: &str, argv: &[String], envp: &[String]) {
    let path_c = cstr(path);
    let argv_c: Vec<Vec<u8>> = argv.iter().map(|s| cstr(s)).collect();
    let envp_c: Vec<Vec<u8>> = envp.iter().map(|s| cstr(s)).collect();
    let mut argv_p: Vec<u64> = argv_c.iter().map(|c| c.as_ptr() as u64).collect();
    argv_p.push(0);
    let mut envp_p: Vec<u64> = envp_c.iter().map(|c| c.as_ptr() as u64).collect();
    envp_p.push(0);
    unsafe {
        sc3(
            SYS_EXECVE,
            path_c.as_ptr() as u64,
            argv_p.as_ptr() as u64,
            envp_p.as_ptr() as u64,
        )
    };
}

// --- parsing --------------------------------------------------------------------------------

#[derive(Default)]
struct Command {
    argv: Vec<String>,
    stdin: Option<String>,
    stdout: Option<(String, bool)>, // (path, append)
}

/// Tokenize a line, honoring simple double quotes, and split off `<`, `>`, `>>` redirections.
fn parse(line: &str) -> Option<Command> {
    let toks = tokenize(line);
    if toks.is_empty() {
        return None;
    }
    let mut cmd = Command::default();
    let mut it = toks.into_iter();
    while let Some(t) = it.next() {
        match t.as_str() {
            "<" => cmd.stdin = it.next(),
            ">" => cmd.stdout = it.next().map(|p| (p, false)),
            ">>" => cmd.stdout = it.next().map(|p| (p, true)),
            _ => cmd.argv.push(t),
        }
    }
    if cmd.argv.is_empty() {
        None
    } else {
        Some(cmd)
    }
}

fn tokenize(line: &str) -> Vec<String> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut has = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_quote = !in_quote;
                has = true;
            }
            c if c.is_whitespace() && !in_quote => {
                if has {
                    toks.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            // Split redirection operators even when glued to a word.
            '<' | '>' if !in_quote => {
                if has {
                    toks.push(std::mem::take(&mut cur));
                    has = false;
                }
                if c == '>' && chars.peek() == Some(&'>') {
                    chars.next();
                    toks.push(">>".to_string());
                } else {
                    toks.push(c.to_string());
                }
            }
            _ => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has {
        toks.push(cur);
    }
    toks
}

// --- execution ------------------------------------------------------------------------------

fn resolve(cmd: &str) -> Option<String> {
    if cmd.contains('/') {
        return Some(cmd.to_string());
    }
    let path = std::env::var("PATH").unwrap_or_else(|_| "/bin".to_string());
    for dir in path.split(':') {
        let candidate = format!("{}/{}", dir.trim_end_matches('/'), cmd);
        if std::path::Path::new(&candidate).exists() {
            return Some(candidate);
        }
    }
    None
}

fn run_external(cmd: &Command) -> i32 {
    let Some(path) = resolve(&cmd.argv[0]) else {
        eprintln!("bsh: {}: command not found", cmd.argv[0]);
        return 127;
    };
    let envp: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();

    let _ = io::stdout().flush();
    let pid = fork();
    if pid == 0 {
        // Child: apply redirections, then exec.
        if let Some(inp) = &cmd.stdin {
            let fd = open(inp, 0, 0); // O_RDONLY
            if fd < 0 {
                eprintln!("bsh: {inp}: cannot open");
                child_exit(1);
            }
            dup2(fd, 0);
            close(fd);
        }
        if let Some((out, append)) = &cmd.stdout {
            // O_WRONLY|O_CREAT | (O_APPEND or O_TRUNC)
            let flags = 1 | 0o100 | if *append { 0o2000 } else { 0o1000 };
            let fd = open(out, flags, 0o644);
            if fd < 0 {
                eprintln!("bsh: {out}: cannot open");
                child_exit(1);
            }
            dup2(fd, 1);
            close(fd);
        }
        execve(&path, &cmd.argv, &envp);
        eprintln!("bsh: {}: exec failed", cmd.argv[0]);
        child_exit(126);
    }
    if pid < 0 {
        eprintln!("bsh: fork failed");
        return 1;
    }
    let mut status = 0i32;
    let w = wait4(pid, &mut status);
    if w < 0 {
        return 1;
    }
    (status >> 8) & 0xff
}

/// Returns `Some(exit_code)` to terminate the shell, `None` to keep looping.
fn run_builtin(cmd: &Command) -> Option<Option<i32>> {
    match cmd.argv[0].as_str() {
        "exit" | "quit" => {
            let code = cmd.argv.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            Some(Some(code))
        }
        "cd" => {
            let dir = cmd.argv.get(1).map(|s| s.as_str()).unwrap_or("/");
            if std::env::set_current_dir(dir).is_err() {
                eprintln!("cd: {dir}: no such directory");
            }
            Some(None)
        }
        "pwd" => {
            if let Ok(p) = std::env::current_dir() {
                println!("{}", p.display());
            }
            Some(None)
        }
        "export" => {
            if let Some(kv) = cmd.argv.get(1) {
                if let Some((k, v)) = kv.split_once('=') {
                    std::env::set_var(k, v);
                }
            }
            Some(None)
        }
        "help" => {
            println!("bsh builtins: cd pwd export exit help");
            println!("everything else is looked up on PATH (default /bin) and run as a program");
            Some(None)
        }
        _ => None,
    }
}

fn prompt() {
    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "?".to_string());
    print!("blos:{cwd}$ ");
    let _ = io::stdout().flush();
}

fn main() {
    // A friendly banner so an interactive session is obviously alive.
    println!("BlOS shell (bsh). Type 'help' for builtins, 'exit' to quit.");
    let stdin = io::stdin();
    loop {
        prompt();
        let mut line = String::new();
        match stdin.read_line(&mut line) {
            Ok(0) => {
                println!();
                break;
            } // EOF
            Ok(_) => {}
            Err(_) => break,
        }
        let Some(cmd) = parse(&line) else { continue };
        if let Some(exit_code) = run_builtin(&cmd) {
            if let Some(code) = exit_code {
                std::process::exit(code);
            }
            continue;
        }
        run_external(&cmd);
    }
}
