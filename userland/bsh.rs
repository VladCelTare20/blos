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
const SYS_PIPE2: u64 = 293;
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
fn pipe() -> Option<(i64, i64)> {
    let mut fds = [0i32; 2];
    let r = unsafe { sc3(SYS_PIPE2, fds.as_mut_ptr() as u64, 0, 0) } as i64;
    if r < 0 {
        None
    } else {
        Some((fds[0] as i64, fds[1] as i64))
    }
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
/// Parse a line into a pipeline of commands (split on `|`). Empty on a blank/comment line.
fn parse(line: &str) -> Vec<Command> {
    let mut pipeline = Vec::new();
    let mut cur = Command::default();
    let mut it = tokenize(line).into_iter();
    while let Some(t) = it.next() {
        match t.as_str() {
            "|" => {
                if !cur.argv.is_empty() {
                    pipeline.push(std::mem::take(&mut cur));
                }
            }
            "<" => cur.stdin = it.next(),
            ">" => cur.stdout = it.next().map(|p| (p, false)),
            ">>" => cur.stdout = it.next().map(|p| (p, true)),
            _ => cur.argv.push(t),
        }
    }
    if !cur.argv.is_empty() {
        pipeline.push(cur);
    }
    pipeline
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
            // Split redirection / pipe operators even when glued to a word.
            '<' | '>' | '|' if !in_quote => {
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

/// Apply a command's own `<`/`>`/`>>` redirections in the (already forked) child, then never
/// return: `execve` the resolved program, or exit non-zero if that fails.
fn exec_child(cmd: &Command, path: &str, envp: &[String]) -> ! {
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
        let flags = 1 | 0o100 | if *append { 0o2000 } else { 0o1000 }; // O_WRONLY|O_CREAT|(APPEND|TRUNC)
        let fd = open(out, flags, 0o644);
        if fd < 0 {
            eprintln!("bsh: {out}: cannot open");
            child_exit(1);
        }
        dup2(fd, 1);
        close(fd);
    }
    execve(path, &cmd.argv, envp);
    eprintln!("bsh: {}: exec failed", cmd.argv[0]);
    child_exit(126);
}

/// Run a pipeline `c0 | c1 | ... | cn`: fork each stage, wiring each stage's stdout to the next
/// stage's stdin through a pipe. Returns the last stage's exit status.
fn run_pipeline(cmds: &[Command]) -> i32 {
    let envp: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
    let _ = io::stdout().flush();

    let mut pids: Vec<i64> = Vec::with_capacity(cmds.len());
    let mut prev_read: i64 = -1; // read end feeding the current stage's stdin

    for (i, cmd) in cmds.iter().enumerate() {
        let last = i == cmds.len() - 1;
        // A pipe to the next stage (unless this is the last stage).
        let (next_read, next_write) = if last {
            (-1, -1)
        } else {
            match pipe() {
                Some(p) => p,
                None => {
                    eprintln!("bsh: pipe failed");
                    return 1;
                }
            }
        };

        let path = resolve(&cmd.argv[0]);
        let pid = fork();
        if pid == 0 {
            // Child: wire stdin from the previous pipe, stdout to the next pipe.
            if prev_read >= 0 {
                dup2(prev_read, 0);
                close(prev_read);
            }
            if !last {
                close(next_read); // the read end belongs to the next stage
                dup2(next_write, 1);
                close(next_write);
            }
            match &path {
                Some(p) => exec_child(cmd, p, &envp),
                None => {
                    eprintln!("bsh: {}: command not found", cmd.argv[0]);
                    child_exit(127);
                }
            }
        }
        if pid < 0 {
            eprintln!("bsh: fork failed");
            return 1;
        }
        pids.push(pid);

        // Parent: close the ends it no longer needs, and carry the next read end forward.
        if prev_read >= 0 {
            close(prev_read);
        }
        if !last {
            close(next_write);
            prev_read = next_read;
        }
    }

    // Wait for every stage; the pipeline's status is the last stage's.
    let mut status = 0i32;
    let mut last_code = 0;
    for (i, &pid) in pids.iter().enumerate() {
        let mut s = 0i32;
        if wait4(pid, &mut s) >= 0 {
            status = s;
        }
        if i == pids.len() - 1 {
            last_code = (status >> 8) & 0xff;
        }
    }
    last_code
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
        let cmds = parse(&line);
        if cmds.is_empty() {
            continue;
        }
        // A lone builtin runs in-process (so `cd`/`export` affect the shell); a builtin inside a
        // pipeline would need a subshell, which we don't do — it just runs as an external there.
        if cmds.len() == 1 {
            if let Some(exit_code) = run_builtin(&cmds[0]) {
                if let Some(code) = exit_code {
                    std::process::exit(code);
                }
                continue;
            }
        }
        run_pipeline(&cmds);
    }
}
