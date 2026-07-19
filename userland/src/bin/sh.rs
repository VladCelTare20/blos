//! A userspace shell for BlOS with **pipelines and redirection**. It reads a command line (or runs
//! one passed with `-c`), splits it into `|`-separated stages, wires up a pipe between neighbours
//! and `< > >>` redirections at the ends, spawns every stage concurrently, and waits — a ring-3
//! program orchestrating other ring-3 programs over the file-descriptor layer. Built-ins:
//! `help`, `exit`.
#![no_std]
#![no_main]

use rt::{
    args, chdir, close, dup, dup2, entry, getcwd, open, pipe, print, println, read_line, setenv,
    spawn_args, wait, O_APPEND, O_CREATE, O_READ, O_TRUNC, O_WRITE,
};

const MAX_STAGES: usize = 8;

fn main() -> u64 {
    let mut it = args();
    it.next(); // argv[0]
    if it.next() == Some("-c") {
        // `sh -c <words...>`: run one command line (the rest of argv, rejoined) and exit with it.
        let mut buf = [0u8; 512];
        let n = join(it, &mut buf);
        return run_pipeline(core::str::from_utf8(&buf[..n]).unwrap_or(""));
    }

    println!(
        "BlOS shell — try `ls /bin | cat`, `echo hi > /tmp/f`, `cat < /tmp/f`. 'help', 'exit'."
    );
    let mut line = [0u8; 512];
    loop {
        print!("$ ");
        let n = read_line(&mut line) as usize;
        let cmd = core::str::from_utf8(&line[..n]).unwrap_or("").trim();
        if cmd.is_empty() {
            continue;
        }
        if cmd == "exit" {
            println!("bye");
            return 0;
        }
        if cmd == "help" {
            println!("  pipelines: cmd1 | cmd2 | ...    redirection: > file, >> file, < file");
            println!("  built-ins: cd [dir], pwd, export NAME=value, help, exit");
            continue;
        }
        // `cd` and `pwd` are built-ins: they must run in the shell itself, since they change (or
        // report) *its* working directory — which the programs it launches then inherit.
        if cmd == "pwd" {
            let mut buf = [0u8; 320];
            let n = getcwd(&mut buf);
            println!("{}", core::str::from_utf8(&buf[..n]).unwrap_or("/"));
            continue;
        }
        if cmd == "cd" || cmd.starts_with("cd ") {
            let target = cmd[2..].trim();
            let target = if target.is_empty() { "/" } else { target };
            if !chdir(target) {
                println!("cd: {target}: no such directory");
            }
            continue;
        }
        // `export NAME=value` sets an environment variable in the shell → inherited by children.
        if let Some(kv) = cmd.strip_prefix("export ") {
            match kv.trim().split_once('=') {
                Some((name, value)) => setenv(name.trim(), value.trim()),
                None => println!("usage: export NAME=value"),
            }
            continue;
        }
        let code = run_pipeline(cmd);
        if code != 0 {
            println!("[exit {code}]");
        }
    }
}

/// Run a pipeline `a | b | c` with `< > >>` redirections. Returns the last stage's exit code.
fn run_pipeline(cmd: &str) -> u64 {
    // Split into `|`-separated stages.
    let mut stages = [""; MAX_STAGES];
    let mut ns = 0;
    for part in cmd.split('|') {
        if ns < MAX_STAGES {
            stages[ns] = part.trim();
            ns += 1;
        }
    }
    if ns == 0 || stages[0].is_empty() {
        return 0;
    }

    let mut pids = [0u64; MAX_STAGES];
    let mut prev_read: Option<u64> = None; // read end of the pipe from the previous stage

    for i in 0..ns {
        // Parse this stage: its command words (built into argbuf) + redirection targets.
        let mut argbuf = [0u8; 256];
        let mut alen = 0;
        let mut stdin_file: Option<&str> = None;
        let mut stdout_file: Option<&str> = None;
        let mut append = false;
        let mut pending = 0u8; // 0 = none; b'<' / b'>' / b'A' (append) = next word is that target
        for w in stages[i].split_ascii_whitespace() {
            if pending != 0 {
                match pending {
                    b'<' => stdin_file = Some(w),
                    b'>' => {
                        stdout_file = Some(w);
                        append = false;
                    }
                    _ => {
                        stdout_file = Some(w);
                        append = true;
                    }
                }
                pending = 0;
            } else {
                match w {
                    "<" => pending = b'<',
                    ">" => pending = b'>',
                    ">>" => pending = b'A',
                    _ => {
                        if alen > 0 {
                            push(&mut argbuf, &mut alen, b' ');
                        }
                        for &b in w.as_bytes() {
                            push(&mut argbuf, &mut alen, b);
                        }
                    }
                }
            }
        }
        let argline = core::str::from_utf8(&argbuf[..alen]).unwrap_or("");
        let name = argline.split_ascii_whitespace().next().unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let mut pathbuf = [0u8; 320];
        let path = resolve(name, &mut pathbuf);

        // A pipe to the next stage, if there is one.
        let next_pipe = if i + 1 < ns { pipe() } else { None };

        // Save our stdio, install this stage's fds, spawn (the child inherits them), then restore.
        let saved_in = dup(0);
        let saved_out = dup(1);

        if let Some(pr) = prev_read.take() {
            dup2(pr, 0);
            close(pr); // stdin = the previous pipe's read end
        } else if let Some(f) = stdin_file {
            if let Some(fd) = open(f, O_READ) {
                dup2(fd, 0);
                close(fd);
            }
        }
        if let Some((_, pw)) = next_pipe {
            dup2(pw, 1);
            close(pw); // stdout = this pipe's write end
        } else if let Some(f) = stdout_file {
            let flags = O_WRITE | O_CREATE | if append { O_APPEND } else { O_TRUNC };
            if let Some(fd) = open(f, flags) {
                dup2(fd, 1);
                close(fd);
            }
        }

        pids[i] = spawn_args(path, argline);
        if pids[i] == 0 {
            println!("sh: command not found: {name}");
        }

        // Restore our own stdio; the child kept its inherited copy.
        if let Some(s) = saved_in {
            dup2(s, 0);
            close(s);
        }
        if let Some(s) = saved_out {
            dup2(s, 1);
            close(s);
        }

        prev_read = next_pipe.map(|(pr, _)| pr);
    }

    // Wait for every stage; the pipeline's status is the last stage's.
    let mut code = 0;
    for (i, &pid) in pids.iter().take(ns).enumerate() {
        if pid != 0 {
            let c = wait(pid);
            if i == ns - 1 {
                code = c;
            }
        }
    }
    code
}

/// Join whitespace-separated words back into `buf` with single spaces; returns the length.
fn join<'a>(words: impl Iterator<Item = &'a str>, buf: &mut [u8]) -> usize {
    let mut len = 0;
    for (i, w) in words.enumerate() {
        if i > 0 {
            push(buf, &mut len, b' ');
        }
        for &b in w.as_bytes() {
            push(buf, &mut len, b);
        }
    }
    len
}

/// Resolve a command name to a program path (a bare name is looked up under `/bin`).
fn resolve<'a>(name: &str, out: &'a mut [u8]) -> &'a str {
    let mut n = 0;
    if !name.starts_with('/') {
        for &c in b"/bin/" {
            push(out, &mut n, c);
        }
    }
    for &c in name.as_bytes() {
        push(out, &mut n, c);
    }
    core::str::from_utf8(&out[..n]).unwrap_or("")
}

fn push(buf: &mut [u8], len: &mut usize, b: u8) {
    if *len < buf.len() {
        buf[*len] = b;
        *len += 1;
    }
}

entry!(main);
