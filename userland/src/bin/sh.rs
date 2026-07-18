//! A tiny userspace shell for BlOS. It reads a command line, resolves it to a program path
//! (a bare name is looked up in `/bin`), launches it with `spawn`, and `wait`s for it — a real
//! ring-3 program orchestrating other ring-3 programs. Built-ins: `help`, `exit`.
#![no_std]
#![no_main]

use rt::{entry, print, println, read_line, spawn, wait};

fn main() {
    println!("BlOS shell. Run a program by name (e.g. hello) or path; 'help', 'exit'.");
    let mut line = [0u8; 256];
    let mut path = [0u8; 320];
    loop {
        print!("$ ");
        let n = read_line(&mut line) as usize;
        let cmd = trim(&line[..n]);
        if cmd.is_empty() {
            continue;
        }
        if cmd == b"exit" {
            println!("bye");
            return;
        }
        if cmd == b"help" {
            println!("  run a program by name or path, e.g. `hello` or `/bin/hello`");
            println!("  built-ins: help, exit");
            continue;
        }
        let plen = resolve(cmd, &mut path);
        let pstr = core::str::from_utf8(&path[..plen]).unwrap_or("");
        let pid = spawn(pstr);
        if pid == 0 {
            println!(
                "sh: command not found: {}",
                core::str::from_utf8(cmd).unwrap_or("?")
            );
            continue;
        }
        let code = wait(pid);
        if code != 0 {
            println!("[exit {code}]");
        }
    }
}

/// Trim ASCII spaces from both ends.
fn trim(b: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = b.len();
    while start < end && b[start] == b' ' {
        start += 1;
    }
    while end > start && b[end - 1] == b' ' {
        end -= 1;
    }
    &b[start..end]
}

/// Resolve a command into a program path: an absolute path is used as-is; a bare name is looked
/// up under `/bin`. Returns the number of bytes written to `out`.
fn resolve(cmd: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0;
    let mut push = |c: u8| {
        if n < out.len() {
            out[n] = c;
            n += 1;
        }
    };
    if cmd.first() != Some(&b'/') {
        for &c in b"/bin/" {
            push(c);
        }
    }
    for &c in cmd {
        push(c);
    }
    n
}

entry!(main);
