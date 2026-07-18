//! A tiny userspace shell for BlOS. It reads a command line, splits it into words, resolves the
//! first word to a program path (a bare name is looked up in `/bin`), then `spawn`s the program
//! with the full argument line and `wait`s for it — a real ring-3 program orchestrating other
//! ring-3 programs. Built-ins: `help`, `exit`.
#![no_std]
#![no_main]

use rt::{entry, print, println, read_line, spawn_args, wait};

fn main() {
    println!(
        "BlOS shell. Type a command (e.g. `echo hi`, `ls /bin`, `cat /etc/motd`); 'help', 'exit'."
    );
    let mut line = [0u8; 256];
    let mut path = [0u8; 320];
    loop {
        print!("$ ");
        let n = read_line(&mut line) as usize;
        let cmd = core::str::from_utf8(&line[..n]).unwrap_or("").trim();
        if cmd.is_empty() {
            continue;
        }
        if cmd == "exit" {
            println!("bye");
            return;
        }
        if cmd == "help" {
            println!("  run a program with arguments, e.g. `echo hi`, `ls /bin`, `cat <file>`");
            println!("  built-ins: help, exit");
            continue;
        }
        let name = cmd.split_ascii_whitespace().next().unwrap_or("");
        let plen = resolve(name, &mut path);
        let pstr = core::str::from_utf8(&path[..plen]).unwrap_or("");
        let pid = spawn_args(pstr, cmd);
        if pid == 0 {
            println!("sh: command not found: {name}");
            continue;
        }
        let code = wait(pid);
        if code != 0 {
            println!("[exit {code}]");
        }
    }
}

/// Resolve a command name into a program path: an absolute path is used as-is; a bare name is
/// looked up under `/bin`. Returns the number of bytes written to `out`.
fn resolve(name: &str, out: &mut [u8]) -> usize {
    let mut n = 0;
    let mut push = |c: u8| {
        if n < out.len() {
            out[n] = c;
            n += 1;
        }
    };
    if !name.starts_with('/') {
        for &c in b"/bin/" {
            push(c);
        }
    }
    for &c in name.as_bytes() {
        push(c);
    }
    n
}

entry!(main);
