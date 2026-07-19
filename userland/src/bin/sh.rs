//! A userspace shell for BlOS with **pipelines, redirection, and interactive line editing**. It
//! reads a command line (or runs one passed with `-c`), splits it into `|`-separated stages, wires
//! up a pipe between neighbours and `< > >>` redirections at the ends, spawns every stage
//! concurrently, and waits — a ring-3 program orchestrating other ring-3 programs over the
//! file-descriptor layer. Interactively it reads raw keys ([`rt::read_key`]) to give a real line
//! editor: left/right/Home/End cursor movement, insert/Backspace/Delete, Up/Down command history,
//! and Tab completion of commands and paths. Built-ins: `cd`, `pwd`, `export`, `help`, `exit`.
#![no_std]
#![no_main]

use rt::{
    args, chdir, close, dup, dup2, entry, getcwd, list_dir, open, pipe, print, println, read_key,
    setenv, spawn_args, wait, KEY_DELETE, KEY_DOWN, KEY_END, KEY_HOME, KEY_LEFT, KEY_RIGHT, KEY_UP,
    O_APPEND, O_CREATE, O_READ, O_TRUNC, O_WRITE,
};

const MAX_STAGES: usize = 8;
/// Maximum length of a single command line.
const LINE_CAP: usize = 512;

fn main() -> u64 {
    let mut it = args();
    it.next(); // argv[0]
    if it.next() == Some("-c") {
        // `sh -c <words...>`: run one command line (the rest of argv, rejoined) and exit with it.
        let mut buf = [0u8; 512];
        let n = join(it, &mut buf);
        return run_pipeline(core::str::from_utf8(&buf[..n]).unwrap_or(""));
    }

    println!("BlOS shell — Tab completes, Up/Down recalls history. 'help', 'exit'.");
    let mut hist = History::new();
    let mut line = [0u8; LINE_CAP];
    loop {
        print("$ ");
        let n = read_line_edited(&mut line, &hist);
        let cmd = core::str::from_utf8(&line[..n]).unwrap_or("").trim();
        if cmd.is_empty() {
            continue;
        }
        hist.push(cmd);
        if cmd == "exit" {
            println!("bye");
            return 0;
        }
        if cmd == "help" {
            println!("  pipelines: cmd1 | cmd2 | ...    redirection: > file, >> file, < file");
            println!("  editing: arrows move, Home/End, Backspace/Delete, Up/Down history, Tab completes");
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

/// A bounded ring of recent command lines, for Up/Down recall.
struct History {
    lines: [[u8; LINE_CAP]; History::MAX],
    lens: [usize; History::MAX],
    count: usize,
}

impl History {
    const MAX: usize = 16;

    fn new() -> History {
        History {
            lines: [[0; LINE_CAP]; History::MAX],
            lens: [0; History::MAX],
            count: 0,
        }
    }

    /// Record `s` as the most recent entry (skipping empties and immediate duplicates), evicting
    /// the oldest if full.
    fn push(&mut self, s: &str) {
        let b = s.as_bytes();
        if b.is_empty() || (self.count > 0 && self.get(self.count - 1) == b) {
            return;
        }
        let idx = if self.count < History::MAX {
            let i = self.count;
            self.count += 1;
            i
        } else {
            for i in 1..History::MAX {
                self.lines[i - 1] = self.lines[i];
                self.lens[i - 1] = self.lens[i];
            }
            History::MAX - 1
        };
        let n = b.len().min(LINE_CAP);
        self.lines[idx][..n].copy_from_slice(&b[..n]);
        self.lens[idx] = n;
    }

    fn get(&self, i: usize) -> &[u8] {
        &self.lines[i][..self.lens[i]]
    }
}

/// Print raw ASCII bytes to the console (line-editor output is always ASCII).
fn puts(bytes: &[u8]) {
    print(core::str::from_utf8(bytes).unwrap_or(""));
}

/// Move the terminal cursor left `n` columns (destructive-free: just backspaces).
fn back(n: usize) {
    for _ in 0..n {
        print("\u{8}");
    }
}

/// Read a command line with full interactive editing, returning its length in `line`. Maintains
/// the invariant that the screen shows `line[..len]` after the prompt with the terminal cursor at
/// logical position `cur`, using only backspace + overwrite (no absolute cursor addressing).
fn read_line_edited(line: &mut [u8; LINE_CAP], hist: &History) -> usize {
    let mut len = 0usize;
    let mut cur = 0usize;
    let mut hpos = hist.count; // pointer into history; `== count` means the fresh line
    loop {
        let key = read_key();
        if key == '\n' as u64 || key == '\r' as u64 {
            puts(&line[cur..len]); // leave the cursor at the end
            println!();
            return len;
        } else if key == 0x08 {
            // Backspace: delete the character before the cursor and close the gap on screen.
            if cur > 0 {
                line.copy_within(cur..len, cur - 1);
                len -= 1;
                cur -= 1;
                print("\u{8}");
                puts(&line[cur..len]);
                print(" ");
                back(len - cur + 1);
            }
        } else if key == KEY_DELETE {
            if cur < len {
                line.copy_within(cur + 1..len, cur);
                len -= 1;
                puts(&line[cur..len]);
                print(" ");
                back(len - cur + 1);
            }
        } else if key == KEY_LEFT {
            if cur > 0 {
                cur -= 1;
                print("\u{8}");
            }
        } else if key == KEY_RIGHT {
            if cur < len {
                puts(&line[cur..cur + 1]);
                cur += 1;
            }
        } else if key == KEY_HOME {
            back(cur);
            cur = 0;
        } else if key == KEY_END {
            puts(&line[cur..len]);
            cur = len;
        } else if key == KEY_UP {
            if hpos > 0 {
                hpos -= 1;
                set_line(line, &mut len, &mut cur, hist.get(hpos));
            }
        } else if key == KEY_DOWN && hpos < hist.count {
            hpos += 1;
            let repl: &[u8] = if hpos == hist.count {
                &[]
            } else {
                hist.get(hpos)
            };
            set_line(line, &mut len, &mut cur, repl);
        } else if key == '\t' as u64 {
            complete(line, &mut len, &mut cur);
        } else if (0x20..0x7f).contains(&key) && len < LINE_CAP {
            // Insert a printable character at the cursor, pushing the tail right on screen.
            line.copy_within(cur..len, cur + 1);
            line[cur] = key as u8;
            len += 1;
            puts(&line[cur..len]);
            back(len - cur - 1);
            cur += 1;
        }
    }
}

/// Replace the whole visible line with `new` (Up/Down history recall).
fn set_line(line: &mut [u8; LINE_CAP], len: &mut usize, cur: &mut usize, new: &[u8]) {
    puts(&line[*cur..*len]); // cursor to end
    for _ in 0..*len {
        print("\u{8} \u{8}"); // erase every character
    }
    let n = new.len().min(LINE_CAP);
    line[..n].copy_from_slice(&new[..n]);
    *len = n;
    *cur = n;
    puts(&line[..n]);
}

/// Tab completion of the token at the end of the line: the first word completes against `/bin`
/// commands, a later word against the filesystem. A unique match is filled in (with a trailing `/`
/// for a directory, else a space); multiple matches are listed.
fn complete(line: &mut [u8; LINE_CAP], len: &mut usize, cur: &mut usize) {
    if *cur != *len || *len == 0 {
        return; // only complete at the end of the line
    }
    // Snapshot so the analysis borrows `snap`, leaving `line` free to append to below.
    let mut snap = [0u8; LINE_CAP];
    snap[..*len].copy_from_slice(&line[..*len]);
    let s = core::str::from_utf8(&snap[..*len]).unwrap_or("");
    let tok_start = s.rfind(char::is_whitespace).map(|i| i + 1).unwrap_or(0);
    let token = &s[tok_start..];
    let is_cmd = s[..tok_start].trim().is_empty();
    let (dir, prefix): (&str, &str) = if is_cmd && !token.contains('/') {
        ("/bin", token)
    } else {
        match token.rfind('/') {
            Some(0) => ("/", &token[1..]),
            Some(i) => (&token[..i], &token[i + 1..]),
            None => (".", token),
        }
    };

    let mut buf = [0u8; 4096];
    let n = list_dir(dir, &mut buf);
    if n == u64::MAX {
        return;
    }
    let listing = core::str::from_utf8(&buf[..n as usize]).unwrap_or("");
    let matches = || {
        listing
            .lines()
            .filter(|e| e.trim_end_matches('/').starts_with(prefix))
    };
    let count = matches().count();

    if count == 1 {
        let chosen = matches().next().unwrap();
        let name = chosen.trim_end_matches('/');
        // Build (suffix + separator) into a local, then append — no borrow of `line`.
        let mut app = [0u8; 128];
        let mut al = 0;
        for &b in &name.as_bytes()[prefix.len()..] {
            if al < app.len() {
                app[al] = b;
                al += 1;
            }
        }
        let sep = if chosen.ends_with('/') { b'/' } else { b' ' };
        if al < app.len() {
            app[al] = sep;
            al += 1;
        }
        for &b in &app[..al] {
            if *len < LINE_CAP {
                line[*len] = b;
                *len += 1;
            }
        }
        puts(&app[..al]);
        *cur = *len;
    } else if count > 1 {
        println!();
        for e in matches() {
            println!("{e}");
        }
        print("$ ");
        puts(&line[..*len]);
        *cur = *len;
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
