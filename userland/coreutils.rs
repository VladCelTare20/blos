//! A BusyBox-style multicall coreutils binary for BlOS's Linux userland. One static-PIE musl
//! executable that dispatches on `argv[0]`'s basename (installed under `/bin` as `ls`, `cat`, …).
//! Everything here is ordinary Linux/POSIX: the same binary runs unchanged on real Linux.
//!
//! Applets: echo, cat, ls, pwd, mkdir, rmdir, rm, touch, cp, mv, wc, head, tail, env, uname,
//! true, false, yes, seq, basename, dirname, sleep. Enough to actually get work done at a shell.

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::exit;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg0 = args.first().map(|s| s.as_str()).unwrap_or("coreutils");
    let name = Path::new(arg0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("coreutils");

    // `coreutils <applet> [args...]` also works (busybox-style), so the multicall binary is usable
    // even before it's installed under per-applet names.
    let (applet, rest): (&str, &[String]) = if name == "coreutils" && args.len() > 1 {
        (args[1].as_str(), &args[2..])
    } else {
        (name, &args[1..])
    };

    let code = run(applet, rest);
    exit(code);
}

fn run(applet: &str, args: &[String]) -> i32 {
    match applet {
        "echo" => echo(args),
        "cat" => cat(args),
        "ls" => ls(args),
        "pwd" => pwd(),
        "mkdir" => mkdir(args),
        "rmdir" => rmdir(args),
        "rm" => rm(args),
        "touch" => touch(args),
        "cp" => cp(args),
        "mv" => mv(args),
        "wc" => wc(args),
        "head" => head(args),
        "tail" => tail(args),
        "env" => env(),
        "uname" => uname(args),
        "true" => 0,
        "false" => 1,
        "yes" => yes(args),
        "seq" => seq(args),
        "basename" => basename(args),
        "dirname" => dirname(args),
        "sleep" => sleep(args),
        other => {
            eprintln!("coreutils: unknown applet '{other}'");
            127
        }
    }
}

fn echo(args: &[String]) -> i32 {
    // Support `-n` (no trailing newline).
    let (newline, items) = match args.first().map(|s| s.as_str()) {
        Some("-n") => (false, &args[1..]),
        _ => (true, args),
    };
    let line = items.join(" ");
    print!("{line}");
    if newline {
        println!();
    }
    0
}

fn cat(args: &[String]) -> i32 {
    if args.is_empty() {
        let mut buf = Vec::new();
        if io::stdin().read_to_end(&mut buf).is_ok() {
            let _ = io::stdout().write_all(&buf);
        }
        return 0;
    }
    let mut rc = 0;
    for path in args {
        match fs::read(path) {
            Ok(bytes) => {
                let _ = io::stdout().write_all(&bytes);
            }
            Err(e) => {
                eprintln!("cat: {path}: {e}");
                rc = 1;
            }
        }
    }
    rc
}

fn ls(args: &[String]) -> i32 {
    let (long, all, paths) = parse_ls_flags(args);
    let targets: Vec<String> = if paths.is_empty() {
        vec![".".to_string()]
    } else {
        paths
    };
    let mut rc = 0;
    let multi = targets.len() > 1;
    for (i, target) in targets.iter().enumerate() {
        let meta = match fs::metadata(target) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("ls: {target}: {e}");
                rc = 1;
                continue;
            }
        };
        if meta.is_dir() {
            if multi {
                if i > 0 {
                    println!();
                }
                println!("{target}:");
            }
            match list_dir(target, long, all) {
                Ok(()) => {}
                Err(e) => {
                    eprintln!("ls: {target}: {e}");
                    rc = 1;
                }
            }
        } else if long {
            println!("{}", long_entry(target, &meta));
        } else {
            println!("{target}");
        }
    }
    rc
}

fn parse_ls_flags(args: &[String]) -> (bool, bool, Vec<String>) {
    let mut long = false;
    let mut all = false;
    let mut paths = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for c in a[1..].chars() {
                match c {
                    'l' => long = true,
                    'a' => all = true,
                    _ => {}
                }
            }
        } else {
            paths.push(a.clone());
        }
    }
    (long, all, paths)
}

fn list_dir(dir: &str, long: bool, all: bool) -> io::Result<()> {
    let mut names: Vec<String> = Vec::new();
    if all {
        names.push(".".to_string());
        names.push("..".to_string());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let n = entry.file_name().to_string_lossy().into_owned();
        if !all && n.starts_with('.') {
            continue;
        }
        names.push(n);
    }
    names.sort();
    for n in names {
        if long {
            let full = format!("{}/{}", dir.trim_end_matches('/'), n);
            match fs::metadata(&full) {
                Ok(m) => println!("{}", long_entry(&n, &m)),
                Err(_) => println!("{n}"),
            }
        } else {
            println!("{n}");
        }
    }
    Ok(())
}

fn long_entry(name: &str, meta: &fs::Metadata) -> String {
    let kind = if meta.is_dir() { 'd' } else { '-' };
    format!("{kind}rw-r--r-- {:>8} {name}", meta.len())
}

fn pwd() -> i32 {
    match std::env::current_dir() {
        Ok(p) => {
            println!("{}", p.display());
            0
        }
        Err(e) => {
            eprintln!("pwd: {e}");
            1
        }
    }
}

fn mkdir(args: &[String]) -> i32 {
    let (parents, dirs) = flag_split(args, "-p");
    let mut rc = 0;
    for d in dirs {
        let res = if parents {
            fs::create_dir_all(&d)
        } else {
            fs::create_dir(&d)
        };
        if let Err(e) = res {
            eprintln!("mkdir: {d}: {e}");
            rc = 1;
        }
    }
    rc
}

fn rmdir(args: &[String]) -> i32 {
    let mut rc = 0;
    for d in args {
        if let Err(e) = fs::remove_dir(d) {
            eprintln!("rmdir: {d}: {e}");
            rc = 1;
        }
    }
    rc
}

fn rm(args: &[String]) -> i32 {
    let mut recursive = false;
    let mut force = false;
    let mut targets = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for c in a[1..].chars() {
                match c {
                    'r' | 'R' => recursive = true,
                    'f' => force = true,
                    _ => {}
                }
            }
        } else {
            targets.push(a.clone());
        }
    }
    let mut rc = 0;
    for t in targets {
        let meta = fs::symlink_metadata(&t);
        let res = match meta {
            Ok(m) if m.is_dir() => {
                if recursive {
                    fs::remove_dir_all(&t)
                } else {
                    fs::remove_dir(&t)
                }
            }
            Ok(_) => fs::remove_file(&t),
            Err(e) => {
                if !force {
                    eprintln!("rm: {t}: {e}");
                    rc = 1;
                }
                continue;
            }
        };
        if let Err(e) = res {
            if !force {
                eprintln!("rm: {t}: {e}");
                rc = 1;
            }
        }
    }
    rc
}

fn touch(args: &[String]) -> i32 {
    let mut rc = 0;
    for p in args {
        if Path::new(p).exists() {
            continue;
        }
        if let Err(e) = fs::OpenOptions::new().create(true).write(true).open(p) {
            eprintln!("touch: {p}: {e}");
            rc = 1;
        }
    }
    rc
}

fn cp(args: &[String]) -> i32 {
    if args.len() < 2 {
        eprintln!("cp: need source and destination");
        return 1;
    }
    let (src, dst) = (&args[0], &args[1]);
    match fs::copy(src, dst) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("cp: {src} -> {dst}: {e}");
            1
        }
    }
}

fn mv(args: &[String]) -> i32 {
    if args.len() < 2 {
        eprintln!("mv: need source and destination");
        return 1;
    }
    let (src, dst) = (&args[0], &args[1]);
    match fs::rename(src, dst) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("mv: {src} -> {dst}: {e}");
            1
        }
    }
}

fn read_input(path: &str) -> io::Result<Vec<u8>> {
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin().read_to_end(&mut buf)?;
        Ok(buf)
    } else {
        fs::read(path)
    }
}

fn wc(args: &[String]) -> i32 {
    let inputs: Vec<String> = if args.is_empty() {
        vec!["-".to_string()]
    } else {
        args.to_vec()
    };
    let mut rc = 0;
    for p in &inputs {
        match read_input(p) {
            Ok(bytes) => {
                let lines = bytes.iter().filter(|&&b| b == b'\n').count();
                let words = String::from_utf8_lossy(&bytes).split_whitespace().count();
                let name = if p == "-" { "" } else { p.as_str() };
                println!("{:>7} {:>7} {:>7} {}", lines, words, bytes.len(), name);
            }
            Err(e) => {
                eprintln!("wc: {p}: {e}");
                rc = 1;
            }
        }
    }
    rc
}

fn head(args: &[String]) -> i32 {
    line_slice(args, true)
}

fn tail(args: &[String]) -> i32 {
    line_slice(args, false)
}

fn line_slice(args: &[String], from_top: bool) -> i32 {
    let mut n = 10usize;
    let mut files = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "-n" {
            if let Some(v) = it.next() {
                n = v.parse().unwrap_or(10);
            }
        } else if let Some(v) = a.strip_prefix("-n") {
            n = v.parse().unwrap_or(10);
        } else {
            files.push(a.clone());
        }
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let mut rc = 0;
    for p in &files {
        match read_input(p) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let lines: Vec<&str> = text.lines().collect();
                let chosen: Vec<&str> = if from_top {
                    lines.into_iter().take(n).collect()
                } else {
                    let start = lines.len().saturating_sub(n);
                    lines.into_iter().skip(start).collect()
                };
                for l in chosen {
                    println!("{l}");
                }
            }
            Err(e) => {
                eprintln!("{}: {p}: {e}", if from_top { "head" } else { "tail" });
                rc = 1;
            }
        }
    }
    rc
}

fn env() -> i32 {
    for (k, v) in std::env::vars() {
        println!("{k}={v}");
    }
    0
}

fn uname(args: &[String]) -> i32 {
    let all = args.iter().any(|a| a == "-a");
    if all {
        println!("BlOS blos 0.1.0 x86_64");
    } else {
        println!("BlOS");
    }
    0
}

fn yes(args: &[String]) -> i32 {
    let s = if args.is_empty() {
        "y".to_string()
    } else {
        args.join(" ")
    };
    // Bounded so a test can't spin forever; a real `yes` is unbounded, but the console is finite.
    for _ in 0..1000 {
        println!("{s}");
    }
    0
}

fn seq(args: &[String]) -> i32 {
    let nums: Vec<i64> = args.iter().filter_map(|a| a.parse().ok()).collect();
    let (start, end) = match nums.len() {
        1 => (1, nums[0]),
        2 => (nums[0], nums[1]),
        _ => {
            eprintln!("seq: usage: seq [first] last");
            return 1;
        }
    };
    let mut i = start;
    while i <= end {
        println!("{i}");
        i += 1;
    }
    0
}

fn basename(args: &[String]) -> i32 {
    match args.first() {
        Some(p) => {
            let b = Path::new(p)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(p);
            println!("{b}");
            0
        }
        None => {
            eprintln!("basename: missing operand");
            1
        }
    }
}

fn dirname(args: &[String]) -> i32 {
    match args.first() {
        Some(p) => {
            let d = Path::new(p)
                .parent()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(".");
            println!("{d}");
            0
        }
        None => {
            eprintln!("dirname: missing operand");
            1
        }
    }
}

fn sleep(args: &[String]) -> i32 {
    // Accept and return promptly; the kernel's nanosleep is a no-op for now, so honour that.
    let _ = args;
    0
}

fn flag_split(args: &[String], flag: &str) -> (bool, Vec<String>) {
    let mut present = false;
    let mut rest = Vec::new();
    for a in args {
        if a == flag {
            present = true;
        } else {
            rest.push(a.clone());
        }
    }
    (present, rest)
}
