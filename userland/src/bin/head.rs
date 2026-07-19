//! `head [n] [file]` — print the first `n` lines (default 10) of a file (or standard input).
#![no_std]
#![no_main]

use rt::{args, entry, input, println, scratch};

fn main() -> u64 {
    let mut it = args();
    it.next(); // argv[0]
    let first = it.next();
    // A leading numeric argument is the line count; otherwise it's the file.
    let (count, file) = match first.and_then(|s| s.parse::<usize>().ok()) {
        Some(k) => (k, it.next()),
        None => (10, first),
    };

    let buf = scratch();
    let n = input(file, buf);
    let text = core::str::from_utf8(&buf[..n]).unwrap_or("");
    for line in text.lines().take(count) {
        println!("{line}");
    }
    0
}

entry!(main);
