//! `tail [n] [file]` — print the last `n` lines (default 10) of a file (or standard input).
#![no_std]
#![no_main]

use rt::{args, entry, input, println, scratch};

fn main() -> u64 {
    let mut it = args();
    it.next(); // argv[0]
    let first = it.next();
    let (count, file) = match first.and_then(|s| s.parse::<usize>().ok()) {
        Some(k) => (k, it.next()),
        None => (10, first),
    };

    let buf = scratch();
    let n = input(file, buf);
    let text = core::str::from_utf8(&buf[..n]).unwrap_or("");
    // Count lines, then skip all but the last `count` (two passes — no allocation).
    let skip = text.lines().count().saturating_sub(count);
    for line in text.lines().skip(skip) {
        println!("{line}");
    }
    0
}

entry!(main);
