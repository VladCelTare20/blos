//! `grep <pattern> [file]` — print the lines of a file (or standard input) that contain `pattern`
//! as a substring. Exit status is 0 if anything matched, 1 if nothing did (the usual convention).
#![no_std]
#![no_main]

use rt::{args, entry, input, println, scratch};

fn main() -> u64 {
    let Some(pattern) = args().nth(1) else {
        println!("usage: grep <pattern> [file]");
        return 2;
    };
    let buf = scratch();
    let n = input(args().nth(2), buf);
    let text = core::str::from_utf8(&buf[..n]).unwrap_or("");

    let mut matched = false;
    for line in text.lines() {
        if line.contains(pattern) {
            println!("{line}");
            matched = true;
        }
    }
    u64::from(!matched)
}

entry!(main);
