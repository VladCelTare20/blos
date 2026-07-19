//! `uniq [file]` — collapse *adjacent* duplicate lines of a file (or standard input) into one.
//! Pair with `sort` (`sort f | uniq`) to remove all duplicates.
#![no_std]
#![no_main]

use rt::{args, entry, input, println, scratch};

fn main() -> u64 {
    let buf = scratch();
    let n = input(args().nth(1), buf);
    let text = core::str::from_utf8(&buf[..n]).unwrap_or("");

    let mut prev: Option<&str> = None;
    for line in text.lines() {
        if Some(line) != prev {
            println!("{line}");
            prev = Some(line);
        }
    }
    0
}

entry!(main);
