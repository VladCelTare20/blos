//! `wc [file]` — count the lines, words, and bytes of a file (or standard input).
#![no_std]
#![no_main]

use rt::{args, entry, input, println, scratch};

fn main() -> u64 {
    let buf = scratch();
    let n = input(args().nth(1), buf);
    let data = &buf[..n];

    let lines = data.iter().filter(|&&b| b == b'\n').count();
    let mut words = 0usize;
    let mut in_word = false;
    for &b in data {
        if b.is_ascii_whitespace() {
            in_word = false;
        } else if !in_word {
            in_word = true;
            words += 1;
        }
    }
    println!("{lines} {words} {}", data.len());
    0
}

entry!(main);
