//! `sort [file]` — print the lines of a file (or standard input) in sorted (byte-lexicographic)
//! order. The input lives in a static buffer; lines are tracked by `(offset, length)` into it, so
//! the only stack cost is the small index array. Lines beyond the fixed capacity are dropped.
#![no_std]
#![no_main]

use rt::{args, entry, input, println, scratch};

const MAX_LINES: usize = 4096;

fn main() -> u64 {
    let buf = scratch();
    let n = input(args().nth(1), buf);
    let base = buf.as_ptr() as usize;
    let text = core::str::from_utf8(&buf[..n]).unwrap_or("");

    // Record each line as (offset, length) into `buf` — Copy, no borrow of `buf` to store.
    let mut idx = [(0u32, 0u32); MAX_LINES];
    let mut count = 0;
    let mut dropped = false;
    for line in text.lines() {
        if count < MAX_LINES {
            idx[count] = ((line.as_ptr() as usize - base) as u32, line.len() as u32);
            count += 1;
        } else {
            dropped = true;
        }
    }
    if dropped {
        println!("sort: input exceeded {MAX_LINES} lines; extra lines dropped");
    }

    let slice = |&(o, l): &(u32, u32)| &buf[o as usize..(o + l) as usize];
    idx[..count].sort_unstable_by(|a, b| slice(a).cmp(slice(b)));
    for pair in &idx[..count] {
        println!("{}", core::str::from_utf8(slice(pair)).unwrap_or(""));
    }
    0
}

entry!(main);
