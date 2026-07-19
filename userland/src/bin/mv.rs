//! `mv <src> <dst>` — rename or move a file (or directory).
#![no_std]
#![no_main]

use rt::{args, entry, println, rename};

fn main() -> u64 {
    let mut it = args();
    it.next(); // argv[0]
    let (Some(src), Some(dst)) = (it.next(), it.next()) else {
        println!("usage: mv <src> <dst>");
        return 1;
    };
    if rename(src, dst) {
        0
    } else {
        println!("mv: cannot move {src} to {dst}");
        1
    }
}

entry!(main);
