//! `write <path> <text>` — write a single word of text to a file (creating it).
#![no_std]
#![no_main]

use rt::{args, entry, println, write_file};

fn main() -> u64 {
    let mut abuf = [0u8; 256];
    let mut it = args(&mut abuf);
    it.next(); // skip argv[0]
    let (Some(path), Some(text)) = (it.next(), it.next()) else {
        println!("usage: write <path> <text>");
        return 1;
    };
    if write_file(path, text.as_bytes()) == u64::MAX {
        println!("write: {path}: failed");
        return 1;
    }
    println!("wrote {} bytes to {path}", text.len());
    0
}

entry!(main);
