//! `cat <file>` — print a file's contents to the console.
#![no_std]
#![no_main]

use rt::{args, entry, println, read_file, write};

fn main() -> u64 {
    let mut abuf = [0u8; 256];
    let Some(path) = args(&mut abuf).nth(1) else {
        println!("usage: cat <file>");
        return 1;
    };
    let mut fbuf = [0u8; 8192];
    let n = read_file(path, &mut fbuf);
    if n == u64::MAX {
        println!("cat: {path}: not found");
        return 1;
    }
    write(1, &fbuf[..n as usize]);
    0
}

entry!(main);
