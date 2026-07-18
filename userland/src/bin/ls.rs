//! `ls [dir]` — list a directory's entries (default `/`).
#![no_std]
#![no_main]

use rt::{args, entry, list_dir, println, write};

fn main() -> u64 {
    let mut abuf = [0u8; 256];
    let path = args(&mut abuf).nth(1).unwrap_or("/");
    let mut lbuf = [0u8; 8192];
    let n = list_dir(path, &mut lbuf);
    if n == u64::MAX {
        println!("ls: {path}: not a directory");
        return 1;
    }
    write(1, &lbuf[..n as usize]);
    0
}

entry!(main);
