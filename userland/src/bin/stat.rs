//! `stat <path>` — print a file's type, size, and last-modified time.
#![no_std]
#![no_main]

use rt::{args, entry, println, stat};

fn main() -> u64 {
    let Some(path) = args().nth(1) else {
        println!("usage: stat <path>");
        return 1;
    };
    match stat(path) {
        Some(s) => {
            let kind = if s.is_dir { "directory" } else { "file" };
            println!("{path}: {kind}, {} bytes, mtime {}", s.size, s.mtime);
            0
        }
        None => {
            println!("stat: {path}: no such file or directory");
            1
        }
    }
}

entry!(main);
