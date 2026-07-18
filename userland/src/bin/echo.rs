//! `echo [args...]` — print its arguments separated by spaces.
#![no_std]
#![no_main]

use rt::{args, entry, print, println};

fn main() {
    let mut buf = [0u8; 512];
    let mut first = true;
    for (i, word) in args(&mut buf).enumerate() {
        if i == 0 {
            continue; // skip argv[0] (the program name)
        }
        if !first {
            print!(" ");
        }
        print!("{word}");
        first = false;
    }
    println!();
}

entry!(main);
