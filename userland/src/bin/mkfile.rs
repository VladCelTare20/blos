//! A userspace program that writes a file through the filesystem syscall, then reports it. Used
//! to demonstrate (and test) that a program launched from the shell can do real work.
#![no_std]
#![no_main]

use rt::{entry, println, write_file};

const PATH: &str = "/tmp/proof";
const DATA: &[u8] = b"written by userspace mkfile, launched from the shell\n";

fn main() {
    let n = write_file(PATH, DATA);
    if n == DATA.len() as u64 {
        println!("mkfile: wrote {} bytes to {PATH}", n);
    } else {
        println!("mkfile: write failed");
    }
}

entry!(main);
