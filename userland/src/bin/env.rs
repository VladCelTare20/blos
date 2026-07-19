//! `env` — print the process's environment variables, one `NAME=value` per line.
#![no_std]
#![no_main]

use rt::{entry, envlist, print};

fn main() {
    let mut buf = [0u8; 4096];
    let n = envlist(&mut buf);
    print(core::str::from_utf8(&buf[..n]).unwrap_or(""));
}

entry!(main);
