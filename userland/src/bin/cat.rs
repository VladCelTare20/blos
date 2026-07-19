//! `cat [file]` — copy a file (or, with no argument, standard input) to standard output. With no
//! file it acts as a filter, so it works in a pipeline: `echo hi | cat`.
#![no_std]
#![no_main]

use rt::{args, close, entry, open, read, write, O_READ};

fn main() -> u64 {
    let mut buf = [0u8; 8192];
    match args().nth(1) {
        Some(path) => {
            let Some(fd) = open(path, O_READ) else {
                write(1, b"cat: ");
                write(1, path.as_bytes());
                write(1, b": not found\n");
                return 1;
            };
            copy(fd, &mut buf);
            close(fd);
        }
        None => copy(0, &mut buf), // no file: filter stdin -> stdout
    }
    0
}

/// Copy everything from descriptor `fd` to stdout, until end of input.
fn copy(fd: u64, buf: &mut [u8]) {
    loop {
        let n = read(fd, buf) as usize;
        if n == 0 {
            break; // EOF
        }
        write(1, &buf[..n]);
    }
}

entry!(main);
