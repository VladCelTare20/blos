//! `pipetest` — a pipe carries bytes from a child to its parent across `fork`. Create a pipe,
//! fork; the child closes the read end, writes a message to the write end and closes it; the parent
//! closes the write end and reads until EOF, then checks the bytes. Returns 0 on success, or a
//! nonzero code identifying the first failure.
#![no_std]
#![no_main]

use rt::{close, entry, exit, fork, pipe, println, read, wait, write};

fn main() -> u64 {
    let Some((r, w)) = pipe() else {
        return 1;
    };
    let pid = fork();
    if pid == 0 {
        // Child: writer only.
        close(r);
        write(w, b"through the pipe");
        close(w); // once closed, the reader will see EOF when the buffer drains
        exit(0);
    }
    // Parent: reader only.
    close(w);
    let mut buf = [0u8; 64];
    let mut total = 0usize;
    loop {
        let n = read(r, &mut buf[total..]) as usize;
        if n == 0 {
            break; // EOF: every writer has closed
        }
        total += n;
    }
    close(r);
    wait(pid);
    if &buf[..total] != b"through the pipe" {
        return 2;
    }
    println!("pipetest: {total} bytes flowed child -> parent through a pipe");
    0
}

entry!(main);
