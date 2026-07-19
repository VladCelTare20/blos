//! `cp <src> <dst>` — copy a file. Streams the bytes, so it handles files larger than any buffer.
#![no_std]
#![no_main]

use rt::{args, close, entry, open, println, read, write, O_CREATE, O_READ, O_TRUNC, O_WRITE};

fn main() -> u64 {
    let mut it = args();
    it.next(); // argv[0]
    let (Some(src), Some(dst)) = (it.next(), it.next()) else {
        println!("usage: cp <src> <dst>");
        return 1;
    };
    let Some(sfd) = open(src, O_READ) else {
        println!("cp: {src}: no such file");
        return 1;
    };
    let Some(dfd) = open(dst, O_WRITE | O_CREATE | O_TRUNC) else {
        println!("cp: cannot create {dst}");
        close(sfd);
        return 1;
    };
    let mut buf = [0u8; 8192];
    loop {
        let n = read(sfd, &mut buf) as usize;
        if n == 0 {
            break;
        }
        write(dfd, &buf[..n]);
    }
    close(sfd);
    close(dfd);
    0
}

entry!(main);
