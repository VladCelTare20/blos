//! Exercises `stat` and `rename`: create a file, stat it (size/kind), stat a directory, rename the
//! file (old gone, new present, contents preserved), and confirm a missing path stats as absent.
//! Returns 0, or a distinct code for the first failed step.
#![no_std]
#![no_main]

use rt::{
    chdir, close, entry, mkdir, open, read, rename, stat, write, O_CREATE, O_READ, O_TRUNC, O_WRITE,
};

fn main() -> u64 {
    mkdir("/tmp/fo");
    if !chdir("/tmp/fo") {
        return 1;
    }

    // Create an 11-byte file (via a relative path).
    let Some(fd) = open("a.txt", O_WRITE | O_CREATE | O_TRUNC) else {
        return 2;
    };
    write(fd, b"hello world");
    close(fd);

    // stat the file.
    let Some(s) = stat("a.txt") else {
        return 3;
    };
    if s.is_dir || s.size != 11 {
        return 4;
    }
    // stat a directory.
    let Some(d) = stat("/tmp/fo") else {
        return 5;
    };
    if !d.is_dir {
        return 6;
    }

    // rename a.txt -> b.txt: the old name disappears, the new one has the same bytes.
    if !rename("a.txt", "b.txt") {
        return 7;
    }
    if stat("a.txt").is_some() {
        return 8;
    }
    let Some(s2) = stat("b.txt") else {
        return 9;
    };
    if s2.size != 11 {
        return 10;
    }
    let Some(fd) = open("b.txt", O_READ) else {
        return 11;
    };
    let mut buf = [0u8; 32];
    let n = read(fd, &mut buf) as usize;
    close(fd);
    if &buf[..n] != b"hello world" {
        return 12;
    }

    // A missing path stats as absent.
    if stat("nope").is_some() {
        return 13;
    }
    0
}

entry!(main);
