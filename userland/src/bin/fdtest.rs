//! `fdtest` — exercises the file-descriptor layer: open/write/lseek/read/close, append, `dup2`
//! stdout redirection (the primitive shell redirection is built on), and fd inheritance across
//! `fork`. Returns 0 on success, or a nonzero code identifying the first failure.
#![no_std]
#![no_main]

use rt::{close, dup, dup2, entry, exit, fork, lseek, open, println, read, wait, write};
use rt::{O_APPEND, O_CREATE, O_READ, O_TRUNC, O_WRITE, SEEK_SET};

fn main() -> u64 {
    let mut buf = [0u8; 64];

    // open + write + lseek + read-back, then overwrite mid-file.
    let Some(fd) = open("/tmp/fdtest.txt", O_READ | O_WRITE | O_CREATE | O_TRUNC) else {
        return 1;
    };
    if write(fd, b"hello world") != 11 {
        return 2;
    }
    if lseek(fd, 0, SEEK_SET) != Some(0) {
        return 3;
    }
    let n = read(fd, &mut buf) as usize;
    if &buf[..n] != b"hello world" {
        return 4;
    }
    if lseek(fd, 6, SEEK_SET) != Some(6) {
        return 5;
    }
    if write(fd, b"BlOS!") != 5 {
        return 6;
    }
    lseek(fd, 0, SEEK_SET);
    let n = read(fd, &mut buf) as usize;
    if &buf[..n] != b"hello BlOS!" {
        return 7;
    }
    close(fd);

    // O_APPEND writes at end of file.
    let Some(fa) = open("/tmp/fdtest.txt", O_WRITE | O_APPEND) else {
        return 8;
    };
    write(fa, b"!!");
    close(fa);
    let Some(fr) = open("/tmp/fdtest.txt", O_READ) else {
        return 9;
    };
    let n = read(fr, &mut buf) as usize;
    if &buf[..n] != b"hello BlOS!!!" {
        return 10;
    }
    close(fr);

    // dup2 redirection: point stdout (fd 1) at a file, write, then restore — the exact mechanism
    // the shell will use for `cmd > file`.
    let Some(fo) = open("/tmp/fdredir.txt", O_WRITE | O_CREATE | O_TRUNC) else {
        return 11;
    };
    let Some(saved) = dup(1) else {
        return 12;
    }; // save the real stdout
    dup2(fo, 1);
    write(1, b"redirected"); // now lands in the file, not the console
    dup2(saved, 1); // restore the console
    close(saved);
    close(fo);
    let Some(fv) = open("/tmp/fdredir.txt", O_READ) else {
        return 13;
    };
    let n = read(fv, &mut buf) as usize;
    if &buf[..n] != b"redirected" {
        return 14;
    }
    close(fv);

    // fork inheritance: the child inherits our open descriptors; it writes through an inherited fd
    // and the write must be visible via the shared filesystem after the child exits.
    let Some(fw) = open("/tmp/fdshare.txt", O_READ | O_WRITE | O_CREATE | O_TRUNC) else {
        return 15;
    };
    let pid = fork();
    if pid == 0 {
        write(fw, b"child-wrote"); // fd `fw` was inherited from the parent
        exit(0);
    }
    wait(pid);
    close(fw);
    let Some(fc) = open("/tmp/fdshare.txt", O_READ) else {
        return 16;
    };
    let n = read(fc, &mut buf) as usize;
    if &buf[..n] != b"child-wrote" {
        return 17;
    }
    close(fc);

    println!(
        "fdtest: open/write/lseek/read + append + dup2 redirection + fork-inherited fd all ok"
    );
    0
}

entry!(main);
