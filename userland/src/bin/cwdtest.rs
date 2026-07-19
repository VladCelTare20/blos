//! Exercises the per-process working directory: `getcwd`, `chdir`, relative-path file I/O, and
//! `..`. Returns 0 on success, or a distinct non-zero code identifying the first failed step (so a
//! test harness can see exactly what broke).
#![no_std]
#![no_main]

use rt::{
    chdir, close, entry, getcwd, mkdir, open, read, write, O_CREATE, O_READ, O_TRUNC, O_WRITE,
};

/// Whether the current working directory equals `expect`.
fn cwd_is(expect: &str) -> bool {
    let mut buf = [0u8; 128];
    let n = getcwd(&mut buf);
    core::str::from_utf8(&buf[..n]).unwrap_or("") == expect
}

fn main() -> u64 {
    if !cwd_is("/") {
        return 1; // a fresh process starts at the root
    }
    mkdir("/tmp/wd");
    if !chdir("/tmp/wd") {
        return 2;
    }
    if !cwd_is("/tmp/wd") {
        return 3;
    }

    // A *relative* path resolves against the cwd → writes /tmp/wd/note.
    let Some(fd) = open("note", O_WRITE | O_CREATE | O_TRUNC) else {
        return 4;
    };
    write(fd, b"relative!");
    close(fd);
    let Some(fd) = open("note", O_READ) else {
        return 5;
    };
    let mut buf = [0u8; 32];
    let n = read(fd, &mut buf) as usize;
    close(fd);
    if &buf[..n] != b"relative!" {
        return 6;
    }

    // `..` climbs one level.
    if !chdir("..") {
        return 7;
    }
    if !cwd_is("/tmp") {
        return 8;
    }

    // chdir into a non-existent directory fails and leaves the cwd unchanged.
    if chdir("/no/such/dir") {
        return 9;
    }
    if !cwd_is("/tmp") {
        return 10;
    }
    0
}

entry!(main);
