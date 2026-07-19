//! `whoami [file]` — print the current user's name (from `/etc/passwd`, by uid), or write it to a
//! file. `root` for uid 0 even without a passwd entry.
#![no_std]
#![no_main]

use rt::{args, entry, getuid, println, read_file, write_file};

/// The name field of the `/etc/passwd` line whose uid matches (`name:hash:uid:home`).
fn name_for(passwd: &str, uid: u32) -> Option<&str> {
    for line in passwd.lines() {
        let mut f = line.split(':');
        let name = f.next()?;
        let _hash = f.next()?;
        if f.next()?.parse::<u32>().ok()? == uid {
            return Some(name);
        }
    }
    None
}

fn main() -> u64 {
    let uid = getuid();
    let mut buf = [0u8; 4096];
    let n = read_file("/etc/passwd", &mut buf);
    let passwd = if n == u64::MAX {
        ""
    } else {
        core::str::from_utf8(&buf[..n as usize]).unwrap_or("")
    };
    let name = name_for(passwd, uid).unwrap_or(if uid == 0 { "root" } else { "?" });

    match args().nth(1) {
        Some(path) => {
            write_file(path, name.as_bytes());
        }
        None => println!("{name}"),
    }
    0
}

entry!(main);
