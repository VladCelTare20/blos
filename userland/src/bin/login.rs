//! `login` — authenticate a user against `/etc/passwd` and start a shell as them.
//!
//! Runs as root. It prompts for a username and password, hashes the password with SHA-256 and
//! compares it to the stored hash, and on success **forks**: the child drops to the user's uid
//! (`setuid`), moves to their home, sets `USER`/`HOME`, and runs `/bin/sh`; the parent stays root
//! and waits, so when the session ends it can present a fresh login prompt. A `/etc/passwd` line is
//! `name:sha256hex:uid:home`.
#![no_std]
#![no_main]

use rt::{
    chdir, entry, exit, fork, print, println, read_file, read_key, setenv, setuid, sha256, spawn,
    wait,
};

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Read a password without echoing it (each key shows a `*`); returns its length.
fn read_password(buf: &mut [u8]) -> usize {
    let mut n = 0;
    loop {
        let k = read_key();
        if k == '\n' as u64 || k == '\r' as u64 {
            println!();
            return n;
        } else if k == 0x08 {
            if n > 0 {
                n -= 1;
                print("\u{8} \u{8}");
            }
        } else if (0x20..0x7f).contains(&k) && n < buf.len() {
            buf[n] = k as u8;
            n += 1;
            print("*");
        }
    }
}

/// Read a line of (echoed) input into `buf`; returns its length.
fn read_line_echo(buf: &mut [u8]) -> usize {
    let mut n = 0;
    loop {
        let k = read_key();
        if k == '\n' as u64 || k == '\r' as u64 {
            println!();
            return n;
        } else if k == 0x08 {
            if n > 0 {
                n -= 1;
                print("\u{8} \u{8}");
            }
        } else if (0x20..0x7f).contains(&k) && n < buf.len() {
            buf[n] = k as u8;
            n += 1;
            let s = [k as u8];
            print(core::str::from_utf8(&s).unwrap_or(""));
        }
    }
}

/// If `user`'s stored hash matches SHA-256 of `pass`, copy their home into `home_out` and return
/// `(uid, home_len)`.
fn authenticate(user: &str, pass: &str, home_out: &mut [u8]) -> Option<(u32, usize)> {
    let mut buf = [0u8; 4096];
    let n = read_file("/etc/passwd", &mut buf);
    if n == u64::MAX {
        return None;
    }
    let passwd = core::str::from_utf8(&buf[..n as usize]).ok()?;

    // Hex-encode SHA-256(pass) for comparison.
    let digest = sha256(pass.as_bytes());
    let mut ph = [0u8; 64];
    for (i, b) in digest.iter().enumerate() {
        ph[i * 2] = HEX[(b >> 4) as usize];
        ph[i * 2 + 1] = HEX[(b & 0xf) as usize];
    }

    for line in passwd.lines() {
        let mut f = line.split(':');
        let (Some(name), Some(hash), Some(uid), Some(home)) =
            (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        if name != user {
            continue;
        }
        if hash.as_bytes() != ph {
            return None; // right user, wrong password
        }
        let uid = uid.parse::<u32>().ok()?;
        let hn = home.len().min(home_out.len());
        home_out[..hn].copy_from_slice(&home.as_bytes()[..hn]);
        return Some((uid, hn));
    }
    None
}

fn main() -> u64 {
    loop {
        print("login: ");
        let mut ubuf = [0u8; 64];
        let un = read_line_echo(&mut ubuf);
        let user = core::str::from_utf8(&ubuf[..un]).unwrap_or("").trim();
        if user.is_empty() {
            continue;
        }
        print("password: ");
        let mut pbuf = [0u8; 64];
        let pn = read_password(&mut pbuf);
        let pass = core::str::from_utf8(&pbuf[..pn]).unwrap_or("");

        let mut home = [0u8; 128];
        let Some((uid, hn)) = authenticate(user, pass, &mut home) else {
            println!("Login incorrect");
            continue;
        };
        let home_str = core::str::from_utf8(&home[..hn]).unwrap_or("/");

        // Fork: the child becomes the user and runs their shell; the parent stays root and waits,
        // so that when the session ends it can present a fresh login prompt.
        let child = fork();
        if child == 0 {
            setuid(uid);
            chdir(home_str);
            setenv("USER", user);
            setenv("HOME", home_str);
            println!("Welcome, {user}.");
            let sh = spawn("/bin/sh");
            if sh != 0 {
                wait(sh);
            }
            exit(0);
        }
        wait(child);
    }
}

entry!(main);
