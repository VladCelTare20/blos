//! `pkg` — the BlOS package manager. Installs programs from a network repository (served by
//! `repod`) into `/bin`, verifying each download's **SHA-256 and size** against the repository
//! index before it ever touches the filesystem — a corrupted or tampered package is refused, never
//! installed. Installed packages are recorded under `/var/pkg` and persisted with `sync`, so they
//! survive a reboot.
//!
//!   pkg install <name>   download, verify, install to /bin, record + persist
//!   pkg remove  <name>   uninstall and forget a package
//!   pkg list             list installed packages and versions
//!   pkg info    <name>   show a package's repository entry
//!
//! The repository address is read from `/etc/pkg/repo` (one line: `<ip> <port>`).
#![no_std]
#![no_main]

use rt::{
    args, entry, join, list_dir, mkdir, parse_ip, println, read_file, sha256, sync, unlink,
    write_file, TcpStream,
};

/// Largest package `pkg` will download/verify in one shot (held in a fixed buffer). Ample for
/// BlOS's programs; a larger package is reported as too large rather than silently truncated.
const CAP: usize = 512 * 1024;
static mut PKGBUF: [u8; CAP] = [0; CAP];

/// The shared download/verify buffer. This program is single-threaded and non-reentrant, so the
/// one outstanding borrow is always used sequentially.
fn pkgbuf() -> &'static mut [u8] {
    // SAFETY: single-threaded, non-reentrant userspace program; no aliasing of this static.
    unsafe { &mut *core::ptr::addr_of_mut!(PKGBUF) }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Format a 32-byte digest as 64 lowercase hex bytes.
fn to_hex(digest: &[u8; 32], out: &mut [u8; 64]) {
    for (i, b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0xf) as usize];
    }
}

/// A package's metadata, copied out of the repository index (owned, so it outlives the shared
/// buffer the index was read into).
struct Meta {
    size: u64,
    sha: [u8; 64],
    ver: [u8; 32],
    vlen: usize,
}

impl Meta {
    fn version(&self) -> &str {
        core::str::from_utf8(&self.ver[..self.vlen]).unwrap_or("?")
    }
}

/// Find `name` in a repository index (`<name> <version> <size> <sha256hex>` per line).
fn parse_index(index: &str, name: &str) -> Option<Meta> {
    for line in index.lines() {
        let mut f = line.split_whitespace();
        let (Some(n), Some(v), Some(sz), Some(sha)) = (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        if n != name || sha.len() != 64 {
            continue;
        }
        let size = sz.parse::<u64>().ok()?;
        let mut meta = Meta {
            size,
            sha: [0; 64],
            ver: [0; 32],
            vlen: 0,
        };
        meta.sha.copy_from_slice(sha.as_bytes());
        meta.vlen = v.len().min(meta.ver.len());
        meta.ver[..meta.vlen].copy_from_slice(&v.as_bytes()[..meta.vlen]);
        return Some(meta);
    }
    None
}

/// The configured repository address (`<ip> <port>` in `/etc/pkg/repo`).
fn repo_config() -> Option<([u8; 4], u16)> {
    let mut buf = [0u8; 64];
    let n = read_file("/etc/pkg/repo", &mut buf);
    if n == u64::MAX {
        return None;
    }
    let s = core::str::from_utf8(&buf[..n as usize]).ok()?;
    let mut it = s.split_whitespace();
    let ip = parse_ip(it.next()?)?;
    let port = it.next()?.parse().ok()?;
    Some((ip, port))
}

/// Fetch `name` from the repository into `buf`; returns the byte count, or `None` if the repo has
/// no such object, it doesn't fit, or the transfer failed. The protocol mirrors `repod`: send the
/// name as a line, read an 8-byte length prefix (`u64::MAX` = not found), then exactly that many
/// bytes — retrying slow segments so a stall isn't mistaken for the end.
fn fetch(ip: [u8; 4], port: u16, name: &str, buf: &mut [u8]) -> Option<usize> {
    let stream = TcpStream::connect(ip, port)?;
    let mut req = [0u8; 130];
    let nm = name.as_bytes();
    if nm.len() + 1 > req.len() {
        return None;
    }
    req[..nm.len()].copy_from_slice(nm);
    req[nm.len()] = b'\n';
    stream.send(&req[..nm.len() + 1]);

    // A poll that yields no bytes (recv timeout → 0, or a bad handle → u64::MAX) counts against a
    // stall budget; any data resets it. So a genuinely stalled transfer gives up instead of
    // spinning forever, while a merely slow one keeps going.
    const STALL_BUDGET: u32 = 20;

    let mut lenbuf = [0u8; 8];
    let mut got = 0usize;
    let mut idle = 0;
    while got < 8 {
        let n = stream.recv(&mut lenbuf[got..], 2000);
        if n == 0 || n == u64::MAX {
            idle += 1;
            if idle > STALL_BUDGET {
                return None;
            }
            continue;
        }
        idle = 0;
        got += n as usize;
    }
    let length = u64::from_le_bytes(lenbuf);
    if length == u64::MAX {
        return None; // not-found sentinel
    }
    let length = length as usize;
    if length > buf.len() {
        println!("pkg: {name}: too large ({length} bytes, limit {CAP})");
        return None;
    }

    let mut off = 0usize;
    idle = 0;
    while off < length {
        let want = core::cmp::min(length - off, 2048);
        let n = stream.recv(&mut buf[off..off + want], 2000);
        if n == 0 || n == u64::MAX {
            idle += 1;
            if idle > STALL_BUDGET {
                return None;
            }
            continue;
        }
        idle = 0;
        off += n as usize;
    }
    Some(length)
}

fn install(name: &str) -> u64 {
    let Some((ip, port)) = repo_config() else {
        println!("pkg: no repository configured — write '<ip> <port>' to /etc/pkg/repo");
        return 1;
    };
    let buf = pkgbuf();

    // 1. Fetch the index and look up the package (copy its metadata out before reusing the buffer).
    let Some(ilen) = fetch(ip, port, "index", buf) else {
        println!("pkg: cannot fetch repository index from {ip:?}:{port}");
        return 1;
    };
    let meta = {
        let index = core::str::from_utf8(&buf[..ilen]).unwrap_or("");
        parse_index(index, name)
    };
    let Some(meta) = meta else {
        println!("pkg: {name}: not found in repository");
        return 1;
    };

    // 2. Download the package itself (reusing the buffer now the index is parsed).
    let Some(plen) = fetch(ip, port, name, buf) else {
        println!("pkg: {name}: download failed");
        return 1;
    };

    // 3. Verify size and SHA-256 *before* installing — never write unverified bytes to /bin.
    if plen as u64 != meta.size {
        println!(
            "pkg: {name}: size mismatch (got {plen}, expected {})",
            meta.size
        );
        return 1;
    }
    let mut got_hex = [0u8; 64];
    to_hex(&sha256(&buf[..plen]), &mut got_hex);
    if got_hex != meta.sha {
        println!(
            "pkg: {name}: CHECKSUM MISMATCH — refusing to install (package is corrupt or tampered)"
        );
        return 1;
    }

    // 4. Install to /bin and record the manifest under /var/pkg.
    let mut binpath = [0u8; 128];
    let Some(bp) = join(&mut binpath, "/bin", name) else {
        println!("pkg: {name}: name too long");
        return 1;
    };
    if write_file(bp, &buf[..plen]) == u64::MAX {
        println!("pkg: cannot write {bp}");
        return 1;
    }
    mkdir("/var/pkg");
    let mut manpath = [0u8; 128];
    if let Some(mp) = join(&mut manpath, "/var/pkg", name) {
        // Manifest: "<version> <sha256hex>".
        let mut man = [0u8; 128];
        let mut i = 0;
        man[i..i + meta.vlen].copy_from_slice(&meta.ver[..meta.vlen]);
        i += meta.vlen;
        man[i] = b' ';
        i += 1;
        man[i..i + 64].copy_from_slice(&meta.sha);
        i += 64;
        write_file(mp, &man[..i]);
    }

    // 5. Persist, so the install survives a reboot.
    if sync().is_none() {
        println!("pkg: warning: no disk — {name} installed but not persisted across reboot");
    }
    println!("pkg: installed {name} {} → {bp}", meta.version());
    0
}

fn remove(name: &str) -> u64 {
    let mut binpath = [0u8; 128];
    let mut manpath = [0u8; 128];
    let (Some(bp), Some(mp)) = (
        join(&mut binpath, "/bin", name),
        join(&mut manpath, "/var/pkg", name),
    ) else {
        println!("pkg: {name}: name too long");
        return 1;
    };
    let removed_man = unlink(mp);
    let removed_bin = unlink(bp);
    if !removed_man && !removed_bin {
        println!("pkg: {name}: not installed");
        return 1;
    }
    sync();
    println!("pkg: removed {name}");
    0
}

fn list() -> u64 {
    let mut buf = [0u8; 4096];
    let n = list_dir("/var/pkg", &mut buf);
    if n == u64::MAX {
        println!("pkg: no packages installed");
        return 0;
    }
    let listing = core::str::from_utf8(&buf[..n as usize]).unwrap_or("");
    let mut count = 0;
    for entry in listing.lines() {
        let name = entry.trim_end_matches('/');
        if name.is_empty() {
            continue;
        }
        let mut manpath = [0u8; 128];
        let mut mbuf = [0u8; 128];
        let ver = match join(&mut manpath, "/var/pkg", name) {
            Some(mp) => {
                let mn = read_file(mp, &mut mbuf);
                let end = mn.min(mbuf.len() as u64) as usize;
                core::str::from_utf8(&mbuf[..end])
                    .unwrap_or("")
                    .split_whitespace()
                    .next()
                    .unwrap_or("?")
            }
            None => "?",
        };
        println!("{name}  {ver}");
        count += 1;
    }
    if count == 0 {
        println!("pkg: no packages installed");
    }
    0
}

fn info(name: &str) -> u64 {
    let Some((ip, port)) = repo_config() else {
        println!("pkg: no repository configured — write '<ip> <port>' to /etc/pkg/repo");
        return 1;
    };
    let buf = pkgbuf();
    let Some(ilen) = fetch(ip, port, "index", buf) else {
        println!("pkg: cannot fetch repository index");
        return 1;
    };
    let index = core::str::from_utf8(&buf[..ilen]).unwrap_or("");
    match parse_index(index, name) {
        Some(meta) => {
            let sha = core::str::from_utf8(&meta.sha).unwrap_or("?");
            println!(
                "{name} {} — {} bytes\n  sha256: {sha}",
                meta.version(),
                meta.size
            );
            0
        }
        None => {
            println!("pkg: {name}: not found in repository");
            1
        }
    }
}

fn usage() -> u64 {
    println!("usage: pkg <install|remove|list|info> [name]");
    1
}

fn main() -> u64 {
    match args().nth(1) {
        Some("install") | Some("add") => match args().nth(2) {
            Some(name) => install(name),
            None => usage(),
        },
        Some("remove") | Some("rm") => match args().nth(2) {
            Some(name) => remove(name),
            None => usage(),
        },
        Some("list") | Some("ls") => list(),
        Some("info") => match args().nth(2) {
            Some(name) => info(name),
            None => usage(),
        },
        _ => usage(),
    }
}

entry!(main);
