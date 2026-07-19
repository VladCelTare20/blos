//! `repod <port> <dir>` — a minimal package-repository server. For each connection it reads a
//! requested name (one line), then replies with an 8-byte little-endian length prefix followed by
//! that many bytes of `<dir>/<name>` — or a length of `u64::MAX` (the not-found sentinel) if there
//! is no such file. `pkg` is the client. The requested name is restricted to a single path
//! component (no `/` or `..`), so a client can never escape the repository directory. Built on the
//! same length-delimited transport as `serve`/`get`, robust to the minimal TCP's lack of flow
//! control.
#![no_std]
#![no_main]

use rt::{
    args, close, entry, join, lseek, open, println, read, TcpListener, O_READ, SEEK_END, SEEK_SET,
};

/// A safe request name: non-empty, a single component, with no separators or parent references.
fn safe_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && name != ".." && name != "."
}

fn main() -> u64 {
    let port: u16 = args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(9100);
    let Some(dir) = args().nth(2) else {
        println!("usage: repod <port> <dir>");
        return 1;
    };
    let listener = TcpListener::bind(port);
    println!("repod: serving {dir} on port {port}");
    let not_found = u64::MAX.to_le_bytes();
    loop {
        let Some(conn) = listener.accept(20000) else {
            continue;
        };
        // Read the request line (the package name).
        let mut req = [0u8; 128];
        let n = conn.recv(&mut req, 5000);
        if n == u64::MAX || n == 0 {
            continue;
        }
        let name = core::str::from_utf8(&req[..n as usize])
            .unwrap_or("")
            .trim();
        if !safe_name(name) {
            conn.send(&not_found);
            continue;
        }
        let mut pathbuf = [0u8; 256];
        let Some(path) = join(&mut pathbuf, dir, name) else {
            conn.send(&not_found);
            continue;
        };
        let Some(fd) = open(path, O_READ) else {
            conn.send(&not_found);
            println!("repod: {name}: not found");
            continue;
        };
        let len = lseek(fd, 0, SEEK_END).unwrap_or(0);
        lseek(fd, 0, SEEK_SET);
        conn.send(&len.to_le_bytes());
        let mut buf = [0u8; 1400]; // ≤ MTU, so each send is a single segment
        loop {
            let r = read(fd, &mut buf) as usize;
            if r == 0 {
                break;
            }
            conn.send(&buf[..r]);
        }
        close(fd);
        println!("repod: sent {name} ({len} bytes)");
        // `conn` drops here, closing the connection.
    }
}

entry!(main);
