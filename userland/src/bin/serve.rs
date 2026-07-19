//! `serve <port> <file>` — hand a file to whoever connects: send its length (8 bytes,
//! little-endian) then its bytes in MTU-sized chunks, then close. The other half of `get`, this is
//! how one BlOS machine installs a program onto another. A real ring-3 file server over the
//! kernel's TCP stack.
#![no_std]
#![no_main]

use rt::{args, close, entry, lseek, open, println, read, TcpListener, O_READ, SEEK_END, SEEK_SET};

fn main() -> u64 {
    let port: u16 = args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(9000);
    let Some(path) = args().nth(2) else {
        println!("usage: serve <port> <file>");
        return 1;
    };
    let listener = TcpListener::bind(port);
    println!("serve: offering {path} on port {port}");
    loop {
        let Some(conn) = listener.accept(20000) else {
            continue;
        };
        let Some(fd) = open(path, O_READ) else {
            println!("serve: {path}: not found");
            continue;
        };
        let len = lseek(fd, 0, SEEK_END).unwrap_or(0);
        lseek(fd, 0, SEEK_SET);
        conn.send(&len.to_le_bytes()); // 8-byte length prefix
        let mut buf = [0u8; 1400]; // ≤ MTU, so each send is one segment
        loop {
            let n = read(fd, &mut buf) as usize;
            if n == 0 {
                break;
            }
            conn.send(&buf[..n]);
        }
        close(fd);
        println!("serve: sent {len} bytes of {path}");
        // `conn` drops here, closing the connection.
    }
}

entry!(main);
