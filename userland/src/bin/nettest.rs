//! `nettest` — open two TCP connections to the local httpd (10.0.2.15:8080), fetch on each, and
//! then *deliberately leak* the sockets (never close them). Two connections at once exercises
//! ephemeral client ports; leaking them lets the kernel prove it reclaims a process's sockets on
//! exit. Writes /tmp/net_ok if both fetches succeeded.
#![no_std]
#![no_main]

use rt::{entry, println, write_file, TcpStream};

fn fetch(leak: bool) -> bool {
    let Some(stream) = TcpStream::connect([10, 0, 2, 15], 8080) else {
        return false;
    };
    stream.send(b"GET / HTTP/1.0\r\n\r\n");
    let mut buf = [0u8; 512];
    let ok = stream.recv(&mut buf, 4000) > 0;
    if leak {
        core::mem::forget(stream); // never close it — the kernel must reclaim it on exit
    }
    ok
}

fn main() -> u64 {
    // First fetch closes cleanly; the second is leaked (its socket outlives the program) so the
    // kernel has to reclaim it. Two fetches in a row also use two different ephemeral source ports.
    let a = fetch(false);
    let b = fetch(true);
    if a && b {
        write_file("/tmp/net_ok", b"2");
    }
    println!("nettest: a={a} b={b}");
    0
}

entry!(main);
