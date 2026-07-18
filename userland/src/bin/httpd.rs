//! `httpd [port]` — a tiny userspace HTTP server (default port 8080). It binds a port, then
//! forever accepts a connection, reads the request, and sends a fixed HTTP response. A real
//! ring-3 network server over the kernel's TCP stack.
#![no_std]
#![no_main]

use rt::{args, entry, println, TcpListener};

const RESPONSE: &[u8] =
    b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nHello from the BlOS userspace httpd!\n";

fn main() -> u64 {
    let mut abuf = [0u8; 64];
    let port: u16 = args(&mut abuf)
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);
    let listener = TcpListener::bind(port);
    println!("httpd: listening on port {port}");
    loop {
        let Some(conn) = listener.accept(20000) else {
            continue;
        };
        let mut buf = [0u8; 2048];
        let _ = conn.recv(&mut buf, 3000);
        conn.send(RESPONSE);
        println!("httpd: served a request");
        // `conn` is dropped here, closing the connection.
    }
}

entry!(main);
