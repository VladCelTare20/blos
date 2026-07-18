//! `fetch <ip|host>` — open a TCP connection to port 80, send a minimal HTTP/1.0 request, and
//! print the response. A real userspace network client over the kernel's TCP stack.
#![no_std]
#![no_main]

use rt::{args, entry, lookup, println, write, TcpStream};

fn main() -> u64 {
    let mut abuf = [0u8; 128];
    let Some(target) = args(&mut abuf).nth(1) else {
        println!("usage: fetch <ip|host>");
        return 1;
    };
    let Some(ip) = lookup(target) else {
        println!("fetch: cannot resolve {target}");
        return 1;
    };
    let Some(stream) = TcpStream::connect(ip, 80) else {
        println!(
            "fetch: connect to {}.{}.{}.{}:80 failed",
            ip[0], ip[1], ip[2], ip[3]
        );
        return 1;
    };
    println!("connected to {}.{}.{}.{}:80", ip[0], ip[1], ip[2], ip[3]);
    stream.send(b"GET / HTTP/1.0\r\n\r\n");

    let mut buf = [0u8; 4096];
    let n = stream.recv(&mut buf, 3000);
    if n == 0 {
        println!("fetch: no response");
        return 1;
    }
    write(1, &buf[..n as usize]);
    0
}

entry!(main);
