//! `get <ip> <port> <outfile>` — download a file served by `serve`: read its length, then exactly
//! that many bytes, writing them to `outfile` as they arrive. Because the transfer is
//! length-delimited, a momentarily slow segment is retried rather than mistaken for the end — so an
//! ELF arrives byte-exact and is immediately runnable. This is "install a program off the network".
#![no_std]
#![no_main]

use rt::{
    args, close, entry, open, parse_ip, println, write, TcpStream, O_CREATE, O_TRUNC, O_WRITE,
};

fn main() -> u64 {
    let (Some(ip), Some(port), Some(out)) = (
        args().nth(1).and_then(parse_ip),
        args().nth(2).and_then(|s| s.parse::<u16>().ok()),
        args().nth(3),
    ) else {
        println!("usage: get <ip> <port> <outfile>");
        return 1;
    };
    let Some(stream) = TcpStream::connect(ip, port) else {
        println!("get: connect to {port} failed");
        return 1;
    };

    // Read the 8-byte length prefix (retrying briefly across slow/empty segments).
    let mut lenbuf = [0u8; 8];
    let mut got = 0usize;
    let mut idle = 0;
    while got < 8 {
        let n = stream.recv(&mut lenbuf[got..], 5000);
        if n == u64::MAX {
            idle += 1;
            if idle > 20 {
                println!("get: no response");
                return 1;
            }
            continue;
        }
        got += n as usize;
    }
    let length = u64::from_le_bytes(lenbuf);

    // Read exactly `length` bytes, streaming them into the output file.
    let Some(fd) = open(out, O_WRITE | O_CREATE | O_TRUNC) else {
        println!("get: cannot create {out}");
        return 1;
    };
    let mut remaining = length;
    let mut buf = [0u8; 2048];
    idle = 0;
    while remaining > 0 {
        let want = core::cmp::min(remaining as usize, buf.len());
        let n = stream.recv(&mut buf[..want], 5000);
        if n == u64::MAX {
            idle += 1;
            if idle > 50 {
                break; // give up: the sender stalled
            }
            continue;
        }
        idle = 0;
        write(fd, &buf[..n as usize]);
        remaining -= n;
    }
    close(fd);

    let downloaded = length - remaining;
    println!("get: downloaded {downloaded}/{length} bytes to {out}");
    if remaining == 0 {
        0
    } else {
        1
    }
}

entry!(main);
