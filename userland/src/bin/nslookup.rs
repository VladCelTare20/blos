//! `nslookup <host>` — resolve a hostname to an IPv4 address via DNS.
#![no_std]
#![no_main]

use rt::{args, entry, println, resolve};

fn main() -> u64 {
    let mut abuf = [0u8; 128];
    let Some(host) = args(&mut abuf).nth(1) else {
        println!("usage: nslookup <host>");
        return 1;
    };
    match resolve(host) {
        Some(ip) => {
            println!("{host} -> {}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
            0
        }
        None => {
            println!("nslookup: {host}: not found");
            1
        }
    }
}

entry!(main);
