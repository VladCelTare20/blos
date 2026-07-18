//! `ping <ip|host>` — send an ICMP echo and report whether the host answers.
#![no_std]
#![no_main]

use rt::{args, entry, lookup, ping, println};

fn main() -> u64 {
    let mut abuf = [0u8; 128];
    let Some(target) = args(&mut abuf).nth(1) else {
        println!("usage: ping <ip|host>");
        return 1;
    };
    let Some(ip) = lookup(target) else {
        println!("ping: cannot resolve {target}");
        return 1;
    };
    if ping(ip) {
        println!("{}.{}.{}.{} is alive", ip[0], ip[1], ip[2], ip[3]);
        0
    } else {
        println!("{}.{}.{}.{} did not respond", ip[0], ip[1], ip[2], ip[3]);
        1
    }
}

entry!(main);
