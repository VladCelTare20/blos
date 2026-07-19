//! `sync` — flush the filesystem's persistent overlay to disk, so files created this session (a
//! program downloaded with `get`, an edited file) survive a reboot. Prints how many bytes were
//! written, or reports that no disk is attached.
#![no_std]
#![no_main]

use rt::{entry, println, sync};

fn main() -> u64 {
    match sync() {
        Some(n) => {
            println!("synced {n} bytes to disk");
            0
        }
        None => {
            println!("sync: no disk attached — nothing persisted");
            1
        }
    }
}

entry!(main);
