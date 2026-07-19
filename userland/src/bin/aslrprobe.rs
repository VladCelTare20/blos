//! `/bin/aslrprobe` — writes this program's own (randomized) load address to the file named by
//! `argv[1]`. Because the program is a position-independent executable relocated to a random base
//! at exec, the runtime address of a function reveals that base — so running it twice and comparing
//! the two files demonstrates ASLR.
#![no_std]
#![no_main]

use rt::{arg, entry, write_file};

/// A function whose *runtime* address is `load_base + fixed_offset`; taken position-independently.
#[inline(never)]
fn marker() {
    // Prevent the compiler from optimizing the function away.
    unsafe { core::arch::asm!("nop") };
}

fn main() -> u64 {
    // Cast the function item to a raw pointer first (a direct fn→int cast is a clippy lint).
    let addr = marker as *const () as u64;
    let path = arg(1).unwrap_or("/tmp/aslr");
    let mut buf = [0u8; 16];
    let n = fmt_hex(addr, &mut buf);
    if write_file(path, &buf[..n]) == u64::MAX {
        return 1;
    }
    0
}

/// Write `v` as a fixed 16-digit lowercase hex string into `out`; returns the byte count (16).
fn fmt_hex(v: u64, out: &mut [u8]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for i in 0..16 {
        out[i] = HEX[((v >> (60 - i * 4)) & 0xF) as usize];
    }
    16
}

entry!(main);
