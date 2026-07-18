//! A real userspace program, compiled from Rust to a static ELF the kernel loads and runs in
//! ring 3. It greets, reports its pid and core, then exits.
#![no_std]
#![no_main]

use rt::{entry, getcpu, getpid, println};

fn main() {
    println!("Hello from a real Rust program running in ring 3!");
    println!("  pid = {}, cpu = {}", getpid(), getcpu());
}

entry!(main);
