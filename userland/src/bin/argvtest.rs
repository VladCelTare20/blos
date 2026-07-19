//! `argvtest` — verifies the SysV `argc`/`argv` the kernel lays out on the process stack. Invoked
//! as `argvtest alpha beta gamma`, it checks `argc == 4` and each `argv[i]`, returning 0 on success
//! or a nonzero code identifying the first mismatch. Proves arguments arrive on the stack (no
//! syscall) and that out-of-range access is `None`, not a fault.
#![no_std]
#![no_main]

use rt::{arg, argc, entry, println};

fn main() -> u64 {
    if argc() != 4 {
        return 1;
    }
    let expect = ["argvtest", "alpha", "beta", "gamma"];
    for (i, &want) in expect.iter().enumerate() {
        if arg(i) != Some(want) {
            return 10 + i as u64;
        }
    }
    if arg(4).is_some() {
        return 2; // out-of-range must be None
    }
    println!("argvtest: argc=4, argv[0..4] = argvtest/alpha/beta/gamma, verified");
    0
}

entry!(main);
