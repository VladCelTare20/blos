//! Exercises environment variables: a value **inherited** from the parent, a set/get roundtrip
//! (including overwrite), and an unset variable reading back as absent. Returns 0, or a distinct
//! code for the first failed step.
#![no_std]
#![no_main]

use rt::{entry, getenv, setenv};

/// Whether environment variable `name` currently equals `expect`.
fn var_is(name: &str, expect: &str) -> bool {
    let mut buf = [0u8; 128];
    match getenv(name, &mut buf) {
        Some(n) => &buf[..n] == expect.as_bytes(),
        None => false,
    }
}

fn main() -> u64 {
    // HOME is set by our parent (the test harness) and must be inherited.
    if !var_is("HOME", "/root") {
        return 1;
    }
    // Set / get roundtrip.
    setenv("X", "42");
    if !var_is("X", "42") {
        return 2;
    }
    // Overwrite.
    setenv("X", "hello");
    if !var_is("X", "hello") {
        return 3;
    }
    // An unset variable reads back as absent.
    let mut buf = [0u8; 8];
    if getenv("NOPE", &mut buf).is_some() {
        return 4;
    }
    0
}

entry!(main);
