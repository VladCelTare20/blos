//! Build the userland programs (the `userland/` crate) and expose each one's ELF path so the
//! kernel can `include_bytes!` it. Userland is its own workspace with its own target
//! (`x86_64-unknown-none`) and linker script, so it is built with the kernel's build settings
//! stripped from the environment — otherwise it would inherit the kernel target and flags.

use std::path::PathBuf;
use std::process::Command;

/// Programs to build and embed; each is `userland/src/bin/<name>.rs`.
const PROGRAMS: &[&str] = &[
    "hello",
    "sh",
    "mkfile",
    "echo",
    "cat",
    "ls",
    "write",
    "ping",
    "nslookup",
    "fetch",
    "httpd",
    "nettest",
    "sysct",
    "argvtest",
    "forktest",
    "fdtest",
    "pipetest",
    "serve",
    "get",
    "sync",
    "repod",
    "pkg",
    "cwdtest",
    "stat",
    "mv",
    "fileops",
    "env",
    "envtest", //
    "wc",
    "grep",
    "head",
    "tail",
    "sort",
    "uniq",
    "cp",
    "edit", //
    "whoami",
    "login",
    "init",
    "fuzz",
    "sectest",
    "aslrprobe",
    "tlsutiltest",
    "claude",
    "https",
];

fn main() {
    // Task C4's opt-in live Claude smoke test: the `#![no_std]` guest has no host environment to
    // read at runtime, so a real key can only reach it by being embedded at *compile* time. If the
    // host had `ANTHROPIC_API_KEY` set when `cargo` ran, hand it to the compiler as a
    // `option_env!("ANTHROPIC_API_KEY")` value; otherwise leave it unset so the smoke test sees
    // `None` and no-ops. `rerun-if-env-changed` makes cargo notice when the var is added, changed,
    // or removed between runs (a plain source change wouldn't trigger a rebuild otherwise).
    //
    // Gated on the `live-smoke` feature (Cargo sets `CARGO_FEATURE_LIVE_SMOKE` when it's active):
    // without that feature this block must not even read the key, let alone embed it, so a plain
    // `cargo build` never writes a live secret into the build cache.
    if std::env::var_os("CARGO_FEATURE_LIVE_SMOKE").is_some() {
        println!("cargo:rerun-if-env-changed=ANTHROPIC_API_KEY");
        if let Ok(key) = std::env::var("ANTHROPIC_API_KEY") {
            println!("cargo:rustc-env=ANTHROPIC_API_KEY={key}");
        }
    }

    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let userland = PathBuf::from(&manifest).join("userland");

    for input in ["src", "Cargo.toml", "user.ld", ".cargo/config.toml"] {
        println!("cargo:rerun-if-changed={}", userland.join(input).display());
    }

    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(&userland).args(["build", "--release"]);
    // Strip inherited build settings so userland uses its own config, not the kernel's.
    for (key, _) in std::env::vars() {
        if key == "CARGO_ENCODED_RUSTFLAGS"
            || key == "RUSTFLAGS"
            || key == "CARGO_BUILD_RUSTFLAGS"
            || key == "CARGO_BUILD_TARGET"
            || key == "CARGO_TARGET_DIR"
            || key.starts_with("CARGO_UNSTABLE")
        {
            cmd.env_remove(key);
        }
    }
    let status = cmd
        .status()
        .expect("failed to invoke cargo for the userland build");
    assert!(status.success(), "userland build failed");

    let out = userland.join("target/x86_64-unknown-none/release");
    for prog in PROGRAMS {
        let elf = out.join(prog);
        assert!(
            elf.exists(),
            "userland program not built: {}",
            elf.display()
        );
        println!(
            "cargo:rustc-env=USERLAND_{}={}",
            prog.to_uppercase(),
            elf.display()
        );
    }
}
