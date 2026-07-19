//! `init` — the first user process: bring the system to a usable state by starting the login
//! prompt, and keep it running (restart it if it ever exits). A minimal service manager — enough
//! to boot to a multi-user login.
#![no_std]
#![no_main]

use rt::{entry, println, spawn, wait};

fn main() -> u64 {
    println!("init: BlOS starting");
    loop {
        let pid = spawn("/bin/login");
        if pid == 0 {
            println!("init: cannot start /bin/login");
            return 1;
        }
        wait(pid);
        println!("init: login exited — restarting");
    }
}

entry!(main);
