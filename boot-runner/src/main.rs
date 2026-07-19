//! BlOS boot runner — cargo's `target.runner` for the kernel.
//!
//! `cargo build`/`test`/`run` compiles the kernel (or a test) into an ELF for the custom bare-metal
//! target, then invokes this program with that ELF's path. We wrap it into a **UEFI** disk image
//! with `bootloader` 0.11 and boot it under QEMU with **OVMF** firmware — the same modern
//! UEFI + framebuffer path a real machine uses — replacing the legacy BIOS `bootimage` flow.
//!
//! The QEMU device set mirrors the kernel's needs: 4 CPUs across 2 NUMA nodes with x2APIC, an
//! e1000 NIC on user-mode (SLIRP) networking, and three scratch disks (two IDE, one SATA/AHCI). A
//! per-ELF UEFI image + writable OVMF vars copy keep concurrently-run tests from clobbering each
//! other. In test mode (default) the run is headless with an `isa-debug-exit` device so the guest
//! can report its exit code; `BLOS_RUN=1` opens a graphical window for interactive use.

use std::path::{Path, PathBuf};
use std::process::Command;

const OVMF_CODE: &str = "/usr/share/edk2/ovmf/OVMF_CODE.fd";
const OVMF_VARS: &str = "/usr/share/edk2/ovmf/OVMF_VARS.fd";
const REPO: &str = "/root/blos";

fn main() {
    let kernel = std::env::args()
        .nth(1)
        .expect("usage: boot-runner <kernel-elf>");
    let kernel = PathBuf::from(&kernel);
    let run_mode = std::env::var("BLOS_RUN").is_ok();

    // Derive per-ELF artifact paths so parallel test binaries never share a boot image or vars.
    let uefi_img = with_ext(&kernel, "uefi.img");
    let vars = with_ext(&kernel, "ovmf_vars.fd");

    // 1) Build the UEFI disk image (GPT + ESP with the bootloader and our kernel).
    bootloader::DiskImageBuilder::new(kernel.clone())
        .create_uefi_image(&uefi_img)
        .expect("create_uefi_image failed");

    // Build-only mode: emit the image path and stop (for screenshots / deployment).
    if std::env::var("BLOS_IMAGE_ONLY").is_ok() {
        println!("{}", uefi_img.display());
        return;
    }

    // 2) A fresh writable copy of the OVMF non-volatile vars for this run.
    std::fs::copy(OVMF_VARS, &vars).expect("copy OVMF_VARS");

    // 3) Ensure the scratch data disks exist (IDE 1, IDE 2, SATA), matching the old harness.
    for name in ["disk.img", "disk2.img", "disk3.img"] {
        let p = format!("{REPO}/{name}");
        if !Path::new(&p).exists() {
            let f = std::fs::File::create(&p).expect("create scratch disk");
            f.set_len(8 * 1024 * 1024).expect("size scratch disk");
        }
    }

    let mut qemu = Command::new("qemu-system-x86_64");
    // OVMF firmware: code read-only, vars a writable per-run copy.
    qemu.args([
        "-drive",
        &format!("if=pflash,format=raw,readonly=on,file={OVMF_CODE}"),
    ]);
    qemu.args(["-drive", &format!("if=pflash,format=raw,file={}", vars.display())]);
    // Boot disk (the UEFI image) as IDE primary master (ATA id 0 — unused by the FS layer).
    qemu.args([
        "-drive",
        &format!("format=raw,file={},if=ide,index=0", uefi_img.display()),
    ]);
    // CPUs / NUMA / memory — the topology the scheduler + SMP tests expect.
    qemu.args([
        "-cpu", "qemu64,+x2apic",
        "-m", "256M",
        "-smp", "cpus=4,sockets=2,cores=1,threads=2",
        "-numa", "node,cpus=0-1,nodeid=0,mem=128M",
        "-numa", "node,cpus=2-3,nodeid=1,mem=128M",
    ]);
    // e1000 NIC on user-mode networking (the stack expects 8086:100e; SLIRP gives 10.0.2.x).
    qemu.args([
        "-netdev", "user,id=n0",
        "-device", "e1000,netdev=n0",
    ]);
    // Scratch disks: IDE slave (blockfs), IDE secondary master (diskfs), SATA/AHCI (ahci driver).
    qemu.args([
        "-drive", &format!("format=raw,file={REPO}/disk.img,if=ide,index=1"),
        "-drive", &format!("format=raw,file={REPO}/disk2.img,if=ide,index=2"),
        "-device", "ich9-ahci,id=ahci0",
        "-drive", &format!("id=sata0,format=raw,file={REPO}/disk3.img,if=none"),
        "-device", "ide-hd,drive=sata0,bus=ahci0.0",
    ]);
    // An xHCI USB 3 controller with a USB HID keyboard on it (the `usb` / xhci driver test), and
    // so the running OS brings up USB input.
    qemu.args([
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
    ]);
    qemu.args(["-serial", "stdio", "-no-reboot"]);

    if run_mode {
        // Interactive: show the framebuffer.
        qemu.args(["-display", "gtk"]);
    } else {
        // Test: headless + a debug-exit device so the guest can hand back an exit code.
        qemu.args([
            "-display", "none",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ]);
    }

    // Launch, enforcing a watchdog timeout (a wedged guest must not hang the suite forever).
    let timeout = std::time::Duration::from_secs(if run_mode { 24 * 3600 } else { 120 });
    let mut child = qemu.spawn().expect("failed to launch qemu");
    let code = wait_timeout(&mut child, timeout);

    // `isa-debug-exit` maps the guest's `exit_qemu(Success)` (writes 0x10) to process code 33.
    // Cargo's test harness wants 0 for pass; translate. Anything else is a failure.
    match code {
        Some(33) => std::process::exit(0),
        Some(c) => {
            eprintln!("[boot-runner] qemu exited with {c} (expected 33)");
            std::process::exit(1);
        }
        None => {
            eprintln!(
                "[boot-runner] TIMEOUT after {}s — killed qemu",
                timeout.as_secs()
            );
            std::process::exit(1);
        }
    }
}

/// Wait for `child` up to `timeout`, killing it and returning `None` on overrun. Polling keeps the
/// watchdog thread-free.
fn wait_timeout(child: &mut std::process::Child, timeout: std::time::Duration) -> Option<i32> {
    let start = std::time::Instant::now();
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => return status.code(),
            None => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }
}

/// Append a distinguishing extension to `path` (keeping the whole original filename), e.g.
/// `deps/ahci-abcd` → `deps/ahci-abcd.uefi.img`.
fn with_ext(path: &Path, ext: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}
