//! P7 fixture: a TCP client. Creates a socket, connects to 10.0.2.15:8087 (the guest's own address
//! under QEMU SLIRP — a loopback path to an in-kernel server), sends a request, reads the response,
//! and prints `NET-OK <response>`. Ordinary Linux socket calls, issued raw so the fixture depends
//! only on the kernel ABI.

use std::arch::asm;

#[inline]
unsafe fn sc3(n: u64, a: u64, b: u64, c: u64) -> u64 {
    let r;
    asm!("syscall", inlateout("rax") n => r, in("rdi") a, in("rsi") b, in("rdx") c,
         lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}
#[inline]
unsafe fn sc1(n: u64, a: u64) -> u64 {
    let r;
    asm!("syscall", inlateout("rax") n => r, in("rdi") a,
         lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_CLOSE: u64 = 3;
const SYS_SOCKET: u64 = 41;
const SYS_CONNECT: u64 = 42;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_EXIT: u64 = 60;

#[inline]
unsafe fn sc0(n: u64) -> u64 {
    let r;
    asm!("syscall", inlateout("rax") n => r,
         lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}

fn out(s: &[u8]) {
    unsafe { sc3(SYS_WRITE, 1, s.as_ptr() as u64, s.len() as u64) };
}
fn die(s: &[u8]) -> ! {
    out(s);
    unsafe { sc1(SYS_EXIT, 1) };
    loop {}
}

fn main() {
    // struct sockaddr_in { family=AF_INET (LE u16); port (BE u16); addr (4 octets); 8 pad }.
    let port: u16 = 8087;
    let mut sa = [0u8; 16];
    sa[0] = 2; // AF_INET, low byte
    sa[1] = 0;
    sa[2] = (port >> 8) as u8; // network byte order
    sa[3] = (port & 0xff) as u8;
    sa[4] = 10;
    sa[5] = 0;
    sa[6] = 2;
    sa[7] = 15; // 10.0.2.15

    // Connect, retrying to tolerate the server's startup latency (a fresh socket per attempt).
    let mut fd = -1i64;
    for _ in 0..40 {
        let s = unsafe { sc3(SYS_SOCKET, 2, 1, 0) } as i64;
        if s < 0 {
            die(b"NET-FAIL socket\n");
        }
        let r = unsafe { sc3(SYS_CONNECT, s as u64, sa.as_ptr() as u64, 16) } as i64;
        if r >= 0 {
            fd = s;
            break;
        }
        unsafe { sc1(SYS_CLOSE, s as u64) };
        for _ in 0..2000 {
            unsafe { sc0(SYS_SCHED_YIELD) };
        }
    }
    if fd < 0 {
        die(b"NET-FAIL connect\n");
    }

    // Send a request, then read the reply.
    let req = b"PING\n";
    unsafe { sc3(SYS_WRITE, fd as u64, req.as_ptr() as u64, req.len() as u64) };

    let mut buf = [0u8; 256];
    let n = unsafe { sc3(SYS_READ, fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64) } as i64;
    if n <= 0 {
        die(b"NET-FAIL recv\n");
    }

    out(b"NET-OK ");
    out(&buf[..n as usize]);
    out(b"\n");

    unsafe { sc1(SYS_CLOSE, fd as u64) };
    unsafe { sc1(SYS_EXIT, 0) };
}
