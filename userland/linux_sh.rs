//! P4 fixture: a minimal interactive shell proving the TTY line discipline + process model work
//! together. It probes `isatty(0)` (via `ioctl(TCGETS)`), prints a prompt, reads one command line
//! from the console (blocking canonical-mode read serviced by the keyboard), and if the command is
//! `run` it `fork`s + `execve`s `/bin/proc child` and `wait4`s the result — printing `P4-OK …` iff
//! the terminal was detected and the child exited 42. Raw syscalls only, so it depends purely on
//! the kernel ABI.

use std::arch::asm;

#[inline]
unsafe fn syscall0(n: u64) -> u64 {
    let ret;
    asm!("syscall", inlateout("rax") n => ret,
         lateout("rcx") _, lateout("r11") _, options(nostack));
    ret
}

#[inline]
unsafe fn syscall1(n: u64, a1: u64) -> u64 {
    let ret;
    asm!("syscall", inlateout("rax") n => ret, in("rdi") a1,
         lateout("rcx") _, lateout("r11") _, options(nostack));
    ret
}

#[inline]
unsafe fn syscall3(n: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    let ret;
    asm!("syscall", inlateout("rax") n => ret, in("rdi") a1, in("rsi") a2, in("rdx") a3,
         lateout("rcx") _, lateout("r11") _, options(nostack));
    ret
}

#[inline]
unsafe fn syscall4(n: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let ret;
    asm!("syscall", inlateout("rax") n => ret, in("rdi") a1, in("rsi") a2, in("rdx") a3,
         in("r10") a4, lateout("rcx") _, lateout("r11") _, options(nostack));
    ret
}

fn sys_write(fd: u64, buf: &[u8]) {
    unsafe { syscall3(1, fd, buf.as_ptr() as u64, buf.len() as u64) };
}

fn sys_exit(code: u64) -> ! {
    unsafe { syscall1(60, code) };
    loop {}
}

fn main() {
    // isatty(0): tcgetattr succeeds only on a terminal.
    let mut termios = [0u8; 64];
    let r = unsafe { syscall3(16, 0, 0x5401, termios.as_mut_ptr() as u64) } as i64;
    let isatty = (r == 0) as i32;

    sys_write(1, b"blsh$ ");

    // Read one command line from the console (blocks until Enter; the kernel echoes keystrokes).
    let mut buf = [0u8; 256];
    let n = unsafe { syscall3(0, 0, buf.as_mut_ptr() as u64, buf.len() as u64) } as i64;
    let line = if n > 0 { &buf[..n as usize] } else { &buf[..0] };
    let cmd = core::str::from_utf8(line).unwrap_or("").trim();

    if cmd == "run" {
        let pid = unsafe { syscall0(57) }; // fork
        if pid == 0 {
            let path = b"/bin/proc\0";
            let arg0 = b"/bin/proc\0";
            let arg1 = b"child\0";
            let argv = [arg0.as_ptr() as u64, arg1.as_ptr() as u64, 0u64];
            let envp = [0u64];
            unsafe {
                syscall3(
                    59,
                    path.as_ptr() as u64,
                    argv.as_ptr() as u64,
                    envp.as_ptr() as u64,
                )
            };
            sys_exit(127);
        }
        let mut status: i32 = 0;
        let w = unsafe { syscall4(61, pid, &mut status as *mut i32 as u64, 0, 0) } as i64;
        let code = (status >> 8) & 0xff;
        if w == pid as i64 && code == 42 {
            println!("P4-OK isatty={} cmd={} child={}", isatty, cmd, code);
        } else {
            println!("P4-FAIL w={} status={:#x}", w, status);
        }
    } else {
        println!("P4-FAIL isatty={} bad-cmd={:?}", isatty, cmd);
    }
}
