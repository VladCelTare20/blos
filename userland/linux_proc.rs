//! P3 fixture: exercises the Linux process model — `fork`, `execve` (re-exec of itself with a new
//! argv), and `wait4`. Built as a static-PIE musl binary and run unmodified by BlOS.
//!
//! The parent forks; the child `execve`s `/bin/proc` again with argv `["/bin/proc", "child"]`; the
//! re-exec'd image sees `argv[1] == "child"`, prints a marker and exits 42; the parent `wait4`s and
//! prints `P3-OK …` iff it collected exactly that child with status 42. Syscalls are issued raw so
//! the fixture depends only on the kernel's ABI, not on any libc wrapper behaviour.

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
    let args: Vec<String> = std::env::args().collect();

    // The re-exec'd child: prove argv survived execve, then exit with a distinctive code.
    if args.len() >= 2 && args[1] == "child" {
        sys_write(1, b"P3-CHILD-EXECVE-OK\n");
        sys_exit(42);
    }

    // Parent: fork.
    let pid = unsafe { syscall0(57) }; // SYS_fork
    if pid == 0 {
        // Child: replace our image with /bin/proc, passing a new argv.
        let path = b"/bin/proc\0";
        let arg0 = b"/bin/proc\0";
        let arg1 = b"child\0";
        let argv = [arg0.as_ptr() as u64, arg1.as_ptr() as u64, 0u64];
        let envp = [0u64];
        unsafe {
            syscall3(
                59, // SYS_execve
                path.as_ptr() as u64,
                argv.as_ptr() as u64,
                envp.as_ptr() as u64,
            )
        };
        // Only reached if execve failed.
        sys_write(1, b"P3-EXECVE-FAILED\n");
        sys_exit(127);
    }

    // Parent: wait for the child and report.
    let mut status: i32 = 0;
    let w = unsafe {
        syscall4(
            61, // SYS_wait4
            pid,
            &mut status as *mut i32 as u64,
            0,
            0,
        )
    };
    let code = (status >> 8) & 0xff;
    if w == pid && code == 42 {
        println!("P3-OK fork={} execve+wait4 status={}", pid, code);
    } else {
        println!("P3-FAIL w={} status={:#x}", w, status);
    }
}
