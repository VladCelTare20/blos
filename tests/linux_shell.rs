//! Integration test: a **real interactive Unix session** on BlOS (P5). Boots the unmodified
//! static-musl shell `bsh` (`tests/fixtures/linux_bsh`) with a BusyBox-style coreutils multicall
//! binary installed under `/bin`, then types a whole session at the keyboard:
//!
//! ```text
//! mkdir /tmp/d
//! echo blosok > /tmp/d/f
//! cat /tmp/d/f
//! ls /tmp/d
//! exit
//! ```
//!
//! Each line is a real `fork`+`execve`+`wait4` of a real program, with `>` redirection wired up by
//! the shell via `openat`+`dup3`. The test passes when `cat`'s output (`blosok`) appears — proving
//! the shell, PATH resolution, redirection, and coreutils all work together as a usable userland.
#![no_std]
#![no_main]

extern crate alloc;

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, fs, interrupts, memory, percpu, sched, smp, task};
use blos::{serial_print, serial_println, user, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use x86_64::VirtAddr;

static LINUX_BSH: &[u8] = include_bytes!("fixtures/linux_bsh");
static LINUX_COREUTILS: &[u8] = include_bytes!("fixtures/linux_coreutils");

fn scancode_for(c: u8) -> u8 {
    match c {
        b'a' => 0x1E,
        b'b' => 0x30,
        b'c' => 0x2E,
        b'd' => 0x20,
        b'e' => 0x12,
        b'f' => 0x21,
        b'h' => 0x23,
        b'i' => 0x17,
        b'k' => 0x25,
        b'l' => 0x26,
        b'm' => 0x32,
        b'o' => 0x18,
        b'p' => 0x19,
        b'r' => 0x13,
        b's' => 0x1F,
        b't' => 0x14,
        b'x' => 0x2D,
        b'/' => 0x35,
        b' ' => 0x39,
        b'\n' => 0x1C,
        _ => 0,
    }
}

const LSHIFT_DOWN: u8 = 0x2A;
const LSHIFT_UP: u8 = 0xAA;
const DOT: u8 = 0x34; // '.'; Shift+'.' = '>'

fn type_str(s: &str) {
    for &b in s.as_bytes() {
        if b == b'>' {
            // '>' is Shift + '.'
            task::keyboard::inject_scancode(LSHIFT_DOWN);
            task::keyboard::inject_scancode(DOT);
            task::keyboard::inject_scancode(LSHIFT_UP);
            continue;
        }
        let sc = scancode_for(b);
        assert!(sc != 0, "no scancode for {:?}", b as char);
        task::keyboard::inject_scancode(sc);
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("linux_shell::interactive_session...\t");

    blos::init();
    let boot_info: &'static BootInfo = boot_info;
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);

    let num_cpus = acpi.cpu_apic_ids.len();
    let workers = sched::runtime::init(&acpi.cpu_apic_ids, &acpi.numa_affinities);
    for ((index, &apic_id), worker) in acpi.cpu_apic_ids.iter().enumerate().zip(workers) {
        percpu::allocate(index, apic_id as u32, worker, num_cpus);
    }
    let bsp = apic::local::id() as u8;
    let bsp_index = acpi
        .cpu_apic_ids
        .iter()
        .position(|&a| a == bsp)
        .unwrap_or(0);
    percpu::install(bsp_index);
    smp::boot_aps(&acpi, &mut mapper, &mut fa, phys_offset);
    sched::thread::init_current();
    sched::thread::enable_preemption();
    memory::install_global(mapper, fa, phys_offset);

    // Install the userland: the shell plus the coreutils multicall binary under every applet name
    // the session uses (bsh resolves commands on PATH=/bin).
    fs::mkdir_all("/bin").expect("mkdir /bin");
    fs::mkdir_all("/tmp").expect("mkdir /tmp");
    fs::write("/bin/bsh", LINUX_BSH).expect("stage /bin/bsh");
    for applet in ["coreutils", "mkdir", "echo", "cat", "ls"] {
        let mut path = alloc::string::String::from("/bin/");
        path.push_str(applet);
        fs::write(&path, LINUX_COREUTILS).expect("stage applet");
    }

    // Type the whole session up front (well within the scancode-queue capacity).
    type_str("mkdir /tmp/d\n");
    type_str("echo blosok > /tmp/d/f\n");
    type_str("cat /tmp/d/f\n");
    type_str("ls /tmp/d\n");
    type_str("exit\n");

    blos::linux::enable_tap();
    let prog = memory::with_global(|_m, fa, phys| {
        Process::load_linux(LINUX_BSH, &["bsh"], &["PATH=/bin"], "/bin/bsh", fa, phys)
    })
    .expect("global mem")
    .expect("load the static-musl shell");
    let _pid = prog.spawn();

    serial_println!();
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);
    loop {
        let out = blos::linux::tap();
        // `cat` of the redirected file emits exactly this — nothing else in the session does.
        if find(&out, b"blosok") {
            let text = core::str::from_utf8(&out).unwrap_or("<binary>");
            for line in text.lines().filter(|l| !l.is_empty()) {
                serial_println!("  {}", line);
            }
            serial_println!("linux_shell::interactive_session...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 120_000,
            "the interactive shell session did not complete (out: {:?})",
            core::str::from_utf8(&blos::linux::tap()).unwrap_or("<binary>")
        );
        user::reap_dead();
        sched::thread::yield_now();
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
