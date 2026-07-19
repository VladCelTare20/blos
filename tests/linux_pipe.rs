//! Integration test: **shell pipelines** on BlOS (P6). Boots the `bsh` shell + coreutils and types
//! `echo pipeworks | cat`, so `echo`'s stdout flows through an anonymous `pipe2` into `cat`'s stdin
//! and back out — exercising the kernel's real pipe (blocking `read`/`write`, refcounted ends, EOF
//! when the writer closes). Passes when `pipeworks` (cat's output, sourced only from the pipe)
//! appears.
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
        b'c' => 0x2E,
        b'e' => 0x12,
        b'h' => 0x23,
        b'i' => 0x17,
        b'k' => 0x25,
        b'o' => 0x18,
        b'p' => 0x19,
        b'r' => 0x13,
        b's' => 0x1F,
        b't' => 0x14,
        b'w' => 0x11,
        b'x' => 0x2D,
        b' ' => 0x39,
        b'\n' => 0x1C,
        _ => 0,
    }
}

const LSHIFT_DOWN: u8 = 0x2A;
const LSHIFT_UP: u8 = 0xAA;
const BACKSLASH: u8 = 0x2B; // Shift+'\' = '|'

fn type_str(s: &str) {
    for &b in s.as_bytes() {
        if b == b'|' {
            task::keyboard::inject_scancode(LSHIFT_DOWN);
            task::keyboard::inject_scancode(BACKSLASH);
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
    serial_print!("linux_pipe::shell_pipeline...\t");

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

    fs::mkdir_all("/bin").expect("mkdir /bin");
    fs::write("/bin/bsh", LINUX_BSH).expect("stage /bin/bsh");
    for applet in ["echo", "cat"] {
        let mut path = alloc::string::String::from("/bin/");
        path.push_str(applet);
        fs::write(&path, LINUX_COREUTILS).expect("stage applet");
    }

    type_str("echo pipeworks | cat\n");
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
        if find(&out, b"pipeworks") {
            let text = core::str::from_utf8(&out).unwrap_or("<binary>");
            for line in text.lines().filter(|l| !l.is_empty()) {
                serial_println!("  {}", line);
            }
            serial_println!("linux_pipe::shell_pipeline...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }
        assert!(
            interrupts::TICKS
                .load(Ordering::Relaxed)
                .wrapping_sub(tick_start)
                < 120_000,
            "the shell pipeline did not complete (out: {:?})",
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
