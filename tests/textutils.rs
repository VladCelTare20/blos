//! Integration test: the **text coreutils** (`grep`, `wc`, `sort`, `head`, `tail`, `uniq`, `cp`),
//! driven the way a user would — through `/bin/sh -c` with redirection and a pipe. We seed a small
//! file, run each command capturing its output to a file, and assert on the bytes. This exercises
//! the whole stack at once: the shell's parsing, spawn+wait, fd redirection, pipes, and the
//! programs' own logic over the file-descriptor layer.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, fs, memory, percpu, sched, smp, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

/// Run one `sh -c <cmd>` and assert it exited cleanly (grep returns 1 on no-match, but every
/// command here is expected to succeed).
fn sh(cmd: &str) {
    let code = user::run_program("/bin/sh", cmd).expect("run sh");
    assert_eq!(code, 0, "command failed ({code}): {cmd}");
}

/// Assert a file's contents.
fn expect(path: &str, want: &[u8]) {
    let got = fs::read(path).unwrap_or_else(|_| panic!("missing output {path}"));
    assert_eq!(got, want, "wrong output at {path}");
}

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("textutils::coreutils_through_the_shell...\t");

    blos::init();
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
    blos::userland::install();

    fs::mkdir_all("/tmp").expect("mkdir /tmp");
    fs::write("/tmp/data", b"banana\napple\napple\ncherry\n").expect("seed");

    serial_println!();

    // grep — lines containing "app".
    sh("sh -c grep app /tmp/data > /tmp/o_grep");
    expect("/tmp/o_grep", b"apple\napple\n");

    // wc — 4 lines, 4 words, 26 bytes.
    sh("sh -c wc /tmp/data > /tmp/o_wc");
    expect("/tmp/o_wc", b"4 4 26\n");

    // sort — byte-lexicographic.
    sh("sh -c sort /tmp/data > /tmp/o_sort");
    expect("/tmp/o_sort", b"apple\napple\nbanana\ncherry\n");

    // head / tail — first / last two lines.
    sh("sh -c head 2 /tmp/data > /tmp/o_head");
    expect("/tmp/o_head", b"banana\napple\n");
    sh("sh -c tail 2 /tmp/data > /tmp/o_tail");
    expect("/tmp/o_tail", b"apple\ncherry\n");

    // A real pipeline: sort | uniq removes all duplicates.
    sh("sh -c sort /tmp/data | uniq > /tmp/o_uniq");
    expect("/tmp/o_uniq", b"apple\nbanana\ncherry\n");

    // cp — byte-exact copy.
    sh("sh -c cp /tmp/data /tmp/data2");
    expect("/tmp/data2", b"banana\napple\napple\ncherry\n");

    serial_println!("  grep/wc/sort/head/tail/uniq/cp all correct via sh pipelines + redirection");
    serial_println!("textutils::coreutils_through_the_shell...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
