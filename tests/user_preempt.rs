//! Integration test: **preemptible userspace**. A ring-3 program spins a long busy loop making
//! no syscalls, so the only way it can leave ring 3 is the LAPIC timer forcing a context switch.
//! It runs as a scheduler thread alongside the boot context (thread 0). If ring-3 preemption
//! works, thread 0 keeps advancing its counter *while the user program is still spinning*; if it
//! didn't, the spinner would monopolize the core until it finished. We check both that thread 0
//! made progress during the spin and that the program eventually exited with its code.
#![no_std]
#![no_main]

use blos::process::Process;
use blos::{acpi, allocator, apic, exit_qemu, interrupts, memory, sched, user};
use blos::{serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::VirtAddr;

static COUNTER: AtomicU64 = AtomicU64::new(0);
const SPIN_ITERS: u64 = 20_000_000;
const USER_EXIT: u8 = 55;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("user_preempt::ring3_program_is_preempted...\t");

    blos::init();
    let phys_offset = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_offset)) };
    let mut fa = unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut fa).expect("heap init failed");
    let acpi = acpi::discover_at(phys_offset, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut fa);
    x86_64::instructions::interrupts::enable();

    // Load a pure ring-3 spinner into its own address space and hand it to the scheduler.
    let base = user::DEMO_LOAD_ADDR;
    let elf = user::demo_spin(base, SPIN_ITERS, USER_EXIT, b"[user] spin done, exiting\n");
    memory::install_global(mapper, fa, phys_offset);
    let proc = memory::with_global(|_m, fa, phys| Process::load(&elf, fa, phys))
        .expect("global mem")
        .expect("load spinner");

    sched::thread::init_current();
    proc.spawn(); // becomes a preemptible userspace thread
    sched::thread::enable_preemption();

    let apic_id = apic::local::id() as u8;
    let (_, preempt_start) = sched::thread::thread_stats(apic_id);
    let tick_start = interrupts::TICKS.load(Ordering::Relaxed);

    loop {
        COUNTER.fetch_add(1, Ordering::Relaxed);

        // The user program finished (it can only reach `exit` by running in ring 3).
        if user::last_user_exit() == USER_EXIT as u64 {
            let counted = COUNTER.load(Ordering::Relaxed);
            let (_, preemptions) = sched::thread::thread_stats(apic_id);
            let forced = preemptions.wrapping_sub(preempt_start);
            // Thread 0 must have run *during* the spin — impossible unless the timer preempted
            // the ring-3 program — and the timer must have forced context switches.
            assert!(
                counted > 5000,
                "thread 0 barely ran ({counted}) — ring-3 program was not preempted"
            );
            assert!(forced > 0, "no timer-forced preemptions occurred");
            serial_println!();
            serial_println!(
                "  user exited {USER_EXIT}; thread 0 advanced {counted} with {forced} preemptions during the spin"
            );
            serial_println!("user_preempt::ring3_program_is_preempted...\t[ok]");
            exit_qemu(QemuExitCode::Success);
        }

        // Liveness backstop: bounded by timer ticks so a wedge fails instead of hanging.
        if interrupts::TICKS
            .load(Ordering::Relaxed)
            .wrapping_sub(tick_start)
            > 20_000
        {
            panic!("user program never exited: ring-3 preemption or scheduling failed");
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
