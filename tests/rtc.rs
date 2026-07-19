//! Integration test: the CMOS real-time clock reads a sane wall-clock date, and the derived
//! Unix clock advances. QEMU seeds its RTC from the host's UTC time, so the year is current.
#![no_std]
#![no_main]

use blos::QemuExitCode;
use blos::{acpi, allocator, apic, exit_qemu, memory, serial_print, serial_println, time};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

fn rdtsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("rtc::wall_clock_is_sane_and_advances...\t");

    blos::init();
    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset.into_option().unwrap());
    let mut mapper = unsafe { memory::init(phys_mem_offset) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap init failed");
    let acpi = acpi::discover_at(
        boot_info.physical_memory_offset.into_option().unwrap(),
        boot_info.rsdp_addr.into_option(),
    )
    .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut frame_allocator); // calibrates TSC + latches the RTC

    let dt = time::read_rtc();
    // A plausible UTC calendar reading.
    assert!(
        (2024..2100).contains(&dt.year),
        "implausible RTC year {}",
        dt.year
    );
    assert!((1..=12).contains(&dt.month), "bad month {}", dt.month);
    assert!((1..=31).contains(&dt.day), "bad day {}", dt.day);
    assert!(dt.hour < 24 && dt.minute < 60 && dt.second < 60, "bad time");

    // The RTC reading and the TSC-derived clock agree to within a second or two.
    let from_rtc = dt.to_unix();
    let from_clock = time::now_unix();
    assert!(
        from_clock.abs_diff(from_rtc) <= 2,
        "RTC {from_rtc} vs derived clock {from_clock} disagree"
    );

    // The derived clock advances across a >1s wall-clock delay.
    let t0 = time::now_unix();
    let hz = apic::tsc_hz();
    let start = rdtsc();
    while rdtsc().wrapping_sub(start) < hz + hz / 5 {
        core::hint::spin_loop();
    }
    let t1 = time::now_unix();
    assert!(t1 > t0, "wall clock did not advance ({t0} -> {t1})");

    serial_println!();
    serial_println!(
        "  RTC: {:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC (unix {from_rtc}); clock advanced {t0}->{t1}",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    );
    serial_println!("rtc::wall_clock_is_sane_and_advances...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
