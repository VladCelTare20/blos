//! APIC subsystem: replaces the legacy 8259 PIC with the Local APIC (per-core timer +
//! EOI + IPIs) and the IO-APIC (device IRQ routing). This is the interrupt substrate SMP
//! is built on.

pub mod io_apic;
pub mod local;

use crate::acpi::AcpiInfo;
use crate::interrupts::{KEYBOARD_VECTOR, SPURIOUS_VECTOR, TIMER_VECTOR};
use crate::memory;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use x86_64::structures::paging::{FrameAllocator, OffsetPageTable, Size4KiB};

/// Virtual addresses the LAPIC / IO-APIC MMIO pages are mapped to (kernel-managed high-band
/// device MMIO window, above the heap at 0xFFFF_C000_0000_0000).
const LAPIC_VIRT: u64 = 0xFFFF_D000_0000_0000;
const IOAPIC_VIRT: u64 = 0xFFFF_D000_0000_1000;

/// Target scheduler-tick / preemption frequency, per core.
const SCHED_HZ: u32 = 1000;

/// Calibrated LAPIC-timer initial count for one scheduler period (BSP-measured, shared by
/// all cores since their timers share the bus clock). Falls back to a safe default.
static CALIBRATED_COUNT: AtomicU32 = AtomicU32::new(1_000_000);
/// Calibrated TSC frequency (ticks/second); 0 until calibrated. For wall-clock time.
static TSC_HZ: AtomicU64 = AtomicU64::new(0);
/// TSC value captured at calibration, used as the uptime origin.
static BOOT_TSC: AtomicU64 = AtomicU64::new(0);
/// Which one-shot backend arms the (always tickless) scheduler tick: the TSC-deadline MSR
/// when the CPU has it (precise, no LAPIC counter), else the portable LAPIC one-shot counter.
/// Set by the BSP; read by every core (the feature is uniform across a homogeneous machine).
static USE_TSC_DEADLINE: AtomicBool = AtomicBool::new(false);
/// TSC cycles per scheduler tick, for re-arming the TSC-deadline timer (0 until calibrated).
static PERIOD_TSC: AtomicU64 = AtomicU64::new(0);

pub use local::eoi;

fn rdtsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// TSC ticks per second (0 until calibrated) — the wall-clock reference for uptime.
pub fn tsc_hz() -> u64 {
    TSC_HZ.load(Ordering::Relaxed)
}

/// Whether the (always tickless) scheduler tick arms via the TSC-deadline MSR rather than the
/// portable LAPIC one-shot counter.
pub fn in_tsc_deadline_mode() -> bool {
    USE_TSC_DEADLINE.load(Ordering::Relaxed)
}

/// Seconds since calibration, from the calibrated TSC (0 if not yet calibrated).
pub fn uptime_seconds() -> u64 {
    let hz = TSC_HZ.load(Ordering::Relaxed);
    if hz == 0 {
        return 0;
    }
    rdtsc().wrapping_sub(BOOT_TSC.load(Ordering::Relaxed)) / hz
}

/// Calibrate the LAPIC timer and TSC against the PIT (channel 2, polled). BSP only, run
/// before interrupts are enabled. Stores the per-period LAPIC count + the TSC frequency.
fn calibrate() {
    use x86_64::instructions::port::Port;
    const PIT_HZ: u32 = 1_193_182;
    const MS: u32 = 10;
    let pit_count: u16 = ((PIT_HZ / 1000) * MS) as u16;

    // SAFETY: standard PIT channel-2 one-shot programming, polled via port 0x61 bit 5.
    let (lapic_ticks, tsc_ticks) = unsafe {
        let mut port61: Port<u8> = Port::new(0x61);
        let v = (port61.read() & 0xFC) | 0x01; // gate on, speaker off
        port61.write(v);
        Port::<u8>::new(0x43).write(0b1011_0000); // ch2, lo/hi, mode 0, binary
        let mut ch2: Port<u8> = Port::new(0x42);
        ch2.write((pit_count & 0xFF) as u8);
        ch2.write((pit_count >> 8) as u8);
        let v = port61.read() & 0xFE; // restart counter: toggle gate low then high
        port61.write(v);
        port61.write(v | 0x01);

        local::start_calibration_countdown();
        let tsc_start = rdtsc();
        while port61.read() & 0x20 == 0 {} // wait for terminal count (OUT2 high)
        let lapic_end = local::timer_current();
        let tsc_end = rdtsc();
        (u32::MAX - lapic_end, tsc_end - tsc_start)
    };

    let count = (lapic_ticks / MS) * (1000 / SCHED_HZ);
    CALIBRATED_COUNT.store(count.max(1), Ordering::SeqCst);
    let tsc_hz = tsc_ticks * (1000 / MS) as u64;
    TSC_HZ.store(tsc_hz, Ordering::SeqCst);
    PERIOD_TSC.store((tsc_hz / SCHED_HZ as u64).max(1), Ordering::SeqCst);
    BOOT_TSC.store(rdtsc(), Ordering::SeqCst);
    // The scheduler tick is always a re-armed one-shot (so an idle core can simply stop
    // arming — tickless — instead of taking interrupts it has no use for). Prefer the precise
    // TSC-deadline MSR when the CPU exposes it; otherwise the portable LAPIC one-shot counter,
    // which every LAPIC (and every TCG guest) supports.
    USE_TSC_DEADLINE.store(
        local::cpu_supports_tsc_deadline() && tsc_hz > 0,
        Ordering::SeqCst,
    );
}

/// Start this core's tickless one-shot scheduler tick, one period out, using the backend the
/// BSP selected. Every core calls this once, after `calibrate` has published the choice.
fn start_scheduler_timer() {
    if USE_TSC_DEADLINE.load(Ordering::SeqCst) {
        let deadline = rdtsc() + PERIOD_TSC.load(Ordering::Relaxed);
        local::start_timer_tsc_deadline(TIMER_VECTOR, deadline);
    } else {
        local::start_timer_oneshot(TIMER_VECTOR, CALIBRATED_COUNT.load(Ordering::Relaxed));
    }
}

/// Re-arm the scheduler tick for one more period. Called from the timer IRQ *before* it may
/// context-switch, so the thread switched to is still preempted on schedule. Not calling it
/// leaves the one-shot timer stopped — that is how an idle core goes tickless.
pub fn timer_rearm() {
    if USE_TSC_DEADLINE.load(Ordering::Relaxed) {
        local::arm_tsc_deadline(rdtsc() + PERIOD_TSC.load(Ordering::Relaxed));
    } else {
        local::rearm_oneshot(CALIBRATED_COUNT.load(Ordering::Relaxed));
    }
}

/// Bring up the APIC on the bootstrap processor: map the MMIO pages, retire the 8259 PIC,
/// enable the LAPIC, route the keyboard through the IO-APIC, and start the LAPIC timer.
/// The caller enables interrupts afterwards.
pub fn init(
    acpi: &AcpiInfo,
    mapper: &mut OffsetPageTable,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
) {
    memory::map_mmio(mapper, frame_allocator, acpi.local_apic_addr, LAPIC_VIRT);
    memory::map_mmio(mapper, frame_allocator, acpi.io_apic_addr, IOAPIC_VIRT);
    local::set_base(LAPIC_VIRT);
    io_apic::set_base(IOAPIC_VIRT);
    // Switch to x2APIC (MSR access) if the CPU supports it; otherwise stay on the mapped
    // xAPIC page. Every later register access is routed by whichever mode this selects.
    local::init_mode();

    // Remap the legacy PIC clear of the exception vectors, then fully mask it so only the
    // APIC delivers interrupts from here on.
    let mut pics = unsafe { pic8259::ChainedPics::new(32, 40) };
    // SAFETY: standard PIC init sequence followed immediately by masking every line.
    unsafe {
        pics.initialize();
        pics.disable();
    }

    local::enable(SPURIOUS_VECTOR);
    io_apic::set_irq(1, KEYBOARD_VECTOR, local::id() as u8);
    calibrate();
    crate::time::init();
    crate::power::init();
    start_scheduler_timer();
}

/// Enable the LAPIC on an Application Processor and start its timer using the
/// BSP-calibrated count.
pub fn init_ap() {
    // x2APIC mode is per-core hardware state, so each AP must enable it on itself.
    local::init_mode();
    local::enable(SPURIOUS_VECTOR);
    crate::power::init();
    start_scheduler_timer();
}
