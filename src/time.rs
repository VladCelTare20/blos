//! Wall-clock time from the CMOS real-time clock, as a Unix timestamp.
//!
//! Reading the RTC ([`now_unix`]) latches the current UTC date/time from the CMOS registers
//! (handling BCD encoding and the update-in-progress flag), and [`civil_to_unix`] converts a
//! `(year, month, day, hour, minute, second)` tuple to seconds since the Unix epoch with a
//! branch-free days-from-civil algorithm. The conversion is pure and unit-tested; the register
//! reads are the only hardware-touching part.

use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::instructions::port::Port;

/// A broken-down UTC time read from the RTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

/// Cached Unix seconds captured at boot, paired with the TSC at that moment, so wall-clock time
/// can be derived cheaply (no RTC read) as `boot_unix + (now_tsc - boot_tsc)/tsc_hz`.
static BOOT_UNIX: AtomicU64 = AtomicU64::new(0);
static BOOT_TSC: AtomicU64 = AtomicU64::new(0);

/// Read one CMOS register `reg` (via the 0x70/0x71 index/data ports).
///
/// # Safety
/// Touches the CMOS I/O ports; must not race another CMOS access.
unsafe fn cmos_read(reg: u8) -> u8 {
    let mut index: Port<u8> = Port::new(0x70);
    let mut data: Port<u8> = Port::new(0x71);
    index.write(reg);
    data.read()
}

fn bcd_to_bin(v: u8) -> u8 {
    (v & 0x0F) + ((v >> 4) * 10)
}

/// Read the RTC, retrying until two consecutive reads agree (so no update lands mid-read).
pub fn read_rtc() -> DateTime {
    // SAFETY: single-threaded early access; the update-in-progress poll avoids torn reads.
    unsafe {
        let read_once = || DateTime {
            second: cmos_read(0x00),
            minute: cmos_read(0x02),
            hour: cmos_read(0x04),
            day: cmos_read(0x07),
            month: cmos_read(0x08),
            year: cmos_read(0x09) as u16,
        };
        // Wait out any in-progress update, read, then read again and compare.
        let mut prev;
        loop {
            while cmos_read(0x0A) & 0x80 != 0 {}
            prev = read_once();
            while cmos_read(0x0A) & 0x80 != 0 {}
            let now = read_once();
            if prev == now {
                break;
            }
        }
        let status_b = cmos_read(0x0B);
        let is_binary = status_b & 0x04 != 0;
        let is_24h = status_b & 0x02 != 0;

        let mut t = prev;
        if !is_binary {
            t.second = bcd_to_bin(t.second);
            t.minute = bcd_to_bin(t.minute);
            let pm = t.hour & 0x80 != 0;
            t.hour = bcd_to_bin(t.hour & 0x7F);
            if !is_24h && pm {
                t.hour = (t.hour % 12) + 12;
            } else if !is_24h && t.hour == 12 {
                t.hour = 0;
            }
            t.day = bcd_to_bin(t.day);
            t.month = bcd_to_bin(t.month);
            t.year = bcd_to_bin(t.year as u8) as u16;
        }
        // The RTC year register is 2-digit; assume 21st century.
        t.year += 2000;
        t
    }
}

/// Days from the Unix epoch (1970-01-01) to `y-m-d`, via Howard Hinnant's days-from-civil
/// algorithm. Works for any proleptic-Gregorian date; `m` in 1..=12.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146097 + doe - 719468
}

/// Convert a UTC civil date/time to seconds since the Unix epoch.
pub fn civil_to_unix(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> u64 {
    let days = days_from_civil(year as i64, month as i64, day as i64);
    let secs = days * 86400 + (hour as i64) * 3600 + (minute as i64) * 60 + second as i64;
    secs.max(0) as u64
}

impl DateTime {
    /// Seconds since the Unix epoch for this UTC date/time.
    pub fn to_unix(&self) -> u64 {
        civil_to_unix(
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
        )
    }
}

fn tsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Latch the boot wall-clock: read the RTC once and pair it with the TSC. Call after the TSC is
/// calibrated so [`now_unix`] can advance cheaply without further RTC reads.
pub fn init() {
    BOOT_UNIX.store(read_rtc().to_unix(), Ordering::SeqCst);
    BOOT_TSC.store(tsc(), Ordering::SeqCst);
}

/// Current wall-clock time as seconds since the Unix epoch (boot RTC + elapsed TSC).
pub fn now_unix() -> u64 {
    let hz = crate::apic::tsc_hz();
    let base = BOOT_UNIX.load(Ordering::Relaxed);
    if hz == 0 {
        return base;
    }
    base + tsc().wrapping_sub(BOOT_TSC.load(Ordering::Relaxed)) / hz
}

/// Split a Unix timestamp back into a UTC [`DateTime`] (inverse of [`DateTime::to_unix`]).
pub fn unix_to_civil(secs: u64) -> DateTime {
    let days = (secs / 86400) as i64;
    let rem = (secs % 86400) as u32;
    // Inverse days-from-civil.
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    DateTime {
        year: (if m <= 2 { y + 1 } else { y }) as u16,
        month: m as u8,
        day: d as u8,
        hour: (rem / 3600) as u8,
        minute: (rem % 3600 / 60) as u8,
        second: (rem % 60) as u8,
    }
}

#[cfg(test)]
mod tests {
    use super::{bcd_to_bin, civil_to_unix, unix_to_civil};

    #[test_case]
    fn bcd_decodes() {
        assert_eq!(bcd_to_bin(0x00), 0);
        assert_eq!(bcd_to_bin(0x09), 9);
        assert_eq!(bcd_to_bin(0x23), 23);
        assert_eq!(bcd_to_bin(0x59), 59);
    }

    #[test_case]
    fn civil_to_unix_known_epochs() {
        assert_eq!(civil_to_unix(1970, 1, 1, 0, 0, 0), 0);
        assert_eq!(civil_to_unix(1970, 1, 1, 0, 0, 1), 1);
        assert_eq!(civil_to_unix(2000, 1, 1, 0, 0, 0), 946_684_800);
        assert_eq!(civil_to_unix(2021, 1, 1, 0, 0, 0), 1_609_459_200);
        // A leap day.
        assert_eq!(civil_to_unix(2020, 2, 29, 12, 0, 0), 1_582_977_600);
    }

    #[test_case]
    fn unix_civil_roundtrip() {
        for &secs in &[0u64, 1, 946_684_800, 1_609_459_200, 1_752_800_000] {
            assert_eq!(unix_to_civil(secs).to_unix(), secs);
        }
        let dt = unix_to_civil(1_609_459_200);
        assert_eq!((dt.year, dt.month, dt.day), (2021, 1, 1));
    }
}
