//! Centralized, customization-friendly kernel configuration.
//!
//! Every knob here is a compile-time constant, so retuning the console colors or the
//! heap size is a one-line edit with zero runtime cost. Optional subsystems are toggled
//! by Cargo features (see `Cargo.toml`):
//!
//! - `shell` (default): run the interactive shell; without it the kernel just echoes keys.
//! - `serial-log` (default): emit boot diagnostics over the serial port.

use crate::vga_buffer::{Color, ColorCode};

/// Default console text color (foreground on background).
pub const DEFAULT_VGA_COLOR: ColorCode = ColorCode::new(Color::Yellow, Color::Black);

/// Master PIC vector offset. Must be ≥ 32 to clear the CPU exception vectors (0..31).
pub const PIC_1_OFFSET: u8 = 32;
/// Slave PIC vector offset (master + 8).
pub const PIC_2_OFFSET: u8 = PIC_1_OFFSET + 8;

/// Virtual address at which the kernel heap begins (kernel-managed high band, shared into
/// every process; above the bootloader's dynamic ceiling of 0xFFFF_C000_0000_0000).
pub const HEAP_START: usize = 0xFFFF_C000_0000_0000;
/// Kernel heap size in bytes. Sized for many cores' per-CPU stacks/tables, preemptive
/// thread stacks, and the scheduler's task allocations. (Cheap now the frame allocator
/// is O(1).)
pub const HEAP_SIZE: usize = 16 * 1024 * 1024;
