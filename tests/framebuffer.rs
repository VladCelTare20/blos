//! Integration test: the **framebuffer console**. Under UEFI the bootloader hands the kernel a
//! linear framebuffer instead of the legacy VGA text buffer. We install the console over it and
//! prove it actually renders by reading pixels back:
//!
//!   * after `init` the screen is cleared to the background color,
//!   * writing a glyph lights up foreground pixels inside its character cell,
//!   * an untouched region stays background,
//!   * `blit` (full-screen render) and heavy scrolling don't fault.
//!
//! Reading the framebuffer memory back is the ground truth: the glyphs really landed in video RAM.
#![no_std]
#![no_main]

use blos::{exit_qemu, serial_print, serial_println, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    serial_print!("framebuffer::renders_text...\t");
    blos::init();

    // Capture the framebuffer geometry and base pointer before handing it to the console.
    let fb = boot_info
        .framebuffer
        .take()
        .expect("no framebuffer from bootloader");
    let info = fb.info();
    let base = fb.buffer().as_ptr() as usize;
    let stride_bytes = info.stride * info.bytes_per_pixel;
    let bpp = info.bytes_per_pixel;
    let (w, h) = (info.width, info.height);

    // Read the color at a pixel as `0x00RRGGBB`-ish (byte order aside); background is 0, any lit
    // pixel is nonzero. We only need "is this pixel background or not".
    let read_px = |x: usize, y: usize| -> u32 {
        let off = base + y * stride_bytes + x * bpp;
        // SAFETY: within the mapped framebuffer; a volatile read of the pixel's low 3 bytes.
        (unsafe { core::ptr::read_volatile(off as *const u32) }) & 0x00FF_FFFF
    };

    blos::vga_buffer::init(fb); // clears to background and activates

    assert_eq!(
        read_px(0, 0),
        0,
        "console did not clear the framebuffer to background"
    );

    // Render a dense glyph and confirm foreground pixels appear inside cell (0,0) (16×16 at SCALE 2).
    blos::print!("W");
    let mut lit = 0usize;
    for y in 0..16 {
        for x in 0..16 {
            if read_px(x, y) != 0 {
                lit += 1;
            }
        }
    }
    assert!(
        lit > 8,
        "a glyph should light many foreground pixels (got {lit})"
    );

    // A far corner must remain background — proving we render only where we should.
    assert_eq!(
        read_px(w - 1, h - 1),
        0,
        "an untouched region must stay background"
    );

    // A full-screen blit and a burst of scrolling must not fault.
    let cells = [b'#'; 80 * 50];
    blos::vga_buffer::blit(&cells);
    let mut blit_lit = 0usize;
    for y in 0..16 {
        for x in 0..16 {
            if read_px(x, y) != 0 {
                blit_lit += 1;
            }
        }
    }
    assert!(
        blit_lit > 8,
        "blit should have rendered a glyph in the top-left cell"
    );
    for _ in 0..120 {
        blos::println!("scrolling the framebuffer console to force memory moves");
    }

    serial_println!();
    serial_println!(
        "  cleared, rendered a glyph ({lit} px), blitted, and scrolled — all in video RAM"
    );
    serial_println!("framebuffer::renders_text...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
