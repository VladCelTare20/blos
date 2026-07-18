//! Interrupt Descriptor Table, CPU-exception handlers, and hardware IRQ handlers.

use crate::{gdt, println};
use core::sync::atomic::{AtomicU64, Ordering};
use lazy_static::lazy_static;
use pic8259::ChainedPics;
use spin::Mutex;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame};

/// Remapped 8259 PIC vector offsets. Vectors 0..31 are reserved for CPU exceptions,
/// so the master PIC is remapped to 32 and the slave to 40.
pub const PIC_1_OFFSET: u8 = 32;
pub const PIC_2_OFFSET: u8 = PIC_1_OFFSET + 8;

/// The chained master/slave 8259 PICs.
pub static PICS: Mutex<ChainedPics> =
    // SAFETY: 32/40 sit clear of the CPU exception vectors; wrong offsets are the only
    // hazard when constructing this, and these are correct.
    Mutex::new(unsafe { ChainedPics::new(PIC_1_OFFSET, PIC_2_OFFSET) });

/// Monotonic timer tick counter (IRQ0). Read by the shell's `uptime` command.
pub static TICKS: AtomicU64 = AtomicU64::new(0);

/// Hardware IRQ vector numbers within the remapped PIC range.
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum InterruptIndex {
    Timer = PIC_1_OFFSET,
    Keyboard,
}

impl InterruptIndex {
    fn as_u8(self) -> u8 {
        self as u8
    }
}

lazy_static! {
    static ref IDT: InterruptDescriptorTable = {
        let mut idt = InterruptDescriptorTable::new();
        idt.breakpoint.set_handler_fn(breakpoint_handler);
        // SAFETY: DOUBLE_FAULT_IST_INDEX is the valid IST slot set up by gdt::init().
        unsafe {
            idt.double_fault
                .set_handler_fn(double_fault_handler)
                .set_stack_index(gdt::DOUBLE_FAULT_IST_INDEX);
        }
        idt[InterruptIndex::Timer.as_u8()].set_handler_fn(timer_interrupt_handler);
        idt[InterruptIndex::Keyboard.as_u8()].set_handler_fn(keyboard_interrupt_handler);
        idt
    };
}

/// Load the IDT into the CPU. Safe to call once, early in `init()`.
pub fn init_idt() {
    IDT.load();
}

extern "x86-interrupt" fn breakpoint_handler(stack_frame: InterruptStackFrame) {
    println!("EXCEPTION: BREAKPOINT\n{:#?}", stack_frame);
}

extern "x86-interrupt" fn double_fault_handler(
    stack_frame: InterruptStackFrame,
    _error_code: u64,
) -> ! {
    panic!("EXCEPTION: DOUBLE FAULT\n{:#?}", stack_frame);
}

extern "x86-interrupt" fn timer_interrupt_handler(_stack_frame: InterruptStackFrame) {
    TICKS.fetch_add(1, Ordering::Relaxed);
    // SAFETY: the timer IRQ is the one being serviced; signalling its EOI is required.
    unsafe {
        PICS.lock()
            .notify_end_of_interrupt(InterruptIndex::Timer.as_u8());
    }
}

extern "x86-interrupt" fn keyboard_interrupt_handler(_stack_frame: InterruptStackFrame) {
    use x86_64::instructions::port::Port;

    // SAFETY: 0x60 is the PS/2 data port; reading it retrieves and acknowledges the byte.
    let scancode: u8 = unsafe { Port::new(0x60).read() };
    // Hand off to the async layer — the handler itself stays allocation-free and quick.
    crate::task::keyboard::add_scancode(scancode);

    // SAFETY: the keyboard IRQ is the one being serviced; signalling its EOI is required.
    unsafe {
        PICS.lock()
            .notify_end_of_interrupt(InterruptIndex::Keyboard.as_u8());
    }
}

#[cfg(test)]
mod tests {
    use super::TICKS;
    use core::sync::atomic::Ordering;

    #[test_case]
    fn breakpoint_exception_returns() {
        // With the IDT loaded, int3 must invoke the handler and return here.
        x86_64::instructions::interrupts::int3();
    }

    #[test_case]
    fn timer_interrupt_keeps_ticking() {
        // init() (run before test_main) enabled interrupts and the PIC timer, so the
        // tick counter must advance. Bounded so a dead timer fails instead of hanging.
        let start = TICKS.load(Ordering::SeqCst);
        for _ in 0..10_000 {
            if TICKS.load(Ordering::SeqCst) > start {
                return;
            }
            x86_64::instructions::hlt();
        }
        panic!("timer IRQ never fired");
    }
}
