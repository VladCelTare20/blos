//! Interrupt Descriptor Table, CPU-exception handlers, and hardware IRQ handlers.

use crate::config::{PIC_1_OFFSET, PIC_2_OFFSET};
use crate::{gdt, println};
use core::sync::atomic::{AtomicU64, Ordering};
use lazy_static::lazy_static;
use pic8259::ChainedPics;
use spin::Mutex;
use x86_64::instructions::port::Port;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame};

/// Master/slave 8259 command ports, and the OCW3/OCW2 opcodes for reading the
/// In-Service Register and issuing a manual End-Of-Interrupt.
const PIC1_COMMAND: u16 = 0x20;
const PIC2_COMMAND: u16 = 0xA0;
const OCW3_READ_ISR: u8 = 0x0B;
const OCW2_EOI: u8 = 0x20;

/// The chained master/slave 8259 PICs, remapped to the offsets from [`crate::config`].
pub static PICS: Mutex<ChainedPics> =
    // SAFETY: the configured offsets sit clear of the CPU exception vectors; wrong
    // offsets are the only hazard when constructing this, and config enforces ≥ 32.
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
        // Spurious IRQ7 (master) and IRQ15 (slave) can occur on real hardware; without
        // handlers they would escalate to a double fault.
        idt[PIC_1_OFFSET + 7].set_handler_fn(spurious_master_handler);
        idt[PIC_2_OFFSET + 7].set_handler_fn(spurious_slave_handler);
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

/// Read a PIC's In-Service Register (which IRQs it is actively servicing) via OCW3.
fn read_pic_isr(command_port: u16) -> u8 {
    let mut port: Port<u8> = Port::new(command_port);
    // SAFETY: `command_port` is a PIC command port; writing OCW3 selects the ISR and the
    // following read returns it. Called only from IRQ context (interrupts disabled), so
    // the select/read pair is never interleaved with other PIC access.
    unsafe {
        port.write(OCW3_READ_ISR);
        port.read()
    }
}

/// Spurious IRQ7 on the master PIC. A genuine IRQ7 sets ISR bit 7; a spurious one does
/// not and must NOT be acknowledged (sending an EOI would drop a later real interrupt).
extern "x86-interrupt" fn spurious_master_handler(_stack_frame: InterruptStackFrame) {
    if read_pic_isr(PIC1_COMMAND) & (1 << 7) != 0 {
        // SAFETY: a real IRQ7 is in service on the master; EOI it.
        unsafe {
            PICS.lock().notify_end_of_interrupt(PIC_1_OFFSET + 7);
        }
    }
}

/// Spurious IRQ15 on the slave PIC. A genuine IRQ15 sets the slave ISR bit 7 and needs a
/// full EOI; a spurious one still arrived via the master's cascade (IRQ2), so only the
/// master is acknowledged.
extern "x86-interrupt" fn spurious_slave_handler(_stack_frame: InterruptStackFrame) {
    if read_pic_isr(PIC2_COMMAND) & (1 << 7) != 0 {
        // SAFETY: a real IRQ15 is in service; EOI both slave and master.
        unsafe {
            PICS.lock().notify_end_of_interrupt(PIC_2_OFFSET + 7);
        }
    } else {
        // SAFETY: spurious IRQ15 — acknowledge only the master's cascade line (IRQ2).
        unsafe {
            Port::<u8>::new(PIC1_COMMAND).write(OCW2_EOI);
        }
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
