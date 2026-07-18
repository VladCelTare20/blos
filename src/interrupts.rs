//! Interrupt Descriptor Table, CPU-exception handlers, and hardware IRQ handlers.

use crate::{gdt, print, println};
use core::sync::atomic::{AtomicU64, Ordering};
use lazy_static::lazy_static;
use pc_keyboard::{layouts, DecodedKey, HandleControl, Keyboard, ScancodeSet1};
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

lazy_static! {
    /// Stateful scancode decoder for the US 104-key layout (scancode set 1).
    static ref KEYBOARD: Mutex<Keyboard<layouts::Us104Key, ScancodeSet1>> = Mutex::new(
        Keyboard::new(ScancodeSet1::new(), layouts::Us104Key, HandleControl::Ignore)
    );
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

    let mut keyboard = KEYBOARD.lock();
    // SAFETY: 0x60 is the PS/2 data port; reading it retrieves and acknowledges the byte.
    let scancode: u8 = unsafe { Port::new(0x60).read() };
    if let Ok(Some(key_event)) = keyboard.add_byte(scancode) {
        if let Some(key) = keyboard.process_keyevent(key_event) {
            match key {
                DecodedKey::Unicode(character) => print!("{}", character),
                DecodedKey::RawKey(key) => print!("{:?}", key),
            }
        }
    }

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

    #[test_case]
    fn scancode_set1_decodes_letter_a() {
        use pc_keyboard::{layouts, DecodedKey, HandleControl, Keyboard, ScancodeSet1};
        let mut keyboard =
            Keyboard::new(ScancodeSet1::new(), layouts::Us104Key, HandleControl::Ignore);
        // 0x1E is the make (press) code for the 'a' key in scancode set 1.
        let event = keyboard
            .add_byte(0x1E)
            .expect("valid scancode")
            .expect("a key event");
        let decoded = keyboard.process_keyevent(event).expect("a decoded key");
        assert_eq!(decoded, DecodedKey::Unicode('a'));
    }
}
