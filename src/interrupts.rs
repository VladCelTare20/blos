//! Interrupt Descriptor Table and CPU-exception handlers.

use crate::{gdt, println};
use lazy_static::lazy_static;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame};

lazy_static! {
    static ref IDT: InterruptDescriptorTable = {
        let mut idt = InterruptDescriptorTable::new();
        idt.breakpoint.set_handler_fn(breakpoint_handler);
        // SAFETY: DOUBLE_FAULT_IST_INDEX is a valid, reserved IST slot initialized in
        // gdt.rs; routing the double-fault handler to it gives it a fresh stack.
        unsafe {
            idt.double_fault
                .set_handler_fn(double_fault_handler)
                .set_stack_index(gdt::DOUBLE_FAULT_IST_INDEX);
        }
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

#[cfg(test)]
mod tests {
    #[test_case]
    fn breakpoint_exception_returns() {
        // Executing int3 with the IDT loaded must invoke the handler and return here;
        // if the handler were missing or wrong, the CPU would double/triple fault.
        x86_64::instructions::interrupts::int3();
    }
}
