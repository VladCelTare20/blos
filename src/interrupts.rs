//! Interrupt Descriptor Table, CPU-exception handlers, and APIC-delivered IRQ handlers.

use crate::{gdt, println};
use core::sync::atomic::{AtomicU64, Ordering};
use lazy_static::lazy_static;
use x86_64::instructions::port::Port;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame, PageFaultErrorCode};

/// Interrupt vectors (freely chosen now that we deliver via the APIC, not the PIC).
pub const TIMER_VECTOR: u8 = 32;
pub const KEYBOARD_VECTOR: u8 = 33;
/// Inter-processor "wake" IPI: nudges a parked core out of `hlt` to re-check its queues.
pub const WAKE_VECTOR: u8 = 0x40;
/// LAPIC spurious-interrupt vector (Intel requires bits 0..3 set; 0xFF satisfies that).
pub const SPURIOUS_VECTOR: u8 = 0xFF;
/// Software-interrupt vector userspace uses to make syscalls (`int 0x80`).
pub const SYSCALL_VECTOR: u8 = 0x80;

/// Monotonic LAPIC-timer tick counter. Read by the shell's `uptime` command.
pub static TICKS: AtomicU64 = AtomicU64::new(0);

/// Per-core count of non-maskable interrupts received, by APIC id. The watchdog pokes a
/// wedged core with an NMI (which fires even with interrupts masked); a jump here proves the
/// poke landed.
pub static NMI_COUNT: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
/// Instruction pointer each core's last NMI interrupted, by APIC id — captures where a hung
/// core was stuck.
pub static NMI_LAST_RIP: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];

lazy_static! {
    static ref IDT: InterruptDescriptorTable = {
        let mut idt = InterruptDescriptorTable::new();
        idt.breakpoint.set_handler_fn(breakpoint_handler);
        idt.non_maskable_interrupt.set_handler_fn(nmi_handler);
        idt.general_protection_fault
            .set_handler_fn(general_protection_fault_handler);
        // CPU exceptions a ring-3 program can raise directly. Each handler kills only the offending
        // process on a ring-3 fault and panics on a ring-0 fault (a genuine kernel bug); without an
        // IDT entry a userspace `div`-by-0 / bad opcode would take the whole kernel down. #XM (SIMD
        // FP) became deliverable once `enable_sse` set CR4.OSXMMEXCPT.
        idt.divide_error.set_handler_fn(divide_error_handler); // #DE (vector 0)
        idt.invalid_opcode.set_handler_fn(invalid_opcode_handler); // #UD (vector 6)
        idt.device_not_available
            .set_handler_fn(device_not_available_handler); // #NM (vector 7)
        idt.simd_floating_point
            .set_handler_fn(simd_floating_point_handler); // #XM (vector 19)
        idt.page_fault.set_handler_fn(page_fault_handler);
        // SAFETY: DOUBLE_FAULT_IST_INDEX is the valid IST slot set up by gdt::init().
        unsafe {
            idt.double_fault
                .set_handler_fn(double_fault_handler)
                .set_stack_index(gdt::DOUBLE_FAULT_IST_INDEX);
        }
        idt[TIMER_VECTOR].set_handler_fn(timer_interrupt_handler);
        idt[KEYBOARD_VECTOR].set_handler_fn(keyboard_interrupt_handler);
        idt[WAKE_VECTOR].set_handler_fn(wake_ipi_handler);
        idt[SPURIOUS_VECTOR].set_handler_fn(spurious_interrupt_handler);
        // Syscall gate: an assembly stub, reachable from ring 3 (DPL=3) via `int 0x80`.
        // SAFETY: the address is our `syscall_entry` stub, which preserves the interrupt
        // frame and returns via `iretq`; DPL 3 is required so userspace can invoke it.
        unsafe {
            idt[SYSCALL_VECTOR]
                .set_handler_addr(x86_64::VirtAddr::new(crate::user::syscall_entry_addr()))
                .set_privilege_level(x86_64::PrivilegeLevel::Ring3);
        }
        idt
    };
}

/// Load the IDT into the CPU. Shared across all cores; safe to call once per core.
pub fn init_idt() {
    IDT.load();
}

extern "x86-interrupt" fn breakpoint_handler(stack_frame: InterruptStackFrame) {
    println!("EXCEPTION: BREAKPOINT\n{:#?}", stack_frame);
}

/// Non-maskable interrupt: fires even on a core running with interrupts masked, so the
/// watchdog uses it to reach a wedged core. Record the interrupted RIP + a receipt and return
/// (touches only atomics, so it can safely interrupt a lock holder). NMIs stay blocked until
/// the `iret` that ends this handler.
extern "x86-interrupt" fn nmi_handler(stack_frame: InterruptStackFrame) {
    let id = crate::apic::local::id() as usize;
    NMI_LAST_RIP[id].store(stack_frame.instruction_pointer.as_u64(), Ordering::Relaxed);
    NMI_COUNT[id].fetch_add(1, Ordering::Relaxed);
}

extern "x86-interrupt" fn double_fault_handler(
    stack_frame: InterruptStackFrame,
    _error_code: u64,
) -> ! {
    panic!("EXCEPTION: DOUBLE FAULT\n{:#?}", stack_frame);
}

/// Whether the CPU exception in `stack_frame` was taken while running in ring 3 (userspace). The
/// saved code-segment selector's RPL is 3 for a user fault and 0 for a kernel fault — the same
/// user-vs-kernel split the page-fault handler makes via the error code's `USER_MODE` bit. A ring-3
/// CPU exception is a userspace bug (kill the process); a ring-0 one is a kernel bug (panic).
fn from_ring3(stack_frame: &InterruptStackFrame) -> bool {
    stack_frame.code_segment.rpl() == x86_64::PrivilegeLevel::Ring3
}

/// Shared body for a no-error-code CPU exception (`#DE`/`#UD`/`#NM`/`#XM`): a ring-3 fault kills only
/// the offending process (via [`crate::user::on_user_fault`], which never returns); a ring-0 fault is
/// a genuine kernel bug → panic. `name` labels both paths.
fn cpu_exception(name: &str, stack_frame: InterruptStackFrame) -> ! {
    if from_ring3(&stack_frame) {
        crate::serial_println!(
            "USER FAULT: {} rip={:#x}",
            name,
            stack_frame.instruction_pointer.as_u64()
        );
        crate::user::on_user_fault();
    }
    panic!("EXCEPTION: {}\n{:#?}", name, stack_frame);
}

extern "x86-interrupt" fn general_protection_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    // A #GP from ring 3 (a userspace bug: bad segment, non-canonical address, privileged insn, …)
    // kills that process rather than the kernel; a #GP from ring 0 is a real kernel bug → panic.
    if from_ring3(&stack_frame) {
        crate::serial_println!(
            "USER FAULT: #GP (code {:#x}) rip={:#x}",
            error_code,
            stack_frame.instruction_pointer.as_u64()
        );
        crate::user::on_user_fault();
    }
    panic!(
        "EXCEPTION: GENERAL PROTECTION FAULT (code {:#x})\n{:#?}",
        error_code, stack_frame
    );
}

extern "x86-interrupt" fn divide_error_handler(stack_frame: InterruptStackFrame) {
    cpu_exception("#DE (divide error)", stack_frame)
}

extern "x86-interrupt" fn invalid_opcode_handler(stack_frame: InterruptStackFrame) {
    cpu_exception("#UD (invalid opcode)", stack_frame)
}

extern "x86-interrupt" fn device_not_available_handler(stack_frame: InterruptStackFrame) {
    cpu_exception("#NM (device not available)", stack_frame)
}

extern "x86-interrupt" fn simd_floating_point_handler(stack_frame: InterruptStackFrame) {
    cpu_exception("#XM (SIMD floating-point)", stack_frame)
}

extern "x86-interrupt" fn page_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: PageFaultErrorCode,
) {
    use x86_64::registers::control::Cr2;
    let cr2 = x86_64::VirtAddr::new(Cr2::read_raw());
    // Copy-on-write: a *write* to a *present* (protection-violation), read-only page might be a
    // forked page shared with a relative. If so, give the writer a private copy and retry — this
    // catches both a ring-3 write and a syscall writing to the process's COW buffer.
    if error_code.contains(PageFaultErrorCode::CAUSED_BY_WRITE)
        && error_code.contains(PageFaultErrorCode::PROTECTION_VIOLATION)
        && crate::process::cow_fault(cr2)
    {
        return;
    }
    // Otherwise: a fault in ring 3 (a userspace bug: W^X violation, wild pointer, …) kills that
    // process rather than the kernel; a fault in ring 0 is a real kernel bug → panic.
    if error_code.contains(PageFaultErrorCode::USER_MODE) {
        crate::serial_println!(
            "USER FAULT: cr2={:#x} rip={:#x} code={:?}",
            cr2,
            stack_frame.instruction_pointer.as_u64(),
            error_code
        );
        crate::user::on_user_fault();
    }
    panic!(
        "EXCEPTION: PAGE FAULT at {:#x} (code {:?})\n{:#?}",
        cr2, error_code, stack_frame
    );
}

extern "x86-interrupt" fn timer_interrupt_handler(_stack_frame: InterruptStackFrame) {
    TICKS.fetch_add(1, Ordering::Relaxed);
    crate::apic::eoi();
    // EOI first (this handler may context-switch away and not return for a while); then
    // preempt. `on_timer_tick` also owns re-arming the one-shot TSC-deadline timer — it
    // stops arming when the core has nothing to preempt, which is what makes idle tickless.
    crate::sched::thread::on_timer_tick();
}

extern "x86-interrupt" fn keyboard_interrupt_handler(_stack_frame: InterruptStackFrame) {
    // SAFETY: 0x60 is the PS/2 data port; reading it retrieves and acknowledges the byte.
    let scancode: u8 = unsafe { Port::new(0x60).read() };
    crate::task::keyboard::add_scancode(scancode);
    crate::apic::eoi();
}

/// Wake IPI: its only job is to break the target core out of `hlt`; acknowledge and return.
extern "x86-interrupt" fn wake_ipi_handler(_stack_frame: InterruptStackFrame) {
    crate::apic::eoi();
}

/// LAPIC spurious interrupts require no EOI; just return.
extern "x86-interrupt" fn spurious_interrupt_handler(_stack_frame: InterruptStackFrame) {}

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
        // apic::init (run before test_main) enabled the LAPIC timer, so the tick counter
        // must advance. Bounded so a dead timer fails instead of hanging.
        let start = TICKS.load(Ordering::SeqCst);
        for _ in 0..100_000 {
            if TICKS.load(Ordering::SeqCst) > start {
                return;
            }
            x86_64::instructions::hlt();
        }
        panic!("LAPIC timer IRQ never fired");
    }
}
