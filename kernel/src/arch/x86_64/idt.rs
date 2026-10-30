//! Interrupt descriptor table and the trap dispatcher.

use spin::Lazy;
use x86_64::VirtAddr;
use x86_64::structures::idt::InterruptDescriptorTable;

use super::apic;
use super::gdt::{DOUBLE_FAULT_IST_INDEX, PAGE_FAULT_IST_INDEX};
use super::trap::{STUBS, TrapFrame};

/// First vector used for hardware interrupts (after the 32 CPU exceptions).
pub const IRQ_BASE: u8 = 32;
pub const VECTOR_TIMER: u8 = IRQ_BASE;
pub const VECTOR_KEYBOARD: u8 = IRQ_BASE + 1;
pub const VECTOR_SERIAL: u8 = IRQ_BASE + 4;
/// First vector handed out to user-space drivers through `Interrupt` capabilities.
pub const VECTOR_USER_BASE: u8 = 48;
pub const VECTOR_SPURIOUS: u8 = 0xFF;

static IDT: Lazy<InterruptDescriptorTable> = Lazy::new(|| {
    let mut idt = InterruptDescriptorTable::new();
    // Every one of the 256 vectors gets its stub; the dispatcher decides what to do.
    for (v, stub) in STUBS.iter().enumerate() {
        let addr = VirtAddr::new(*stub as usize as u64);
        // SAFETY: each stub is a valid interrupt entry that preserves the CPU-pushed frame
        // and returns with iretq.
        unsafe {
            let opts = match v {
                8 => idt.double_fault.set_handler_addr(addr),
                14 => idt.page_fault.set_handler_addr(addr),
                0 => idt.divide_error.set_handler_addr(addr),
                1 => idt.debug.set_handler_addr(addr),
                2 => idt.non_maskable_interrupt.set_handler_addr(addr),
                3 => idt.breakpoint.set_handler_addr(addr),
                4 => idt.overflow.set_handler_addr(addr),
                5 => idt.bound_range_exceeded.set_handler_addr(addr),
                6 => idt.invalid_opcode.set_handler_addr(addr),
                7 => idt.device_not_available.set_handler_addr(addr),
                10 => idt.invalid_tss.set_handler_addr(addr),
                11 => idt.segment_not_present.set_handler_addr(addr),
                12 => idt.stack_segment_fault.set_handler_addr(addr),
                13 => idt.general_protection_fault.set_handler_addr(addr),
                16 => idt.x87_floating_point.set_handler_addr(addr),
                17 => idt.alignment_check.set_handler_addr(addr),
                18 => idt.machine_check.set_handler_addr(addr),
                19 => idt.simd_floating_point.set_handler_addr(addr),
                20 => idt.virtualization.set_handler_addr(addr),
                21 => idt.cp_protection_exception.set_handler_addr(addr),
                28 => idt.hv_injection_exception.set_handler_addr(addr),
                29 => idt.vmm_communication_exception.set_handler_addr(addr),
                30 => idt.security_exception.set_handler_addr(addr),
                9 | 15 | 22..=27 | 31 => continue, // reserved
                v => idt[v as u8].set_handler_addr(addr),
            };
            match v {
                8 => {
                    opts.set_stack_index(DOUBLE_FAULT_IST_INDEX);
                }
                14 => {
                    opts.set_stack_index(PAGE_FAULT_IST_INDEX);
                }
                _ => {}
            }
        }
    }
    idt
});

pub fn init() {
    IDT.load();
}

const EXCEPTION_NAMES: [&str; 32] = [
    "divide error",
    "debug",
    "NMI",
    "breakpoint",
    "overflow",
    "bound range exceeded",
    "invalid opcode",
    "device not available",
    "double fault",
    "coprocessor segment overrun",
    "invalid TSS",
    "segment not present",
    "stack segment fault",
    "general protection fault",
    "page fault",
    "reserved",
    "x87 floating point",
    "alignment check",
    "machine check",
    "SIMD floating point",
    "virtualization",
    "control protection",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "hypervisor injection",
    "VMM communication",
    "security",
    "reserved",
];

/// Called from the assembly entry for every vector with interrupts disabled.
pub fn handle_trap(frame: &mut TrapFrame) {
    let vector = frame.vector as u8;
    match vector {
        0..=31 => handle_exception(frame),
        VECTOR_TIMER => {
            apic::on_timer_tick();
            apic::end_of_interrupt();
        }
        VECTOR_KEYBOARD => {
            // Until the console service owns the keyboard, drain the port so the controller
            // keeps raising interrupts.
            let mut port = x86_64::instructions::port::Port::<u8>::new(0x60);
            // SAFETY: reading the PS/2 data port only acknowledges the byte.
            let _scancode: u8 = unsafe { port.read() };
            apic::end_of_interrupt();
        }
        VECTOR_SERIAL => apic::end_of_interrupt(),
        VECTOR_SPURIOUS => {}
        v => {
            crate::kprintln!("unexpected interrupt vector {v}");
            apic::end_of_interrupt();
        }
    }
}

fn handle_exception(frame: &mut TrapFrame) {
    let name = EXCEPTION_NAMES[frame.vector as usize];
    if frame.vector == 3 {
        crate::kprintln!("breakpoint at {:#x}", frame.rip);
        return;
    }
    let cr2 = if frame.vector == 14 {
        Some(x86_64::registers::control::Cr2::read_raw())
    } else {
        None
    };
    if frame.from_user() {
        // User fault: the scheduler will terminate or report the thread once it exists.
        crate::kprintln!(
            "user {} at rip={:#x} rsp={:#x} err={:#x}{}",
            name,
            frame.rip,
            frame.rsp,
            frame.error_code,
            cr2.map(|a| alloc::format!(" cr2={a:#x}")).unwrap_or_default()
        );
        panic!("user fault with no scheduler to deliver it to");
    }
    panic!(
        "kernel {} (vector {}) err={:#x}{}\n{:#x?}",
        name,
        frame.vector,
        frame.error_code,
        cr2.map(|a| alloc::format!(" cr2={a:#x}")).unwrap_or_default(),
        frame
    );
}
