//! `syscall` instruction entry. Builds the same `TrapFrame` the interrupt path builds, so
//! the scheduler never cares how a thread entered the kernel. Return is always via
//! `iretq` (`trap_restore`), which is a little slower than `sysret` but uniform.

use core::arch::naked_asm;

use x86_64::VirtAddr;
use x86_64::registers::model_specific::{Efer, EferFlags, LStar, SFMask, Star};
use x86_64::registers::rflags::RFlags;

use super::percpu::{PERCPU_KERNEL_RSP, PERCPU_USER_RSP};
use super::trap::{TrapFrame, VECTOR_SYSCALL, trap_restore};

pub fn init() {
    let sel = super::gdt::selectors();
    // STAR: syscall loads CS from bits 47:32 (and SS = that + 8); sysret would use
    // 63:48 (+16 / +8). We never sysret but keep the fields consistent.
    Star::write(sel.user_code, sel.user_data, sel.kernel_code, sel.kernel_data)
        .expect("STAR selector layout");
    LStar::write(VirtAddr::new(syscall_entry as *const () as usize as u64));
    // Mask IF, TF, DF, AC on entry: the kernel runs with interrupts disabled.
    SFMask::write(
        RFlags::INTERRUPT_FLAG | RFlags::TRAP_FLAG | RFlags::DIRECTION_FLAG | RFlags::ALIGNMENT_CHECK,
    );
    // SAFETY: enabling SCE and NXE only widens what the CPU accepts.
    unsafe {
        Efer::update(|f| {
            f.insert(EferFlags::SYSTEM_CALL_EXTENSIONS | EferFlags::NO_EXECUTE_ENABLE);
        });
    }
}

#[unsafe(naked)]
unsafe extern "C" fn syscall_entry() {
    naked_asm!(
        "swapgs",
        "mov gs:[{user_rsp}], rsp",
        "mov rsp, gs:[{kernel_rsp}]",
        // Synthesize the CPU-pushed part of a TrapFrame: ss, rsp, rflags, cs, rip.
        "push {user_ss}",
        "push qword ptr gs:[{user_rsp}]",
        "push r11",
        "push {user_cs}",
        "push rcx",
        "push 0",            // error code
        "push {vector}",     // vector marker
        "push rax",
        "push rbx",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push rbp",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov rdi, rsp",
        "cld",
        "call {dispatch}",
        "jmp {restore}",
        user_rsp = const PERCPU_USER_RSP,
        kernel_rsp = const PERCPU_KERNEL_RSP,
        user_ss = const super::gdt::USER_SS,
        user_cs = const super::gdt::USER_CS,
        vector = const VECTOR_SYSCALL,
        dispatch = sym syscall_dispatch,
        restore = sym trap_restore,
    )
}

extern "C" fn syscall_dispatch(frame: &mut TrapFrame) -> *mut TrapFrame {
    crate::syscall::handle(frame)
}
