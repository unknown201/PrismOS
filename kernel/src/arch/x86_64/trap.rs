//! Interrupt and exception entry. Every vector has a naked stub that normalises the stack
//! into a `TrapFrame` (full general-purpose register state) and calls `trap_dispatch`.
//!
//! A full frame on every entry is what makes context switching, user-fault reporting and
//! FOREIGN_ABI syscall redirection (spec 4.2) straightforward: the thread's complete state
//! is always in one place.

use core::arch::naked_asm;

use seq_macro::seq;

/// Saved CPU state at trap entry. Layout is fixed by the assembly below; do not reorder.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error_code: u64,
    // Pushed by the CPU:
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl TrapFrame {
    #[inline]
    pub fn from_user(&self) -> bool {
        self.cs & 3 == 3
    }
}

/// Vectors for which the CPU pushes an error code.
const fn has_error_code(v: usize) -> bool {
    matches!(v, 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30)
}

seq!(N in 0..256 {
    #(
        #[unsafe(naked)]
        unsafe extern "C" fn stub_~N() {
            naked_asm!(
                ".if {has_err} == 0",
                "push 0",
                ".endif",
                "push {vec}",
                "jmp {common}",
                vec = const N,
                has_err = const has_error_code(N) as u64,
                common = sym trap_common,
            )
        }
    )*

    /// Entry address of every vector's stub, indexed by vector number.
    pub static STUBS: [unsafe extern "C" fn(); 256] = [
        #( stub_~N, )*
    ];
});

/// Common entry: save registers, swap GS if we came from user mode, call the dispatcher,
/// restore, return. `swapgs` keeps the kernel's per-CPU pointer in GS while in ring 0.
#[unsafe(naked)]
unsafe extern "C" fn trap_common() {
    naked_asm!(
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
        // cs is at [rsp + 18*8]; test RPL for user origin.
        "test qword ptr [rsp + 18*8], 3",
        "jz 1f",
        "swapgs",
        "1:",
        "mov rdi, rsp",
        "cld",
        "call {dispatch}",
        "test qword ptr [rsp + 18*8], 3",
        "jz 2f",
        "swapgs",
        "2:",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rbp",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rbx",
        "pop rax",
        "add rsp, 16", // vector + error code
        "iretq",
        dispatch = sym trap_dispatch,
    )
}

/// Rust-side dispatcher. Runs with interrupts disabled (all gates are interrupt gates).
extern "C" fn trap_dispatch(frame: &mut TrapFrame) {
    super::idt::handle_trap(frame);
}
