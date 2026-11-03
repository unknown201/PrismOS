//! Interrupt and exception entry. Every vector has a naked stub that normalises the stack
//! into a `TrapFrame` (full general-purpose register state) and calls the dispatcher. The
//! dispatcher returns the frame to *resume*, which may belong to a different thread: that
//! is the whole context switch.
//!
//! A full frame on every entry is what makes context switching, user-fault reporting and
//! FOREIGN_ABI syscall redirection (spec 4.2) straightforward: the thread's complete state
//! is always in one place, at the top of its kernel stack.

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
    /// Interrupt vector, or `VECTOR_SYSCALL` for `syscall` entries.
    pub vector: u64,
    pub error_code: u64,
    // Pushed by the CPU (or synthesised by the syscall entry):
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

/// Marker in `TrapFrame::vector` for frames built by the `syscall` entry.
pub const VECTOR_SYSCALL: u64 = 0x100;

impl TrapFrame {
    #[inline]
    #[allow(clippy::wrong_self_convention)]
    pub fn from_user(&self) -> bool {
        self.cs & 3 == 3
    }

    /// A fresh frame that `trap_restore` will turn into the first entry to `rip`.
    pub fn new_user(rip: u64, rsp: u64, arg0: u64, arg1: u64) -> Self {
        let sel = super::gdt::selectors();
        TrapFrame {
            rip,
            rsp,
            rdi: arg0,
            rsi: arg1,
            cs: sel.user_code.0 as u64,
            ss: sel.user_data.0 as u64,
            rflags: 0x202, // IF
            ..Default::default()
        }
    }

    pub fn new_kernel(rip: u64, rsp: u64) -> Self {
        let sel = super::gdt::selectors();
        TrapFrame {
            rip,
            rsp,
            cs: sel.kernel_code.0 as u64,
            ss: sel.kernel_data.0 as u64,
            rflags: 0x202,
            ..Default::default()
        }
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
/// then restore whichever frame it returned.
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
        // cs is at [rsp + 18*8]; RPL 3 means we came from user mode.
        "test qword ptr [rsp + 18*8], 3",
        "jz 1f",
        "swapgs",
        "1:",
        "mov rdi, rsp",
        "cld",
        "call {dispatch}",
        "jmp {restore}",
        dispatch = sym trap_dispatch,
        restore = sym trap_restore,
    )
}

/// Resume the frame whose address is in `rax`. Shared by interrupt and syscall paths and
/// used directly for the very first switch into user space.
#[unsafe(naked)]
pub unsafe extern "C" fn trap_restore() {
    naked_asm!(
        "mov rsp, rax",
        // Off the previous thread's stack now: hand over threads that are leaving this
        // CPU (the call uses the free stack below the frame; rsp is 16-byte aligned).
        "cmp qword ptr gs:[{moves}], 0",
        "je 3f",
        "call {after_switch}",
        "3:",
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
        moves = const super::percpu::PERCPU_MOVES_PENDING,
        after_switch = sym after_switch,
    )
}

extern "C" fn after_switch() {
    crate::sched::after_switch();
}

/// Jump into `frame` and never return. Used once, to start the scheduler.
pub fn enter_frame(frame: *mut TrapFrame) -> ! {
    // SAFETY: frame is a complete, valid TrapFrame prepared by the scheduler.
    unsafe {
        core::arch::asm!("jmp {restore}", restore = sym trap_restore, in("rax") frame, options(noreturn));
    }
}

/// Rust-side dispatcher. Runs with interrupts disabled (all gates are interrupt gates).
extern "C" fn trap_dispatch(frame: &mut TrapFrame) -> *mut TrapFrame {
    super::idt::handle_trap(frame)
}
