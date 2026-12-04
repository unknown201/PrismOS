//! Faults of a native thread, delivered to its program (docs/proposals/2026-11-29-native-node.md, K3).
//!
//! A native thread that faulted was killed. A program that registered a handler
//! (`FaultHandler`) gets the fault instead: the kernel writes the thread's registers,
//! flags, the vector, the error code and the faulting address to a `FaultFrame` on the
//! thread's fault stack (`FaultStack`; its own stack below the red zone when it set none)
//! and enters the handler with a pointer to it. The handler returns with `FaultReturn`,
//! which loads the frame back, changed or not: run the instruction again after mapping
//! the page, or continue somewhere else (a language runtime's trap landing pad).
//!
//! A fault while a thread is in its handler, or a frame that cannot be written (the fault
//! stack itself is bad), kills the thread as before. Only the thread's own program is
//! involved: nothing here crosses a process.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use prism_abi::fault::*;
use prism_abi::{Error, foreign::RFLAGS_USER};

use crate::arch::x86_64::trap::TrapFrame;
use crate::mm::addrspace::USER_END;
use crate::obj::Thread;

fn words(frame: &TrapFrame, addr: u64) -> [u64; WORDS] {
    let mut w = [0u64; WORDS];
    w[RAX] = frame.rax;
    w[RBX] = frame.rbx;
    w[RCX] = frame.rcx;
    w[RDX] = frame.rdx;
    w[RSI] = frame.rsi;
    w[RDI] = frame.rdi;
    w[RBP] = frame.rbp;
    w[RSP] = frame.rsp;
    w[R8] = frame.r8;
    w[R9] = frame.r9;
    w[R10] = frame.r10;
    w[R11] = frame.r11;
    w[R12] = frame.r12;
    w[R13] = frame.r13;
    w[R14] = frame.r14;
    w[R15] = frame.r15;
    w[RIP] = frame.rip;
    w[RFLAGS] = frame.rflags;
    w[VECTOR] = frame.vector;
    w[ERROR] = frame.error_code;
    w[ADDRESS] = addr;
    w
}

/// The bytes of user memory [ptr, ptr+len) of the current process, present and writable
/// (or readable), while its space is locked.
fn with_user<R>(t: &Thread, ptr: u64, len: u64, write: bool, f: impl FnOnce(*mut u8) -> R) -> Option<R> {
    let p = t.process.as_ref()?;
    let end = ptr.checked_add(len).filter(|&e| e <= USER_END)?;
    crate::mm::addrspace::touch(p, ptr, len, write).ok()?;
    let mut space = p.space.lock();
    if !space.range_present(ptr, end, write) {
        return None;
    }
    // Every page of the range is mapped in the active address space while `space` is held.
    Some(f(ptr as *mut u8))
}

/// A fault of the native thread `t` that it cannot continue from: hand it to its
/// program's handler. False: there is none (or it cannot be entered); the caller kills
/// the thread.
pub fn deliver(t: &Arc<Thread>, frame: &mut TrapFrame, addr: u64) -> bool {
    let Some(p) = t.process.as_ref() else { return false };
    let entry = p.fault_entry.load(Ordering::Relaxed);
    if entry == 0 || t.in_fault.swap(true, Ordering::Relaxed) {
        return false;
    }
    let own = t.fault_stack.load(Ordering::Relaxed);
    // Below the red zone of the stack it was on, unless it named a stack for this.
    let top = if own != 0 { own } else { frame.rsp.wrapping_sub(128) };
    let at = top.wrapping_sub(BYTES as u64) & !15;
    let w = words(frame, addr);
    let written = with_user(t, at, BYTES as u64, true, |dst| {
        // SAFETY: BYTES writable bytes at `dst` (checked by `with_user`).
        unsafe { core::ptr::copy_nonoverlapping(w.as_ptr() as *const u8, dst, BYTES) };
    });
    if written.is_none() {
        t.in_fault.store(false, Ordering::Relaxed);
        return false;
    }
    // Entered as a function is: the stack 16-byte aligned before a return address (there
    // is none to return to: the handler ends with `FaultReturn`), flags clear of DF and TF.
    frame.rip = entry;
    frame.rsp = at - 8;
    frame.rdi = at;
    frame.rflags &= !(0x400 | 0x100);
    true
}

/// An interrupt was asked for the current native thread (`ThreadInterrupt`) and `frame`
/// returns it to its own code: enter its program's fault handler instead, as for a fault,
/// with `INTERRUPT` as the vector. Left pending while the thread is inside its handler
/// already (the next return finds it), dropped if the program has no handler.
pub fn check_interrupt(frame: &mut TrapFrame) {
    if !frame.from_user() {
        return;
    }
    let Some(cur) = crate::sched::current() else { return };
    if cur.is_foreign() || !cur.interrupt_pending.load(Ordering::Acquire) || cur.state() != crate::obj::ThreadState::Running {
        return;
    }
    if cur.in_fault.load(Ordering::Relaxed) {
        return;
    }
    cur.interrupt_pending.store(false, Ordering::Release);
    let (vector, error) = (frame.vector, frame.error_code);
    frame.vector = prism_abi::fault::INTERRUPT;
    frame.error_code = 0;
    // (Without a handler, or if its stack cannot take the frame, the thread just goes on.)
    let _ = deliver(&cur, frame, 0);
    frame.vector = vector;
    frame.error_code = error;
}

/// `FaultReturn(frame)`: load the registers and flags of the frame at `ptr`. The value
/// for rax comes back to the syscall path, which stores it.
pub fn resume(t: &Arc<Thread>, f: &mut TrapFrame, ptr: u64) -> Result<u64, Error> {
    if !t.in_fault.load(Ordering::Relaxed) {
        return Err(Error::InvalidArgument);
    }
    let mut w = [0u64; WORDS];
    with_user(t, ptr, BYTES as u64, false, |src| {
        // SAFETY: BYTES readable bytes at `src` (checked by `with_user`).
        unsafe { core::ptr::copy_nonoverlapping(src as *const u8, w.as_mut_ptr() as *mut u8, BYTES) };
    })
    .ok_or(Error::Fault)?;
    // Addresses the thread runs from must be user addresses (iretq with a kernel or
    // non-canonical rip faults in ring 0).
    if w[RIP] >= USER_END || w[RSP] >= USER_END {
        return Err(Error::InvalidArgument);
    }
    f.rbx = w[RBX];
    f.rcx = w[RCX];
    f.rdx = w[RDX];
    f.rsi = w[RSI];
    f.rdi = w[RDI];
    f.rbp = w[RBP];
    f.rsp = w[RSP];
    f.r8 = w[R8];
    f.r9 = w[R9];
    f.r10 = w[R10];
    f.r11 = w[R11];
    f.r12 = w[R12];
    f.r13 = w[R13];
    f.r14 = w[R14];
    f.r15 = w[R15];
    f.rip = w[RIP];
    // The status flags and DF, nothing else (never IF or IOPL).
    f.rflags = (f.rflags & !RFLAGS_USER) | (w[RFLAGS] & RFLAGS_USER);
    t.in_fault.store(false, Ordering::Relaxed);
    Ok(w[RAX])
}
