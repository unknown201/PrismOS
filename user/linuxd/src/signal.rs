//! Signal delivery (stage 4f, spec Section 4.2).
//!
//! A signal is queued for a thread (or for the process, to be taken by any thread that does
//! not block it) and delivered when that thread is about to return to user mode: at the end
//! of a syscall we are answering, when we abandon a parked syscall on its behalf, or, for a
//! thread that is running, after the kernel interrupts it (`ForeignInterrupt`). Delivery
//! builds the Linux `rt_sigframe` on the user stack and points the thread at a tiny
//! trampoline page that saves the SSE/x87 state before the handler and restores it before
//! the `rt_sigreturn` syscall, which pops the frame back into the registers.

#![allow(dead_code)] // the full signal table is documentation as much as code

use alloc::vec::Vec;

use prism_abi::PAGE_SIZE;
use prism_abi::foreign::*;
use prism_rt::thread;

use crate::linux::*;
use crate::mm::Mm;
use crate::task::{LThread, Regs, Task, Wait};

pub const SIGHUP: u64 = 1;
pub const SIGINT: u64 = 2;
pub const SIGQUIT: u64 = 3;
pub const SIGILL: u64 = 4;
pub const SIGTRAP: u64 = 5;
pub const SIGABRT: u64 = 6;
pub const SIGBUS: u64 = 7;
pub const SIGFPE: u64 = 8;
pub const SIGKILL: u64 = 9;
pub const SIGUSR1: u64 = 10;
pub const SIGSEGV: u64 = 11;
pub const SIGUSR2: u64 = 12;
pub const SIGPIPE: u64 = 13;
pub const SIGALRM: u64 = 14;
pub const SIGTERM: u64 = 15;
pub const SIGCHLD: u64 = 17;
pub const SIGCONT: u64 = 18;
pub const SIGSTOP: u64 = 19;
pub const SIGTSTP: u64 = 20;
pub const SIGTTIN: u64 = 21;
pub const SIGTTOU: u64 = 22;
pub const SIGURG: u64 = 23;
pub const SIGWINCH: u64 = 28;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

pub const SA_NOCLDWAIT: u64 = 2;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;

pub const SS_ONSTACK: u32 = 1;
pub const SS_DISABLE: u32 = 2;

// si_code
pub const SI_USER: i32 = 0;
pub const SI_KERNEL: i32 = 0x80;
pub const SI_TKILL: i32 = -6;
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const SEGV_MAPERR: i32 = 1;

/// Everything a handler learns about a signal (`siginfo_t`).
#[derive(Clone, Copy, Default, Debug)]
pub struct SigInfo {
    pub code: i32,
    pub pid: u32,
    pub status: i32,
    pub addr: u64,
}

pub fn bit(sig: u64) -> u64 {
    1 << (sig - 1)
}

const UNBLOCKABLE: u64 = (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1));

// --- the trampoline page ---------------------------------------------------------------------

/// Mapped read-only and executable into every Linux process.
pub const TRAMPOLINE: u64 = 0x00FF_F100_0000;
/// Handler entry (r10 = fpstate area, r8 = the handler) and handler return (`pretcode`;
/// rsp points at the ucontext, whose `fpstate` pointer sits 224 bytes in: 40 bytes of
/// uc_flags, uc_link and uc_stack, then the 24th word of the sigcontext). Two pairs: with
/// fxsave (x87 and SSE), and with xsave for a machine whose kernel enabled AVX: a handler
/// may use the YMM registers (Go's and glibc's memmove do), and the code it interrupted
/// must get their upper halves back. The xsave entry keeps rdx (the handler's third
/// argument) and leaves rax 0.
const RETURN_OFF: u64 = 32;
core::arch::global_asm!(
    ".global prism_sig_entry_fx, prism_sig_entry_fx_end, prism_sig_return_fx, prism_sig_return_fx_end",
    ".global prism_sig_entry_x, prism_sig_entry_x_end, prism_sig_return_x, prism_sig_return_x_end",
    "prism_sig_entry_fx:", "fxsave64 [r10]", "jmp r8", "prism_sig_entry_fx_end:",
    "prism_sig_return_fx:", "mov rcx, [rsp + 224]", "fxrstor64 [rcx]", "mov eax, 15", "syscall", "prism_sig_return_fx_end:",
    "prism_sig_entry_x:", "push rdx", "mov eax, 7", "xor edx, edx", "xsave64 [r10]", "pop rdx", "xor eax, eax", "jmp r8", "prism_sig_entry_x_end:",
    "prism_sig_return_x:", "mov rcx, [rsp + 224]", "mov eax, 7", "xor edx, edx", "xrstor64 [rcx]", "mov eax, 15", "syscall", "prism_sig_return_x_end:",
);
unsafe extern "C" {
    static prism_sig_entry_fx: u8;
    static prism_sig_entry_fx_end: u8;
    static prism_sig_return_fx: u8;
    static prism_sig_return_fx_end: u8;
    static prism_sig_entry_x: u8;
    static prism_sig_entry_x_end: u8;
    static prism_sig_return_x: u8;
    static prism_sig_return_x_end: u8;
}

/// Did the kernel enable AVX state (XCR0, as the program sees it)? Then signal frames
/// carry an xsave image (x87, SSE, AVX: mask 7) instead of an fxsave one.
pub fn avx_state() -> bool {
    if core::arch::x86_64::__cpuid(1).ecx & 1 << 27 == 0 {
        return false;
    }
    let lo: u32;
    // SAFETY: OSXSAVE is set (checked above), so XGETBV is defined.
    unsafe { core::arch::asm!("xgetbv", in("ecx") 0u32, out("eax") lo, out("edx") _, options(nomem, nostack)) };
    lo & 6 == 6
}

/// The bytes of a signal frame's FPU image: fxsave's 512, or an xsave image with AVX.
fn fpstate_size() -> u64 {
    if avx_state() { 1024 } else { 512 }
}

fn code(start: &'static u8, end: &'static u8) -> &'static [u8] {
    // SAFETY: two labels of the assembly above, in this program's read-only text.
    unsafe { core::slice::from_raw_parts(start as *const u8, end as *const u8 as usize - start as *const u8 as usize) }
}

pub fn map_trampoline(m: &mut Mm) -> Result<(), i64> {
    m.map_anon(Some(TRAMPOLINE), PAGE_SIZE, PROT_READ | PROT_WRITE)?;
    // SAFETY: the labels are defined above.
    let (entry, ret) = unsafe {
        if avx_state() {
            (code(&prism_sig_entry_x, &prism_sig_entry_x_end), code(&prism_sig_return_x, &prism_sig_return_x_end))
        } else {
            (code(&prism_sig_entry_fx, &prism_sig_entry_fx_end), code(&prism_sig_return_fx, &prism_sig_return_fx_end))
        }
    };
    debug_assert!(entry.len() <= RETURN_OFF as usize);
    m.write_bytes(TRAMPOLINE, entry)?;
    m.write_bytes(TRAMPOLINE + RETURN_OFF, ret)?;
    m.protect(TRAMPOLINE, PAGE_SIZE, PROT_READ | PROT_EXEC)
}

// --- frame layout (x86_64 rt_sigframe) ----------------------------------------------------------

/// pretcode (8) + ucontext (304) + siginfo (128).
const FRAME_SIZE: u64 = 440;
const UC_OFF: u64 = 8;
/// uc_mcontext: after uc_flags, uc_link and uc_stack.
const MC_OFF: usize = 48;
/// uc_sigmask.
const MASK_OFF: usize = 304;
const INFO_OFF: usize = 312;
/// Register order in `sigcontext`: r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp, rip.
const MC_REGS: [usize; 17] = [R_R8, R_R9, R_R10, R_R11, R_R12, R_R13, R_R14, R_R15, R_RDI, R_RSI, R_RBP, R_RBX, R_RDX, R_RAX, R_RCX, R_RSP, R_RIP];

// --- dispositions ---------------------------------------------------------------------------------

#[derive(PartialEq)]
enum Dfl {
    Term,
    Ign,
    Stop,
}

fn default_action(sig: u64) -> Dfl {
    match sig {
        SIGCHLD | SIGURG | SIGWINCH | SIGCONT => Dfl::Ign,
        SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU => Dfl::Stop,
        _ => Dfl::Term,
    }
}

enum Disposition {
    /// Dropped (ignored, or a stop signal, which the personality does not model).
    Ignore,
    Terminate,
    Handle([u64; 4]),
}

fn disposition(t: &Task, sig: u64) -> Disposition {
    if sig == SIGKILL {
        return Disposition::Terminate;
    }
    if sig == SIGSTOP {
        return Disposition::Ignore;
    }
    let a = t.sigactions[sig as usize];
    match a[0] {
        SIG_IGN => Disposition::Ignore,
        SIG_DFL => {
            if default_action(sig) == Dfl::Term {
                Disposition::Terminate
            } else {
                Disposition::Ignore
            }
        }
        _ => Disposition::Handle(a),
    }
}

/// Does the task install a handler for `sig` (neither default nor ignored)?
pub fn has_handler(t: &Task, sig: u64) -> bool {
    matches!(disposition(t, sig), Disposition::Handle(_))
}

// --- sending ----------------------------------------------------------------------------------------

pub enum Outcome {
    Done,
    /// The signal's default action ends the process; the caller does that (it knows whether
    /// the calling thread belongs to it).
    Terminate(u64),
}

/// Queue `sig` for thread `target` (or for the process) and hand it to a thread that can take
/// it now: a parked thread is resumed into its handler, a running one is interrupted.
pub fn send(t: &mut Task, target: Option<usize>, sig: u64, info: SigInfo) -> Outcome {
    if sig == 0 || sig >= NSIG as u64 {
        return Outcome::Done;
    }
    match disposition(t, sig) {
        Disposition::Ignore => return Outcome::Done,
        Disposition::Terminate if sig == SIGKILL => return Outcome::Terminate(SIGKILL),
        _ => {}
    }
    let q = match target {
        Some(ti) => &mut t.threads[ti].pending,
        None => &mut t.pending,
    };
    // Standard signals are not queued twice; real-time ones are.
    if sig >= 32 || !q.iter().any(|(s, _)| *s == sig) {
        q.push((sig, info));
    }
    let ti = match target {
        Some(ti) => ti,
        None => match pick_thread(t, sig) {
            Some(ti) => ti,
            None => return Outcome::Done, // every thread blocks it: stays pending
        },
    };
    poke(t, ti)
}

/// A thread for a process-directed signal: one waiting for exactly it, else one that does not
/// block it, the main thread first.
fn pick_thread(t: &Task, sig: u64) -> Option<usize> {
    let open = |th: &LThread| th.sigmask & bit(sig) == 0;
    t.threads
        .iter()
        .position(|th| matches!(th.wait, Some(Wait::Sigset { set, .. }) if set & bit(sig) != 0))
        .or_else(|| t.threads.iter().position(|th| open(th) && matches!(th.wait, Some(Wait::Suspend { .. }))))
        .or_else(|| t.threads.iter().position(open))
}

/// Something is pending for thread `ti`: let it take it. Not for a thread whose syscall we
/// are answering right now (the answer delivers; see `main::handle_syscall`).
fn poke(t: &mut Task, ti: usize) -> Outcome {
    let Some(w) = t.threads[ti].wait.clone() else {
        if !t.threads[ti].in_syscall {
            let _ = thread::foreign_interrupt(t.threads[ti].cap);
        }
        return Outcome::Done;
    };
    // A store call in flight: the signal stays pending until its worker resumes the thread.
    if matches!(w, Wait::Store | Wait::Vfork { .. }) {
        return Outcome::Done;
    }
    // sigtimedwait takes the signal as its result rather than running a handler.
    if let Wait::Sigset { set, info, .. } = w {
        if let Some((sig, si)) = dequeue_from_set(t, ti, set) {
            if info != 0 {
                let _ = write_siginfo(t, info, sig, &si);
            }
            t.threads[ti].wait = None;
            crate::resume_thread(t, ti, sig as i64);
        }
        return Outcome::Done;
    }
    // A wait that can complete now completes (a child's exit both wakes wait4 and raises
    // SIGCHLD: wait4 returns the child and the handler runs on top of that).
    let mut regs = t.threads[ti].regs;
    let completed = crate::check_thread(t, ti, crate::sys::now_us());
    let interrupted = match completed {
        Some(v) => {
            regs.0[R_RAX] = v as u64;
            None
        }
        None => Some(Interrupted::for_wait(&regs, &w)),
    };
    match deliver(t, ti, &mut regs, interrupted) {
        Delivered::Terminate(sig) => Outcome::Terminate(sig),
        Delivered::Frame => {
            crate::sys::futex_cancel(t.threads[ti].tid);
            t.threads[ti].wait = None;
            crate::resume_regs(t.threads[ti].cap, &regs);
            Outcome::Done
        }
        Delivered::None => {
            if completed.is_some() {
                crate::sys::futex_cancel(t.threads[ti].tid);
                t.threads[ti].wait = None;
                crate::resume_regs(t.threads[ti].cap, &regs);
            }
            Outcome::Done
        }
    }
}

// --- taking signals ----------------------------------------------------------------------------------

/// The syscall a thread was parked in when a signal interrupts it.
pub struct Interrupted {
    pub nr: u64,
    /// Restarted transparently under `SA_RESTART` (read, write, accept, wait4, futex);
    /// sleeps and polls return `EINTR` regardless, as on Linux.
    pub restartable: bool,
    /// The mask to restore after the handler when the thread was in `sigsuspend`.
    pub saved_mask: Option<u64>,
}

impl Interrupted {
    pub fn for_wait(regs: &Regs, w: &Wait) -> Interrupted {
        let (restartable, saved_mask) = match w {
            Wait::Suspend { old_mask } => (false, Some(*old_mask)),
            Wait::Sleep(_) | Wait::Epoll { .. } | Wait::Poll { .. } | Wait::Sigset { .. } => (false, None),
            _ => (true, None),
        };
        Interrupted { nr: regs.nr(), restartable, saved_mask }
    }
}

pub enum Delivered {
    None,
    /// `regs` now enter a handler.
    Frame,
    /// The default action: the process ends with this signal.
    Terminate(u64),
}

fn pick_pending(q: &[(u64, SigInfo)], allowed: impl Fn(u64) -> bool) -> Option<usize> {
    q.iter().enumerate().filter(|(_, (s, _))| allowed(*s)).min_by_key(|(_, (s, _))| *s).map(|(i, _)| i)
}

/// The next signal thread `ti` can take: its own queue first, then the process's; the lowest
/// number first, as Linux does.
fn dequeue(t: &mut Task, ti: usize) -> Option<(u64, SigInfo)> {
    let mask = t.threads[ti].sigmask & !UNBLOCKABLE;
    if let Some(i) = pick_pending(&t.threads[ti].pending, |s| mask & bit(s) == 0) {
        return Some(t.threads[ti].pending.remove(i));
    }
    if let Some(i) = pick_pending(&t.pending, |s| mask & bit(s) == 0) {
        return Some(t.pending.remove(i));
    }
    None
}

/// A pending signal from `set` (for sigtimedwait), whether blocked or not.
pub fn dequeue_from_set(t: &mut Task, ti: usize, set: u64) -> Option<(u64, SigInfo)> {
    if let Some(i) = pick_pending(&t.threads[ti].pending, |s| set & bit(s) != 0) {
        return Some(t.threads[ti].pending.remove(i));
    }
    if let Some(i) = pick_pending(&t.pending, |s| set & bit(s) != 0) {
        return Some(t.pending.remove(i));
    }
    None
}

/// Pending signals of a thread (its own and the process's), for sigpending.
pub fn pending_set(t: &Task, ti: usize) -> u64 {
    t.threads[ti].pending.iter().chain(t.pending.iter()).fold(0, |m, (s, _)| m | bit(*s))
}

/// Thread `ti` is about to return to user mode with `regs`: take one deliverable signal.
/// `interrupted` says the registers are those of a parked syscall being abandoned.
pub fn deliver(t: &mut Task, ti: usize, regs: &mut Regs, interrupted: Option<Interrupted>) -> Delivered {
    loop {
        let Some((sig, info)) = dequeue(t, ti) else { return Delivered::None };
        match disposition(t, sig) {
            Disposition::Ignore => continue,
            Disposition::Terminate => return Delivered::Terminate(sig),
            Disposition::Handle(act) => {
                return match push_frame(t, ti, regs, sig, &info, act, interrupted) {
                    Ok(()) => Delivered::Frame,
                    Err(_) => Delivered::Terminate(SIGSEGV), // no stack for the frame
                };
            }
        }
    }
}

fn put(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn get(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn fill_siginfo(b: &mut [u8], sig: u64, info: &SigInfo) {
    b.fill(0);
    b[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
    b[8..12].copy_from_slice(&info.code.to_le_bytes());
    match sig {
        SIGSEGV | SIGBUS | SIGILL | SIGFPE | SIGTRAP => put(b, 16, info.addr),
        _ => {
            b[16..20].copy_from_slice(&(info.pid as i32).to_le_bytes());
            b[24..28].copy_from_slice(&info.status.to_le_bytes());
        }
    }
}

pub fn write_siginfo(t: &mut Task, addr: u64, sig: u64, info: &SigInfo) -> Result<(), i64> {
    fill_siginfo(t.mm.output_slice(addr, 128)?, sig, info);
    Ok(())
}

/// Build the signal frame on the thread's stack and point `regs` at the handler.
fn push_frame(t: &mut Task, ti: usize, regs: &mut Regs, sig: u64, info: &SigInfo, act: [u64; 4], interrupted: Option<Interrupted>) -> Result<(), i64> {
    let (handler, flags) = (act[0], act[1]);
    if let Some(i) = &interrupted {
        if i.restartable && flags & SA_RESTART != 0 {
            // Re-execute the `syscall` instruction (2 bytes) after the handler.
            regs.0[R_RAX] = i.nr;
            regs.0[R_RIP] -= 2;
        } else {
            regs.0[R_RAX] = (-EINTR) as u64;
        }
    }
    let th = &t.threads[ti];
    let saved_mask = interrupted.as_ref().and_then(|i| i.saved_mask).unwrap_or(th.sigmask);
    let (alt_sp, alt_size, alt_disabled) = th.altstack;
    let rsp = regs.0[R_RSP];
    let on_alt = alt_size != 0 && rsp > alt_sp && rsp <= alt_sp + alt_size;
    let use_alt = flags & SA_ONSTACK != 0 && alt_size != 0 && !alt_disabled && !on_alt;
    // Below the red zone (or at the top of the alternate stack): the fxsave area (64-byte
    // aligned), then the frame; the handler is entered with rsp = frame, rsp + 8 aligned.
    let sp = if use_alt { alt_sp + alt_size } else { rsp.wrapping_sub(128) };
    // (an xsave image where the kernel enabled AVX: its header must start out zero, which
    // the fill below sees to)
    let fpsize = fpstate_size();
    let fpstate = sp.wrapping_sub(fpsize) & !63;
    let frame = (fpstate.wrapping_sub(FRAME_SIZE) & !15).wrapping_sub(8);
    let b = t.mm.output_slice(frame, fpstate + fpsize - frame)?;
    b.fill(0);
    put(b, 0, TRAMPOLINE + RETURN_OFF); // pretcode
    // ucontext: uc_flags = 0, uc_link = 0, uc_stack, uc_mcontext, uc_sigmask.
    put(b, UC_OFF as usize + 16, alt_sp);
    let ss_flags = if on_alt || use_alt { SS_ONSTACK } else if alt_disabled { SS_DISABLE } else { 0 };
    b[UC_OFF as usize + 24..UC_OFF as usize + 28].copy_from_slice(&ss_flags.to_le_bytes());
    put(b, UC_OFF as usize + 32, alt_size);
    for (i, r) in MC_REGS.iter().enumerate() {
        put(b, MC_OFF + i * 8, regs.0[*r]);
    }
    // eflags: the interrupted code's status flags and DF, which rt_sigreturn gives back
    // (a handler entered from an interrupt, as Go's preemption signal is, lands between
    // any two instructions: a compare and its branch among them).
    put(b, MC_OFF + 17 * 8, 0x202 | (regs.1 & RFLAGS_USER));
    put(b, MC_OFF + 18 * 8, 0x33 | (0x2b << 48)); // cs, ss
    put(b, MC_OFF + 21 * 8, saved_mask); // oldmask
    put(b, MC_OFF + 22 * 8, info.addr); // cr2
    put(b, MC_OFF + 23 * 8, fpstate);
    put(b, MASK_OFF, saved_mask);
    fill_siginfo(&mut b[INFO_OFF..INFO_OFF + 128], sig, info);

    // The handler runs with the signal (unless SA_NODEFER) and sa_mask blocked.
    let th = &mut t.threads[ti];
    let mut m = th.sigmask | act[3];
    if flags & SA_NODEFER == 0 {
        m |= bit(sig);
    }
    th.sigmask = m & !UNBLOCKABLE;
    if flags & SA_RESETHAND != 0 {
        t.sigactions[sig as usize] = [0; 4];
    }
    regs.0[R_RDI] = sig;
    regs.0[R_RSI] = frame + INFO_OFF as u64;
    regs.0[R_RDX] = frame + UC_OFF;
    regs.0[R_RAX] = 0;
    // The handler starts with the flags clear (DF above all: the ABI's function entry state).
    regs.1 = 0;
    regs.0[R_R10] = fpstate;
    regs.0[R_R8] = handler;
    regs.0[R_RIP] = TRAMPOLINE;
    regs.0[R_RSP] = frame;
    Ok(())
}

/// rt_sigreturn: the trampoline's syscall runs with rsp at the ucontext. Restore the
/// interrupted registers and the signal mask.
pub fn sigreturn(t: &mut Task, ti: usize, regs: &mut Regs) -> Result<(), i64> {
    let uc = regs.0[R_RSP];
    let b = t.mm.slice(uc, MASK_OFF as u64)?;
    let mc = MC_OFF - UC_OFF as usize;
    for (i, r) in MC_REGS.iter().enumerate() {
        regs.0[*r] = get(b, mc + i * 8);
    }
    regs.1 = get(b, mc + 17 * 8) & RFLAGS_USER;
    t.threads[ti].sigmask = get(b, MASK_OFF - UC_OFF as usize) & !UNBLOCKABLE;
    Ok(())
}

// --- syscalls --------------------------------------------------------------------------------------------

pub fn sigprocmask(t: &mut Task, ti: usize, how: u64, set: u64, old: u64) -> Result<i64, i64> {
    let cur = t.threads[ti].sigmask;
    if set != 0 {
        let s = t.mm.read_u64(set)?;
        t.threads[ti].sigmask = match how {
            SIG_BLOCK => cur | s,
            SIG_UNBLOCK => cur & !s,
            SIG_SETMASK => s,
            _ => return Err(EINVAL),
        } & !UNBLOCKABLE;
    }
    if old != 0 {
        t.mm.write_u64(old, cur)?;
    }
    Ok(0)
}

pub fn sigaltstack(t: &mut Task, ti: usize, ss: u64, old: u64) -> Result<i64, i64> {
    let (sp, size, disabled) = t.threads[ti].altstack;
    if old != 0 {
        let b = t.mm.output_slice(old, 24)?;
        put(b, 0, sp);
        let rsp = t.threads[ti].regs.0[R_RSP];
        let on = size != 0 && rsp > sp && rsp <= sp + size;
        let fl = if disabled { SS_DISABLE } else if on { SS_ONSTACK } else { 0 };
        b[8..12].copy_from_slice(&fl.to_le_bytes());
        b[12..16].fill(0);
        put(b, 16, size);
    }
    if ss != 0 {
        let b = t.mm.slice(ss, 24)?;
        let (nsp, nflags, nsize) = (get(b, 0), u32::from_le_bytes(b[8..12].try_into().unwrap()), get(b, 16));
        if nflags & SS_DISABLE != 0 {
            t.threads[ti].altstack = (0, 0, true);
        } else {
            if nsize < 2048 {
                return Err(ENOMEM);
            }
            t.threads[ti].altstack = (nsp, nsize, false);
        }
    }
    Ok(0)
}

/// Pending signals the thread could see (sigpending).
pub fn sigpending(t: &mut Task, ti: usize, set: u64) -> Result<i64, i64> {
    let p = pending_set(t, ti) & t.threads[ti].sigmask;
    t.mm.write_u64(set, p)?;
    Ok(0)
}

/// Snapshot of the queues for the trace log and `ps`.
#[allow(dead_code)]
pub fn pending_count(t: &Task) -> usize {
    t.pending.len() + t.threads.iter().map(|th| th.pending.len()).sum::<usize>()
}

/// Flags of a task's sigaction for `sig` (SA_NOCLDWAIT lookups).
pub fn flags(t: &Task, sig: u64) -> u64 {
    t.sigactions[sig as usize][1]
}

/// Drop every pending signal (execve keeps them on Linux; thread exit drops the thread's).
#[allow(dead_code)]
pub fn clear_thread(th: &mut LThread) {
    th.pending = Vec::new();
}
