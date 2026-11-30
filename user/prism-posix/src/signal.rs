//! POSIX signals for the C library (docs/proposals/2026-11-29-native-node.md, "Signals").
//!
//! The kernel knows nothing of signals. A signal is a bit in a pending set here: one set
//! a thread, one for the process. Each thread has its mask. Handlers are the process's
//! (`sigaction`). Two things run a handler:
//!
//! - **At the edge of a library call.** Every `__prism_call` ends by looking at what is
//!   pending and not blocked for its thread and runs those handlers there, as ordinary
//!   calls (on the alternate stack when the action says so). `raise` is therefore
//!   synchronous, as POSIX wants; a signal from another thread or process reaches a
//!   thread at its next call. `sigsuspend`, `pause` and `sigtimedwait` sleep until one is
//!   there.
//! - **A fault** (the kernel's fault delivery, K3): the handler the kernel enters maps the
//!   CPU exception onto SIGSEGV, SIGBUS, SIGFPE, SIGILL or SIGTRAP. Without a handler for
//!   it the program ends with that signal as its status. With one, the kernel's frame is
//!   answered at once with a jump into `dispatch` (so the kernel no longer counts the
//!   thread as inside a fault: the handler may fault again, or leave with `siglongjmp`),
//!   which saves the SSE and AVX registers, calls the handler with the registers in a
//!   `ucontext_t`, and resumes what was interrupted through one more deliberate fault
//!   that the first handler turns into the kernel's `FaultReturn`.
//!
//! A default action is: end the program (its wait status is the signal), or nothing for
//! SIGCHLD, SIGCONT, SIGURG and SIGWINCH. Stopping is not there: the stop signals do
//! nothing.

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering};

use prism_abi::fault as f;
use prism_rt::{dprintln, thread};
use spin::Mutex;

use crate::local::Wake;
use crate::{EAGAIN, EINVAL, ENOMEM, R, bytes, bytes_mut};

pub const EINTR: i64 = 4;
const ESRCH: i64 = 3;
const EPERM: i64 = 1;

pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGBUS: u32 = 7;
pub const SIGFPE: u32 = 8;
pub const SIGKILL: u32 = 9;
pub const SIGSEGV: u32 = 11;
pub const SIGPIPE: u32 = 13;
pub const SIGCHLD: u32 = 17;
const SIGCONT: u32 = 18;
const SIGSTOP: u32 = 19;
const SIGURG: u32 = 23;
const SIGWINCH: u32 = 28;
const NSIG: usize = 65;

const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;
const SS_ONSTACK: u64 = 1;
const SS_DISABLE: u64 = 2;
const MINSIGSTKSZ: u64 = 2048;

const fn bit(sig: u32) -> u64 {
    1 << (sig - 1)
}

/// Never blocked, caught or ignored.
const UNMASKABLE: u64 = bit(SIGKILL) | bit(SIGSTOP);
const IGNORED_BY_DEFAULT: u64 = bit(SIGCHLD) | bit(SIGCONT) | bit(SIGURG) | bit(SIGWINCH) | bit(SIGSTOP) | bit(20) | bit(21) | bit(22);

#[derive(Clone, Copy)]
struct Action {
    handler: u64,
    flags: u64,
    mask: u64,
}

static ACTIONS: Mutex<[Action; NSIG]> = Mutex::new([Action { handler: SIG_DFL, flags: 0, mask: 0 }; NSIG]);

/// A thread's signal state, by its index in the process. Atomics: a fault handler reads
/// it, and other threads set its pending bits.
struct Thread {
    mask: AtomicU64,
    pending: AtomicU64,
    /// The alternate stack: its lowest address, its size (0: none).
    alt_base: AtomicU64,
    alt_size: AtomicU64,
    /// The frame `dispatch` wants resumed (its deliberate fault is under way).
    resume: AtomicU64,
}

static THREADS: [Thread; prism_abi::MAX_THREADS_PER_PROCESS as usize] =
    [const { Thread { mask: AtomicU64::new(0), pending: AtomicU64::new(0), alt_base: AtomicU64::new(0), alt_size: AtomicU64::new(0), resume: AtomicU64::new(0) } }; prism_abi::MAX_THREADS_PER_PROCESS as usize];
/// Signals for the process: any thread that does not block one takes it.
static PROCESS: AtomicU64 = AtomicU64::new(0);
/// Bumped whenever a signal is made pending: `sigsuspend` and `sigtimedwait` sleep on it.
static ARRIVED: Wake = Wake::new();

fn me() -> &'static Thread {
    &THREADS[prism_rt::thread_block().thread_index as usize % THREADS.len()]
}

/// A new thread starts with its maker's mask and nothing pending (its index may have been
/// another thread's before).
pub(crate) fn thread_started(index: u64, mask: u64) {
    let t = &THREADS[index as usize % THREADS.len()];
    t.mask.store(mask, Ordering::Release);
    t.pending.store(0, Ordering::Release);
    t.alt_size.store(0, Ordering::Release);
    t.resume.store(0, Ordering::Release);
}

pub(crate) fn mask() -> u64 {
    me().mask.load(Ordering::Acquire)
}

// --- making a signal pending ---------------------------------------------------------------------

/// A signal for the process (`kill` of itself, from its parent, SIGCHLD).
pub fn send_process(sig: u32) {
    if (1..NSIG as u32).contains(&sig) {
        PROCESS.fetch_or(bit(sig), Ordering::AcqRel);
        ARRIVED.notify();
    }
}

/// A signal for one thread (`pthread_kill`, `raise`, SIGPIPE for the writer).
pub fn send_thread(tid: i64, sig: u32) -> R {
    if !(1..=THREADS.len() as i64).contains(&tid) {
        return Err(ESRCH);
    }
    if sig != 0 {
        THREADS[tid as usize - 1].pending.fetch_or(bit(sig), Ordering::AcqRel);
        ARRIVED.notify();
    }
    Ok(0)
}

pub fn send_self(sig: u32) {
    let _ = send_thread(crate::thread::tid(), sig);
}

/// From the thread that listens to procd (`proc.rs`), which no handler ever runs on: a
/// signal for the process arrived from outside. One whose action is to end the program
/// ends it here and now, whatever its threads are doing; any other waits for a thread to
/// reach a library call.
pub(crate) fn from_outside(sig: u32) {
    if !(1..NSIG as u32).contains(&sig) {
        return;
    }
    let handler = ACTIONS.lock()[sig as usize].handler;
    if handler == SIG_DFL && IGNORED_BY_DEFAULT & bit(sig) == 0 {
        terminate(sig, "");
    }
    send_process(sig);
}

// --- the calls -------------------------------------------------------------------------------------

/// `rt_sigaction(sig, act, old)`: musl's `struct k_sigaction` is the handler, the flags,
/// a restorer (unused: a handler returns into this library) and the mask.
pub fn sigaction(sig: i64, act: i64, old: i64) -> R {
    if !(1..NSIG as i64).contains(&sig) {
        return Err(EINVAL);
    }
    let word = |b: &[u8], i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    // (The caller's memory is read before the lock is taken: the fault handler takes it.)
    let new = match act {
        0 => None,
        _ if UNMASKABLE & bit(sig as u32) != 0 => return Err(EINVAL),
        _ => {
            // SAFETY: the C library's `struct k_sigaction`.
            let b = unsafe { bytes(act, 32)? };
            Some(Action { handler: word(b, 0), flags: word(b, 1), mask: word(b, 3) & !UNMASKABLE })
        }
    };
    let before = {
        let mut actions = ACTIONS.lock();
        let before = actions[sig as usize];
        if let Some(new) = new {
            actions[sig as usize] = new;
        }
        before
    };
    if old != 0 {
        // SAFETY: as above.
        let b = unsafe { bytes_mut(old, 32)? };
        for (i, v) in [before.handler, before.flags, 0, before.mask].into_iter().enumerate() {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
    }
    Ok(0)
}

/// `rt_sigprocmask(how, set, old)`: the calling thread's mask.
pub fn sigprocmask(how: i64, set: i64, old: i64) -> R {
    let t = me();
    let before = t.mask.load(Ordering::Acquire);
    if set != 0 {
        // SAFETY: the C library's 8-byte signal set.
        let set = u64::from_le_bytes(unsafe { bytes(set, 8)? }.try_into().unwrap());
        let new = match how {
            0 => before | set,
            1 => before & !set,
            2 => set,
            _ => return Err(EINVAL),
        };
        t.mask.store(new & !UNMASKABLE, Ordering::Release);
    }
    if old != 0 {
        // SAFETY: as above.
        unsafe { bytes_mut(old, 8)? }.copy_from_slice(&before.to_le_bytes());
    }
    Ok(0)
}

/// `rt_sigpending(set)`: what is pending for the thread and blocked by it.
pub fn sigpending(set: i64) -> R {
    let t = me();
    let pending = (t.pending.load(Ordering::Acquire) | PROCESS.load(Ordering::Acquire)) & t.mask.load(Ordering::Acquire);
    // SAFETY: the C library's signal set.
    unsafe { bytes_mut(set, 8)? }.copy_from_slice(&pending.to_le_bytes());
    Ok(0)
}

fn on_alt_stack(t: &Thread, sp: u64) -> bool {
    let (base, size) = (t.alt_base.load(Ordering::Acquire), t.alt_size.load(Ordering::Acquire));
    size != 0 && (base..base + size).contains(&sp)
}

fn stack_pointer() -> u64 {
    let sp: u64;
    // SAFETY: reads a register.
    unsafe { asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags)) };
    sp
}

/// `sigaltstack(new, old)`: `stack_t` is the address, flags (an int) and the size.
pub fn sigaltstack(new: i64, old: i64) -> R {
    let t = me();
    let (base, size) = (t.alt_base.load(Ordering::Acquire), t.alt_size.load(Ordering::Acquire));
    let on = on_alt_stack(t, stack_pointer());
    if new != 0 {
        if on {
            return Err(EPERM);
        }
        // SAFETY: the C library's `stack_t`.
        let b = unsafe { bytes(new, 24)? };
        let (sp, flags, len) = (u64::from_le_bytes(b[..8].try_into().unwrap()), u32::from_le_bytes(b[8..12].try_into().unwrap()) as u64, u64::from_le_bytes(b[16..].try_into().unwrap()));
        if flags & SS_DISABLE != 0 {
            t.alt_size.store(0, Ordering::Release);
        } else if flags != 0 {
            return Err(EINVAL);
        } else if len < MINSIGSTKSZ {
            return Err(ENOMEM);
        } else {
            t.alt_base.store(sp, Ordering::Release);
            t.alt_size.store(len, Ordering::Release);
        }
    }
    if old != 0 {
        // SAFETY: as above.
        let b = unsafe { bytes_mut(old, 24)? };
        b.fill(0);
        b[..8].copy_from_slice(&base.to_le_bytes());
        b[8..12].copy_from_slice(&((if size == 0 { SS_DISABLE } else if on { SS_ONSTACK } else { 0 }) as u32).to_le_bytes());
        b[16..].copy_from_slice(&size.to_le_bytes());
    }
    Ok(0)
}

/// `rt_sigsuspend(mask)` and `pause` (no mask given): sleep until a handler has run.
pub fn sigsuspend(set: i64) -> R {
    let t = me();
    let before = t.mask.load(Ordering::Acquire);
    if set != 0 {
        // SAFETY: the C library's signal set.
        let set = u64::from_le_bytes(unsafe { bytes(set, 8)? }.try_into().unwrap());
        t.mask.store(set & !UNMASKABLE, Ordering::Release);
    }
    loop {
        let seen = ARRIVED.version();
        // The handler runs with the temporary mask in place; the old one is what it
        // returns to.
        if run_pending(Some(before)).0 {
            return Err(EINTR);
        }
        ARRIVED.sleep(seen, 0);
    }
}

/// `rt_sigtimedwait(set, info, timeout)`: take a pending signal of `set` without running
/// its handler.
pub fn sigtimedwait(set: i64, info: i64, timeout: i64) -> R {
    // SAFETY: the C library's signal set.
    let set = u64::from_le_bytes(unsafe { bytes(set, 8)? }.try_into().unwrap()) & !UNMASKABLE;
    let until = match timeout {
        0 => None,
        at => {
            // SAFETY: the C library's `struct timespec`.
            let b = unsafe { bytes(at, 16)? };
            let (sec, nsec) = (i64::from_le_bytes(b[..8].try_into().unwrap()), i64::from_le_bytes(b[8..].try_into().unwrap()));
            if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                return Err(EINVAL);
            }
            Some(prism_rt::sys::uptime_us() + sec as u64 * 1_000_000 + nsec as u64 / 1000)
        }
    };
    let t = me();
    loop {
        let seen = ARRIVED.version();
        if let Some(sig) = take(&t.pending, set).or_else(|| take(&PROCESS, set)) {
            if info != 0 {
                // SAFETY: the C library's `siginfo_t`.
                let b = unsafe { bytes_mut(info, 128)? };
                b.fill(0);
                b[..4].copy_from_slice(&sig.to_le_bytes());
            }
            return Ok(sig as i64);
        }
        let left = match until {
            None => 0,
            Some(at) => match at.checked_sub(prism_rt::sys::uptime_us()) {
                Some(left) if left > 0 => left,
                _ => return Err(EAGAIN),
            },
        };
        ARRIVED.sleep(seen, left);
    }
}

// --- running handlers --------------------------------------------------------------------------------

/// Take the lowest signal of `set` out of a pending word.
fn take(pending: &AtomicU64, set: u64) -> Option<u32> {
    loop {
        let now = pending.load(Ordering::Acquire);
        let ready = now & set;
        if ready == 0 {
            return None;
        }
        let low = ready & ready.wrapping_neg();
        if pending.compare_exchange(now, now & !low, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return Some(low.trailing_zeros() + 1);
        }
    }
}

/// Is a signal waiting that the calling thread would take now?
pub fn waiting() -> bool {
    let t = me();
    (t.pending.load(Ordering::Relaxed) | PROCESS.load(Ordering::Relaxed)) & !t.mask.load(Ordering::Relaxed) != 0
}

/// The program ends with `sig` as its wait status.
fn terminate(sig: u32, detail: &str) -> ! {
    const NAMES: [&str; 16] = ["", "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGFPE", "SIGKILL", "SIGUSR1", "SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM"];
    match NAMES.get(sig as usize) {
        Some(name) => dprintln!("prism-posix: the program ends by {name}{detail}"),
        None => dprintln!("prism-posix: the program ends by signal {sig}{detail}"),
    }
    crate::end(sig as u64 & 0x7f)
}

global_asm!(
    // prism_call_on(stack top, f, a, b, c): f(a, b, c) on another stack.
    ".global __prism_call_on",
    "__prism_call_on:",
    "push rbp",
    "mov rbp, rsp",
    "mov rsp, rdi",
    "and rsp, -16",
    "mov rax, rsi",
    "mov rdi, rdx",
    "mov rsi, rcx",
    "mov rdx, r8",
    "call rax",
    "mov rsp, rbp",
    "pop rbp",
    "ret",
);

unsafe extern "C" {
    fn __prism_call_on(stack: u64, f: u64, a: u64, b: u64, c: u64);
}

/// `ucontext_t` (musl, x86_64): 936 bytes; the words this fills.
const UC_BYTES: usize = 936;
const UC_STACK: usize = 16;
const UC_GREGS: usize = 40;
const UC_FPREGS: usize = 224;
const UC_SIGMASK: usize = 296;
/// musl's order of `gregs`, as indexes into the kernel's fault frame.
const GREGS: [usize; 18] = [f::R8, f::R9, f::R10, f::R11, f::R12, f::R13, f::R14, f::R15, f::RDI, f::RSI, f::RBP, f::RBX, f::RDX, f::RAX, f::RCX, f::RSP, f::RIP, f::RFLAGS];

#[repr(C, align(16))]
struct Context([u8; UC_BYTES]);

/// Call `action`'s handler for `sig`: the mask it asks for while it runs, the alternate
/// stack if it asks for that, then the mask in the context it leaves (`old`, unless the
/// handler changed it).
fn call_handler(t: &Thread, sig: u32, action: Action, old: u64, info: &mut [u8; 128], uc: &mut Context) {
    let during = old | action.mask | if action.flags & SA_NODEFER != 0 { 0 } else { bit(sig) };
    t.mask.store(during & !UNMASKABLE, Ordering::Release);
    info[..4].copy_from_slice(&sig.to_le_bytes());
    let (base, size) = (t.alt_base.load(Ordering::Acquire), t.alt_size.load(Ordering::Acquire));
    let on = on_alt_stack(t, stack_pointer());
    uc.0[UC_STACK..UC_STACK + 8].copy_from_slice(&base.to_le_bytes());
    uc.0[UC_STACK + 8..UC_STACK + 12].copy_from_slice(&((if size == 0 { SS_DISABLE } else if on { SS_ONSTACK } else { 0 }) as u32).to_le_bytes());
    uc.0[UC_STACK + 16..UC_STACK + 24].copy_from_slice(&size.to_le_bytes());
    uc.0[UC_SIGMASK..UC_SIGMASK + 8].copy_from_slice(&old.to_le_bytes());
    let args = (sig as u64, info.as_mut_ptr() as u64, uc.0.as_mut_ptr() as u64);
    if action.flags & SA_ONSTACK != 0 && size != 0 && !on {
        // SAFETY: the program's handler, on the stack it named for handlers.
        unsafe { __prism_call_on(base + size, action.handler, args.0, args.1, args.2) };
    } else {
        // SAFETY: the program's handler: `void (*)(int, siginfo_t *, void *)`.
        let handler: extern "C" fn(u64, u64, u64) = unsafe { core::mem::transmute(action.handler) };
        handler(args.0, args.1, args.2);
    }
    let after = u64::from_le_bytes(uc.0[UC_SIGMASK..UC_SIGMASK + 8].try_into().unwrap());
    t.mask.store(after & !UNMASKABLE, Ordering::Release);
}

/// The action for `sig`, taken as a delivery takes it (SA_RESETHAND).
fn action_for(sig: u32) -> Action {
    let mut actions = ACTIONS.lock();
    let action = actions[sig as usize];
    if action.flags & SA_RESETHAND != 0 && action.handler > SIG_IGN {
        actions[sig as usize] = Action { handler: SIG_DFL, flags: 0, mask: 0 };
    }
    action
}

/// Run what is pending and not blocked for the calling thread. `old`: the mask a handler
/// returns to when it is not the current one (`sigsuspend`). Returns (a handler ran,
/// every handler that ran asked for interrupted calls to be restarted).
pub fn run_pending(old: Option<u64>) -> (bool, bool) {
    let t = me();
    let (mut ran, mut restart) = (false, true);
    loop {
        let open = !t.mask.load(Ordering::Acquire);
        let Some(sig) = take(&t.pending, open).or_else(|| take(&PROCESS, open)) else { break };
        let action = action_for(sig);
        match action.handler {
            SIG_IGN => {}
            SIG_DFL if IGNORED_BY_DEFAULT & bit(sig) != 0 => {}
            SIG_DFL => terminate(sig, ""),
            _ => {
                let mut info = [0u8; 128];
                let mut uc = Context([0; UC_BYTES]);
                let back = old.unwrap_or_else(|| t.mask.load(Ordering::Acquire));
                call_handler(t, sig, action, back, &mut info, &mut uc);
                ran = true;
                restart &= action.flags & SA_RESTART != 0;
                if old.is_some() {
                    // The temporary mask has done its work: one handler, then back.
                    break;
                }
            }
        }
    }
    (ran, restart)
}

// --- faults --------------------------------------------------------------------------------------------

/// The signal a CPU exception is, and its `si_code`.
fn fault_signal(vector: u64, error: u64) -> (u32, i32) {
    match vector {
        0 => (SIGFPE, 1),   // FPE_INTDIV
        16 | 19 => (SIGFPE, 6), // FPE_FLTINV: an unmasked x87 or SSE exception
        6 => (SIGILL, 2),   // ILL_ILLOPN
        3 | 1 => (SIGTRAP, 1),
        17 => (SIGBUS, 1),  // BUS_ADRALN
        // A page fault: nothing mapped there, or the access is not allowed.
        14 => (SIGSEGV, if error & f::ERROR_PRESENT != 0 { 2 } else { 1 }),
        _ => (SIGSEGV, 0x80), // SI_KERNEL: general protection and the rest
    }
}

/// Do the CPU and the kernel keep the registers with XSAVE (AVX and all), or FXSAVE?
fn has_xsave() -> bool {
    // CPUID leaf 1, ECX bit 27: OSXSAVE.
    core::arch::x86_64::__cpuid(1).ecx & (1 << 27) != 0
}

#[repr(C, align(64))]
struct Registers([u8; 4096]);

/// Where the kernel enters a faulting thread (`FaultHandler`), on that thread's own stack
/// below what it was using.
extern "C" fn fault_entry(frame: *mut u64) -> ! {
    let t = me();
    // `dispatch` is done: its deliberate fault is how it asks for the interrupted
    // registers back.
    let resume = t.resume.swap(0, Ordering::AcqRel);
    if resume != 0 {
        thread::fault_return(resume as *mut u64);
    }
    // SAFETY: the kernel's frame (`prism_abi::fault::WORDS` words).
    let w = unsafe { core::slice::from_raw_parts(frame, f::WORDS) };
    let (sig, _) = fault_signal(w[f::VECTOR], w[f::ERROR]);
    let action = ACTIONS.lock()[sig as usize];
    // No handler, or the signal is blocked or ignored: a fault cannot be waited out.
    if action.handler <= SIG_IGN || t.mask.load(Ordering::Acquire) & bit(sig) != 0 {
        let mut detail = [0u8; 96];
        let text = {
            use core::fmt::Write;
            let mut s = Text(&mut detail, 0);
            let _ = write!(s, " (exception {} at {:#x}, address {:#x})", w[f::VECTOR], w[f::RIP], w[f::ADDRESS]);
            s.1
        };
        terminate(sig, core::str::from_utf8(&detail[..text]).unwrap_or(""));
    }
    // Answer the kernel with a jump into `dispatch`, on the alternate stack if the action
    // asks for it and the thread is not on it already, else right below this frame.
    let (base, size) = (t.alt_base.load(Ordering::Acquire), t.alt_size.load(Ordering::Acquire));
    let top = if action.flags & SA_ONSTACK != 0 && size != 0 && !on_alt_stack(t, w[f::RSP]) { base + size } else { frame as u64 };
    let mut jump = [0u64; f::WORDS];
    jump.copy_from_slice(w);
    jump[f::RIP] = dispatch as *const () as usize as u64;
    // As a function is entered: 16-byte aligned before the return address.
    jump[f::RSP] = ((top - 64) & !15) - 8;
    jump[f::RDI] = frame as u64;
    thread::fault_return(jump.as_mut_ptr())
}

struct Text<'a>(&'a mut [u8], usize);

impl core::fmt::Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.0.len() - self.1);
        self.0[self.1..self.1 + n].copy_from_slice(&s.as_bytes()[..n]);
        self.1 += n;
        Ok(())
    }
}

/// A fault's handler, run as ordinary code of the thread: `frame` is what the kernel
/// saved of the interrupted code.
extern "C" fn dispatch(frame: *mut u64) -> ! {
    let t = me();
    // SAFETY: the kernel's frame, still on the interrupted stack.
    let w = unsafe { core::slice::from_raw_parts_mut(frame, f::WORDS) };
    let (sig, code) = fault_signal(w[f::VECTOR], w[f::ERROR]);
    // The interrupted code's SSE and AVX registers: the handler is compiled C and may
    // use them all.
    let mut regs = Registers([0; 4096]);
    let xsave = has_xsave();
    // SAFETY: a zeroed, 64-byte aligned area large enough for x87, SSE and AVX state.
    unsafe {
        if xsave {
            asm!("xsave64 [{}]", in(reg) regs.0.as_mut_ptr(), in("eax") u32::MAX, in("edx") u32::MAX, options(nostack));
        } else {
            asm!("fxsave64 [{}]", in(reg) regs.0.as_mut_ptr(), options(nostack));
        }
    }
    let mut info = [0u8; 128];
    info[8..12].copy_from_slice(&code.to_le_bytes());
    info[16..24].copy_from_slice(&w[f::ADDRESS].to_le_bytes());
    let mut uc = Context([0; UC_BYTES]);
    for (i, r) in GREGS.iter().enumerate() {
        uc.0[UC_GREGS + i * 8..UC_GREGS + i * 8 + 8].copy_from_slice(&w[*r].to_le_bytes());
    }
    // ERR, TRAPNO and CR2, where Linux has them.
    for (i, v) in [(19, w[f::ERROR]), (20, w[f::VECTOR]), (22, w[f::ADDRESS])] {
        uc.0[UC_GREGS + i * 8..UC_GREGS + i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    uc.0[UC_FPREGS..UC_FPREGS + 8].copy_from_slice(&(regs.0.as_ptr() as u64).to_le_bytes());
    let action = action_for(sig);
    if action.handler <= SIG_IGN {
        terminate(sig, "");
    }
    let old = t.mask.load(Ordering::Acquire);
    call_handler(t, sig, action, old, &mut info, &mut uc);
    // The handler may have changed where and with what the code goes on.
    for (i, r) in GREGS.iter().enumerate() {
        w[*r] = u64::from_le_bytes(uc.0[UC_GREGS + i * 8..UC_GREGS + i * 8 + 8].try_into().unwrap());
    }
    // SAFETY: the area saved above.
    unsafe {
        if xsave {
            asm!("xrstor64 [{}]", in(reg) regs.0.as_ptr(), in("eax") u32::MAX, in("edx") u32::MAX, options(nostack));
        } else {
            asm!("fxrstor64 [{}]", in(reg) regs.0.as_ptr(), options(nostack));
        }
    }
    t.resume.store(frame as u64, Ordering::Release);
    // SAFETY: an invalid opcode on purpose: `fault_entry` answers it with the frame.
    unsafe { asm!("ud2", options(noreturn)) }
}

/// A C program's start: faults go to signals from here on.
pub fn init() {
    if thread::set_fault_handler(Some(fault_entry)).is_err() {
        dprintln!("prism-posix: no fault handler: a fault ends the thread it happens on, without a signal");
    }
}
