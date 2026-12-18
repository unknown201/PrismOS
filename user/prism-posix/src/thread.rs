//! Threads for the C library: what musl's `clone`, `exit`, `gettid`, `set_tid_address`
//! and `futex` calls become (M2 of docs/proposals/2026-11-29-native-node.md).
//!
//! A thread is a kernel thread of this process with the stack the C library made for it
//! and the C library's thread pointer as its FS base (`ThreadSetFsBase`). Its id is its
//! index in the process plus one, so the first thread is 1, like the process. The word a
//! joiner waits on (`CLONE_CHILD_CLEARTID`, `set_tid_address`) is kept in the thread's
//! own block and handed to the kernel when the thread ends: the kernel clears it and
//! wakes the joiner only once the thread can run no more code on its stack.
//!
//! A futex is the kernel's (`FutexWait`, `FutexWake`), keyed by this process and the
//! address. There is no fork, so "shared" and "private" futexes are the same thing here.

use alloc::boxed::Box;
use core::ffi::c_void;

use prism_abi::{Error, Syscall, slots};
use prism_rt::{cap, mem, sys, thread};

use crate::{EAGAIN, EFAULT, EINVAL, ENOMEM, ENOSYS, ETIMEDOUT, R, bytes};

const CLONE_VM: u64 = 0x100;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;

/// This thread's id.
pub fn tid() -> i64 {
    prism_rt::thread_block().thread_index as i64 + 1
}

/// `set_tid_address`: the word the kernel clears when this thread ends.
pub fn set_clear_address(addr: i64) -> R {
    prism_rt::thread_block().local = addr as u64;
    Ok(tid())
}

/// The calling thread ends (the C library's `exit` call: one thread, not the program).
pub fn exit_thread() -> ! {
    crate::signal::thread_ended();
    sys::thread_exit_clearing(prism_rt::thread_block().local)
}

struct Start {
    start: unsafe extern "C" fn(*mut c_void) -> i32,
    arg: *mut c_void,
    tls: u64,
    clear: u64,
}

/// Where a new thread begins, on its own stack.
extern "C" fn begin(start: u64) -> ! {
    // SAFETY: the Box `clone` leaked for this thread, read once.
    let s = unsafe { Box::from_raw(start as *mut Start) };
    prism_rt::thread_block().local = s.clear;
    if s.tls != 0 && thread::set_fs_base(s.tls).is_err() {
        prism_rt::dprintln!("prism-posix: a new thread could not set its thread pointer");
        exit_thread();
    }
    let (f, arg) = (s.start, s.arg);
    drop(s);
    // SAFETY: the C library's thread start function and its argument.
    unsafe { f(arg) };
    exit_thread()
}

/// musl's `__clone(start, stack, flags, arg, ptid, tls, ctid)` for a new thread of this
/// process: its id, or `-errno`. Anything but a thread (a fork-like clone) is `-ENOSYS`.
///
/// # Safety
/// `stack` is the top of a mapped stack that stays mapped while the thread runs; `ptid`
/// and `ctid` are writable words when their flags are set; `tls` is the C library's
/// thread pointer for the new thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __prism_clone(
    start: unsafe extern "C" fn(*mut c_void) -> i32,
    stack: *mut c_void,
    flags: u64,
    arg: *mut c_void,
    ptid: *mut i32,
    tls: u64,
    ctid: *mut i32,
) -> i64 {
    if flags & (CLONE_VM | CLONE_THREAD) != CLONE_VM | CLONE_THREAD {
        return -ENOSYS;
    }
    if stack.is_null() {
        return -EINVAL;
    }
    // (A thread's records are lasting: see `crate::short`. EAGAIN is what
    // `pthread_create` gives for a lack of resources.)
    if crate::short() {
        return -crate::EAGAIN;
    }
    let Ok(ipc_frame) = mem::alloc_frames(1) else { return -ENOMEM };
    let record = Box::into_raw(Box::new(Start {
        start,
        arg,
        tls: if flags & CLONE_SETTLS != 0 { tls } else { 0 },
        clear: if flags & CLONE_CHILD_CLEARTID != 0 { ctid as u64 } else { 0 },
    }));
    // As a function is entered: the stack 16-byte aligned before the return address.
    let top = (stack as u64 & !15) - 8;
    let (r, index) = sys::syscall5_2(Syscall::ThreadCreate, slots::SELF_PROCESS as u64, begin as *const () as usize as u64, top, record as u64, ipc_frame as u64);
    // The kernel holds the frame now (or the call failed): our capability to it goes.
    let _ = cap::delete(ipc_frame);
    let slot = match sys::check(r) {
        Ok(slot) => slot as prism_abi::CapSlot,
        Err(e) => {
            // SAFETY: never handed to a thread.
            drop(unsafe { Box::from_raw(record) });
            return -(if e == Error::OutOfSlots { EAGAIN } else { ENOMEM });
        }
    };
    let id = index as i64 + 1;
    // Its signal mask is its maker's; nothing is pending for it.
    crate::signal::thread_started(index, crate::signal::mask());
    if flags & CLONE_PARENT_SETTID != 0 && !ptid.is_null() {
        // SAFETY: the caller's word. Written before the thread runs.
        unsafe { ptid.write(id as i32) };
    }
    let started = thread::start(slot);
    let _ = cap::delete(slot);
    if started.is_err() {
        return -EAGAIN;
    }
    id
}

const FUTEX_WAIT: i64 = 0;
const FUTEX_WAKE: i64 = 1;
const FUTEX_REQUEUE: i64 = 3;
const FUTEX_CMP_REQUEUE: i64 = 4;
const FUTEX_PRIVATE: i64 = 128;

/// The `futex` call: wait (with a relative `struct timespec` timeout or none) and wake.
/// A requeue wakes the waiters it would have moved: they find the other lock taken and
/// wait on it themselves, which is what moving them would have come to, less efficiently.
pub fn futex(addr: i64, op: i64, val: i64, timeout: i64, _addr2: i64, _val3: i64) -> R {
    match op & !FUTEX_PRIVATE {
        FUTEX_WAIT => {
            let us = if timeout == 0 {
                0
            } else {
                // SAFETY: the C library's `struct timespec`.
                let t = unsafe { bytes(timeout, 16)? };
                let (sec, nsec) = (i64::from_le_bytes(t[..8].try_into().unwrap()), i64::from_le_bytes(t[8..].try_into().unwrap()));
                if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                    return Err(EINVAL);
                }
                // 0 means "no timeout" to the kernel: a timeout of nothing is one microsecond.
                (sec as u64).saturating_mul(1_000_000).saturating_add((nsec as u64).div_ceil(1000)).max(1)
            };
            // A signal for this thread ends the wait, or keeps it from beginning (the
            // kernel's `ThreadInterrupt`; see `signal.rs`): the handler runs at this
            // call's edge and the C library waits again where its wait is not one a
            // signal ends.
            // A word in memory another process maps too (a named semaphore): its wake
            // comes from that process. The kernel keys such a wait by the word's frame
            // (`futex_wait_shared`, K8), and a wake from any process that maps it ends it.
            let across = crate::mm::shared_with_others(addr as u64);
            let _asleep = crate::signal::sleeping(crate::signal::SLEEP_FUTEX, addr as u64);
            if crate::signal::waiting() {
                return Err(crate::signal::EINTR);
            }
            let word = addr as *const core::sync::atomic::AtomicU32;
            match if across { thread::futex_wait_shared(word, val as u32, us) } else { thread::futex_wait(word, val as u32, us) } {
                _ if crate::signal::waiting() => Err(crate::signal::EINTR),
                // Interrupted for a signal another thread took meanwhile: a wake-up
                // without cause, which a futex wait may always have.
                Ok(()) | Err(Error::Interrupted) => Ok(0),
                Err(Error::WouldBlock) => Err(EAGAIN),
                Err(Error::TimedOut) => Err(ETIMEDOUT),
                Err(Error::Fault) => Err(EFAULT),
                Err(_) => Err(EINVAL),
            }
        }
        FUTEX_WAKE => thread::futex_wake(0, addr as u64, val.clamp(0, u32::MAX as i64) as u32).map(|n| n as i64).map_err(|_| EINVAL),
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            // `timeout` carries the number to requeue.
            let n = (val.max(0) as u64).saturating_add(timeout.max(0) as u64).min(u32::MAX as u64) as u32;
            thread::futex_wake(0, addr as u64, n).map(|n| n as i64).map_err(|_| EINVAL)
        }
        _ => Err(ENOSYS),
    }
}

/// Sleep for `us` microseconds, or until a signal the thread would take arrives: then
/// what was left of the time.
pub fn sleep_us_or_signal(us: u64) -> Result<(), u64> {
    let wake = crate::local::Wake::new();
    let until = sys::uptime_us() + us;
    loop {
        let now = sys::uptime_us();
        if now >= until {
            return Ok(());
        }
        if wake.sleep(0, until - now) {
            return Err(until.saturating_sub(sys::uptime_us()));
        }
    }
}

/// Sleep for `us` microseconds: a futex wait on a word nobody wakes.
pub fn sleep_us(us: u64) {
    let word = core::sync::atomic::AtomicU32::new(0);
    let until = sys::uptime_us() + us;
    loop {
        let now = sys::uptime_us();
        if now >= until {
            return;
        }
        let _ = thread::futex_wait(&word, 0, until - now);
    }
}
