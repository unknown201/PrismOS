//! Threads: spawning within this process and creating them in others.

use prism_abi::{CapSlot, PAGE_SIZE, Result, Syscall, USER_STACK_SIZE, slots};

use crate::mem;
use crate::sys::*;

/// Create a new, empty process. Returns its Process cap (full rights).
pub fn process_create(flags: prism_abi::ProcFlags) -> Result<CapSlot> {
    process_create_with_slots(flags, 0)
}

/// `process_create` for a process that may hold up to `cap_slots` capabilities (0: the
/// default, `prism_abi::CAP_SLOTS_DEFAULT`; at most `prism_abi::CAP_SLOTS_MAX`).
pub fn process_create_with_slots(flags: prism_abi::ProcFlags, cap_slots: u64) -> Result<CapSlot> {
    check(syscall3(Syscall::ProcCreate, flags.bits(), cap_slots, 0)).map(|v| v as CapSlot)
}

/// `process_create_with_slots` whose kernel memory (its record, page tables, threads'
/// kernel stacks, endpoints and notifications, capability table) is charged to `pool`
/// (the program's budget) rather than the caller's own.
pub fn process_create_charged(flags: prism_abi::ProcFlags, cap_slots: u64, pool: CapSlot) -> Result<CapSlot> {
    check(syscall3(Syscall::ProcCreate, flags.bits(), cap_slots, pool as u64)).map(|v| v as CapSlot)
}

/// Name a process (0 = self) for kernel diagnostics.
pub fn process_set_name(process: CapSlot, name: &str) -> Result<()> {
    check(syscall3(Syscall::ProcSetName, process as u64, name.as_ptr() as u64, name.len() as u64)).map(|_| ())
}

/// Destroy another process: kills its threads and drops its capability table.
pub fn process_destroy(process: CapSlot) -> Result<u64> {
    check(syscall1(Syscall::ProcDestroy, process as u64))
}

/// Signal `ntf` with `bits` when the process's last thread dies.
pub fn process_set_exit_notification(process: CapSlot, ntf: CapSlot, bits: u64) -> Result<()> {
    check(syscall3(Syscall::ProcSetExitNotification, process as u64, ntf as u64, bits)).map(|_| ())
}

/// (live threads, mapped pages) of a process.
pub fn process_info(process: CapSlot) -> Result<(u64, u64)> {
    // The second word picks the variant (1: the kernel pid): 0, never what rsi held.
    let (r, pages) = syscall2_2(Syscall::ProcGetInfo, process as u64, 0);
    check(r).map(|threads| (threads, pages))
}

/// Route `process`'s syscalls and faults to `endpoint` (FOREIGN_ABI processes).
pub fn process_set_supervisor(process: CapSlot, endpoint: CapSlot) -> Result<()> {
    check(syscall2(Syscall::ProcSetSupervisor, process as u64, endpoint as u64)).map(|_| ())
}

/// The supervisor for `process`'s threads while they run on CPU `cpu` (an endpoint that
/// CPU owns keeps their syscalls on it); `process_set_supervisor` sets the fallback.
pub fn process_set_supervisor_on(process: CapSlot, endpoint: CapSlot, cpu: u32) -> Result<()> {
    check(syscall3(Syscall::ProcSetSupervisorOn, process as u64, endpoint as u64, cpu as u64)).map(|_| ())
}

/// The kernel's pid of `process` (foreign-ABI supervisor badges carry it).
pub fn process_kernel_pid(process: CapSlot) -> Result<u64> {
    check(syscall2(Syscall::ProcGetInfo, process as u64, 1))
}

/// Finish a parked foreign syscall on `thread`; the current IPC buffer is the reply.
pub fn foreign_resume(thread: CapSlot) -> Result<()> {
    check(syscall1(Syscall::ForeignResume, thread as u64)).map(|_| ())
}

/// Make a running foreign thread call its supervisor (`INTERRUPT`) at its next return to
/// user mode.
pub fn foreign_interrupt(thread: CapSlot) -> Result<()> {
    check(syscall1(Syscall::ForeignInterrupt, thread as u64)).map(|_| ())
}

/// Start (`true`) the kernel's profiler, or stop it and have it print its report on the
/// kernel console. Refused unless the kernel was built with `PRISM_KERNEL_PROF=1`.
pub fn prof(start: bool) -> Result<()> {
    check(syscall1(Syscall::Prof, start as u64)).map(|_| ())
}

/// Print futex waits older than `min_age_s` seconds on the kernel console.
pub fn futex_report(min_age_s: u64) -> u64 {
    check(syscall1(Syscall::FutexReport, min_age_s)).unwrap_or(0)
}

/// Wake up to `max` futex waiters of the word at `addr` in `process` (the kernel
/// holds foreign threads' futex waits). Returns how many.
pub fn futex_wake(process: CapSlot, addr: u64, max: u32) -> Result<u64> {
    check(syscall3(Syscall::FutexWake, process as u64, addr, max as u64))
}

/// Sleep while the word at `addr` holds `expected`, until `futex_wake(0, addr, ..)` or
/// for at most `timeout_us` microseconds (0: no limit). `WouldBlock`: the word holds
/// something else; `TimedOut`.
pub fn futex_wait(addr: *const core::sync::atomic::AtomicU32, expected: u32, timeout_us: u64) -> Result<()> {
    // (The fourth argument says whether the word is keyed by its frame: 0, by this process.)
    check(crate::sys::syscall4(Syscall::FutexWait, addr as u64, expected as u64, timeout_us, 0)).map(|_| ())
}

/// `futex_wait` on a word in memory other processes map too (a shared frame): a
/// `futex_wake` of the word from any of them ends the wait.
pub fn futex_wait_shared(addr: *const core::sync::atomic::AtomicU32, expected: u32, timeout_us: u64) -> Result<()> {
    check(crate::sys::syscall4(Syscall::FutexWait, addr as u64, expected as u64, timeout_us, 1)).map(|_| ())
}

/// This process's fault handler (`Syscall::FaultHandler`): a native thread that faults
/// enters `entry(frame)` with a `prism_abi::fault` frame instead of being killed.
pub fn set_fault_handler(entry: Option<extern "C" fn(*mut u64) -> !>) -> Result<()> {
    check(crate::sys::syscall1(Syscall::FaultHandler, entry.map_or(0, |f| f as *const () as usize as u64))).map(|_| ())
}

/// A service whose threads each serve a role (netd's request and poll threads, for one)
/// is no use with one of them gone: without this, a fault or a panic ends only that thread,
/// the process lives on, and its supervisor (init) never sees it end, so the role stays
/// dead until the machine restarts. After this call a fault (unless the program set a fault
/// handler of its own afterwards) or a panic in any thread ends the whole process, after
/// one line on the console: init then restarts it as a service that crashed.
pub fn end_process_with_any_thread() {
    WHOLE.store(true, core::sync::atomic::Ordering::Relaxed);
    let _ = set_fault_handler(Some(fault_ends_process));
}

pub(crate) static WHOLE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The process as a whole, from inside: every thread ends (ProcDestroy on itself).
pub(crate) fn end_this_process() -> ! {
    let _ = crate::sys::syscall1(Syscall::ProcDestroy, prism_abi::slots::SELF_PROCESS as u64);
    // Not reached: the caller's thread goes last.
    crate::sys::thread_exit()
}

extern "C" fn fault_ends_process(frame: *mut u64) -> ! {
    use prism_abi::fault::{ADDRESS, ERROR, RIP, VECTOR};
    // On the faulting thread's stack, in a fault: no allocation (the heap's lock may be
    // held by this very thread), one line written into a buffer here.
    struct Line { buf: [u8; 160], len: usize }
    impl core::fmt::Write for Line {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let n = s.len().min(self.buf.len() - self.len);
            self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
            self.len += n;
            Ok(())
        }
    }
    // SAFETY: the kernel passes a frame of `prism_abi::fault::WORDS` words.
    let w = |i: usize| unsafe { frame.add(i).read() };
    let mut line = Line { buf: [0; 160], len: 0 };
    let _ = core::fmt::write(&mut line, format_args!(
        "fault (vector {}) at rip={:#x} err={:#x} addr={:#x}: the whole process ends\n",
        w(VECTOR), w(RIP), w(ERROR), w(ADDRESS)
    ));
    crate::sys::debug_log(core::str::from_utf8(&line.buf[..line.len]).unwrap_or("fault: the whole process ends\n"));
    end_this_process()
}

/// Where a thread of this process continues when its fault cannot be handed to the fault
/// handler (`Syscall::FaultLast`): code that needs no stack and ends the process.
pub fn set_fault_last(entry: u64) -> Result<()> {
    check(crate::sys::syscall1(Syscall::FaultLast, entry)).map(|_| ())
}

/// The stack this thread's fault handler runs on (0: its current stack).
pub fn set_fault_stack(top: u64) -> Result<()> {
    check(crate::sys::syscall1(Syscall::FaultStack, top)).map(|_| ())
}

/// Interrupt the thread of this process with that index (`Syscall::ThreadInterrupt`): its
/// futex wait ends with `Interrupted`, or it enters the fault handler from its own code.
pub fn interrupt(index: u64) -> Result<()> {
    check(crate::sys::syscall1(Syscall::ThreadInterrupt, index)).map(|_| ())
}

/// End a fault handler: the thread continues with the frame's registers and flags.
pub fn fault_return(frame: *mut u64) -> ! {
    crate::sys::syscall1(Syscall::FaultReturn, frame as u64);
    // Only reached if the frame was refused (a kernel address in it): nothing to go back to.
    crate::sys::thread_exit()
}

/// This thread's FS base from now on (a C library's thread pointer). Only in a program
/// built with the feature `tls`: without it the runtime itself reads FS.
#[cfg(feature = "tls")]
pub fn set_fs_base(base: u64) -> Result<()> {
    check(crate::sys::syscall1(Syscall::ThreadSetFsBase, base)).map(|_| ())
}

pub fn process_freeze(process: CapSlot) -> Result<u64> {
    check(syscall1(Syscall::ProcFreeze, process as u64))
}

pub fn process_resume(process: CapSlot) -> Result<u64> {
    check(syscall1(Syscall::ProcResume, process as u64))
}

/// Serialise a frozen process into `buf`; returns bytes needed (even if larger than buf).
pub fn process_export(process: CapSlot, buf: &mut [u8]) -> Result<u64> {
    check(syscall3(Syscall::ProcExport, process as u64, buf.as_mut_ptr() as u64, buf.len() as u64))
}

/// Measure the blob size a frozen process would export.
pub fn process_export_size(process: CapSlot) -> Result<u64> {
    check(syscall3(Syscall::ProcExport, process as u64, 0, 0))
}

/// Rebuild a process from a blob; `reserved` bits mark slots the caller will fill.
pub fn process_import(process: CapSlot, blob: &[u8], reserved: u64) -> Result<u64> {
    check(syscall4(Syscall::ProcImport, process as u64, blob.as_ptr() as u64, blob.len() as u64, reserved))
}

/// (CPU microseconds, IPC operations) of a process.
pub fn process_stats(process: CapSlot) -> Result<(u64, u64)> {
    let (r, ops) = syscall1_2(Syscall::ProcGetStats, process as u64);
    check(r).map(|cpu| (cpu, ops))
}

/// Create a suspended thread in `process` (0 = self). `ipc_frame` must be a single
/// writable frame the kernel maps as the thread's IPC page.
pub fn create(process: CapSlot, entry: u64, stack_top: u64, arg: u64, ipc_frame: CapSlot) -> Result<CapSlot> {
    check(syscall5(
        Syscall::ThreadCreate,
        process as u64,
        entry,
        stack_top,
        arg,
        ipc_frame as u64,
    ))
    .map(|v| v as CapSlot)
}

/// `create`, also returning the thread's index within its process (the low 16 bits of a
/// foreign-ABI supervisor badge).
pub fn create_indexed(process: CapSlot, entry: u64, stack_top: u64, arg: u64, ipc_frame: CapSlot) -> Result<(CapSlot, u32)> {
    let (r, index) = syscall5_2(Syscall::ThreadCreate, process as u64, entry, stack_top, arg, ipc_frame as u64);
    check(r).map(|v| (v as CapSlot, index as u32))
}

pub fn start(thread: CapSlot) -> Result<()> {
    check(syscall1(Syscall::ThreadStart, thread as u64)).map(|_| ())
}

pub fn set_priority(thread: CapSlot, priority: u64) -> Result<()> {
    check(syscall2(Syscall::ThreadSetPriority, thread as u64, priority)).map(|_| ())
}

/// Spawn a thread in this process running `f(arg)`. Allocates its stack and IPC page.
pub fn spawn(f: extern "C" fn(u64) -> !, arg: u64) -> Result<CapSlot> {
    let stack_pages = USER_STACK_SIZE / PAGE_SIZE;
    let (_stack_frame, stack_va) = mem::alloc_mapped(stack_pages)?;
    let ipc_frame = mem::alloc_frames(1)?;
    let stack_top = stack_va + USER_STACK_SIZE - 8;
    let t = create(slots::SELF_PROCESS, f as usize as u64, stack_top, arg, ipc_frame)?;
    start(t)?;
    Ok(t)
}
