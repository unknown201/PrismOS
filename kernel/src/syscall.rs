//! Syscall dispatch (spec Section 3.2). Arguments: rdi, rsi, rdx, r10, r8, r9.

use alloc::sync::Arc;

use prism_abi::{Error, IPC_BUFFER_BASE, MAX_THREADS_PER_PROCESS, PAGE_SIZE, ProcFlags, Rights, Syscall};
use x86_64::instructions::port::{Port, PortReadOnly, PortWriteOnly};
use x86_64::PhysAddr;

use crate::arch::x86_64::trap::TrapFrame;
use crate::cap::{Capability, Object};
use crate::ipc::{self, Outcome};
use crate::mm::addrspace::{MapError, USER_END};
use crate::obj::{Endpoint, Interrupt, KernelStack, Notification, Process, SchedState, Thread, ThreadState};
use crate::sched;

type R = Result<Outcome, Error>;

fn ok(v: u64) -> R {
    Ok(Outcome::Done(v))
}

impl From<MapError> for Error {
    fn from(e: MapError) -> Self {
        match e {
            MapError::AlreadyMapped => Error::AlreadyMapped,
            MapError::NotMapped => Error::NotMapped,
            MapError::OutOfMemory => Error::OutOfMemory,
            MapError::InvalidAddress => Error::InvalidArgument,
        }
    }
}

/// Entry from the `syscall` path. Returns the frame to resume.
pub fn handle(frame: &mut TrapFrame) -> *mut TrapFrame {
    sched::note_entry(frame);
    let Some(cur) = sched::current() else {
        panic!("syscall with no current thread");
    };
    if cur.is_foreign() {
        crate::cpu::note_kernel_entry(0x400 | (frame.rax & 0x1ff));
        crate::foreign::on_syscall(&cur, frame);
        return sched::finish(frame);
    }
    crate::cpu::note_kernel_entry(0x200 | (frame.rax & 0xff));
    let result = match Syscall::from_u64(frame.rax) {
        Some(n) => match owner_cpu(&cur, n, frame) {
            Some(cpu) if cpu != crate::cpu::current() => {
                // State this call touches belongs to another CPU: go there and issue the
                // call again (rax still holds its number).
                rerun_on(frame, cpu);
                Ok(Outcome::Blocked)
            }
            _ => dispatch(&cur, n, frame),
        },
        None => Err(Error::InvalidSyscall),
    };
    match result {
        Ok(Outcome::Done(v)) => frame.rax = v,
        Ok(Outcome::Blocked) => {} // set_return fills rax when the thread resumes
        Err(e) => frame.rax = e as i64 as u64,
    }
    sched::finish(frame)
}

/// Move the current thread to `cpu`, where it re-executes the `syscall` instruction that
/// brought it here.
pub fn rerun_on(frame: &mut TrapFrame, cpu: u32) {
    frame.rip -= 2; // `syscall` is 0F 05
    sched::move_current(cpu);
}

/// The CPU that must run syscall `n` (SMP proposal, Section 6): the owner of the endpoint
/// or notification it waits on, of the caller it replies to, of the thread it controls.
/// None when any CPU can. Lookups that fail here fail again in `dispatch`, which reports
/// the error.
fn owner_cpu(cur: &Arc<Thread>, n: Syscall, f: &TrapFrame) -> Option<u32> {
    let proc_ = cur.process.as_ref()?;
    let a = f.rdi;
    let caps = || proc_.caps.lock();
    let replying = || cur.reply_to.borrow().as_ref().map(|c| c.owner());
    match n {
        Syscall::Send | Syscall::Call => caps().endpoint(a as u32, Rights::SEND).ok().map(|(ep, _)| ep.senders.owner()),
        Syscall::Recv => caps().endpoint(a as u32, Rights::RECV).ok().map(|(ep, _)| ep.senders.owner()),
        // The reply first, where the caller is; the receive half then moves on if needed
        // (re-issued, the reply part finds nothing left to reply to).
        Syscall::ReplyRecv => replying()
            .or_else(|| caps().endpoint(a as u32, Rights::RECV).ok().map(|(ep, _)| ep.senders.owner())),
        Syscall::Reply => replying(),
        Syscall::NtfWait => caps().notification(a as u32, Rights::RECV).ok().map(|(n, _)| n.waiters.owner()),
        // `ForeignResume` reaches a thread on another CPU through its inbox instead.
        Syscall::ThreadStart | Syscall::ThreadSetPriority => {
            caps().thread(a as u32, Rights::CONTROL).ok().map(|(t, _)| t.owner())
        }
        // Freeze and destroy act on each CPU's threads in turn (their arms move on when
        // threads remain elsewhere); resume and export find every thread on CPU 0.
        Syscall::ProcResume | Syscall::ProcExport => {
            let target = target_process(cur, a).ok()?;
            crate::migrate::owner_cpu(&target, false)
        }
        _ => None,
    }
}

/// After a shootdown: free the page tables that the unmapped `gone` ranges left empty.
/// After the shootdown for an unmap (counted in `inflight` when its entries were
/// cleared): free the tables its ranges left empty, once no other unmap is between
/// clearing its entries and its shootdown. A table freed while another CPU may still
/// cache it is a table that CPU walks after its frame is reused: wrong translations in
/// a Linux process (pages of another frame, read-only) and in linuxd's mirror.
fn prune_after(target: &Arc<Process>, gone: &[crate::mm::addrspace::Mapping]) {
    let mut space = target.space.lock();
    space.inflight = space.inflight.saturating_sub(1);
    for m in gone {
        space.prune_later.push((m.vaddr, m.vaddr + m.count * 4096));
    }
    if space.inflight != 0 {
        return;
    }
    let ranges = core::mem::take(&mut space.prune_later);
    let mut detached = alloc::vec::Vec::new();
    for (start, end) in ranges {
        space.prune_tables(start, end, &mut detached);
    }
    if detached.is_empty() {
        return;
    }
    let l4 = space.l4().as_u64();
    drop(space);
    // Every CPU forgets the detached tables (this one too, when it runs this space:
    // linuxd's own mirror) before their frames can be reused.
    crate::cpu::shootdown(l4);
    if x86_64::registers::control::Cr3::read().0.start_address().as_u64() == l4 {
        x86_64::instructions::tlb::flush_all();
    }
    let freed = detached.len();
    for table in detached {
        crate::mm::frame::free_frames(table, 1);
        crate::mm::frame::TABLE_FRAMES.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
    }
    target.space.lock().tables_freed(freed);
}

/// Run `f` on the caller's buffer `[ptr, ptr + len)` in its own (active) address space.
///
/// The pages are filled first (`prepare_user`), then the caller's space lock is taken and
/// every page is looked up again under it (present, and writable for `write`): the lock
/// is held while `f` runs, so another thread of the caller cannot unmap or decommit the
/// buffer in between. (A plain slice handed back after the check let a sibling's unmap
/// fault the kernel on a user address, which halts the node: there are no fault fixups.)
/// `f` must not take the caller's space lock itself.
fn with_user<R>(ptr: u64, len: u64, write: bool, f: impl FnOnce(&mut [u8]) -> R) -> Result<R, Error> {
    if len == 0 {
        return Ok(f(&mut []));
    }
    let end = ptr.checked_add(len).ok_or(Error::InvalidArgument)?;
    if end > USER_END || len > 64 << 20 {
        return Err(Error::InvalidArgument);
    }
    prepare_user(ptr, len, write)?;
    let p = sched::current().and_then(|t| t.process.clone()).ok_or(Error::Fault)?;
    let mut space = p.space.lock();
    if !space.range_present(ptr, end, write) {
        return Err(Error::Fault);
    }
    // SAFETY: every page of the range is mapped (writable for a write) in the active
    // address space, and stays so while `space` is held.
    let buf = unsafe { core::slice::from_raw_parts_mut(ptr as *mut u8, len as usize) };
    let r = f(buf);
    drop(space);
    Ok(r)
}

/// A copy of the caller's buffer (small ones: names, log lines).
fn copy_from_user(ptr: u64, len: u64) -> Result<alloc::vec::Vec<u8>, Error> {
    with_user(ptr, len, false, |b| b.to_vec())
}

/// Before the kernel reads (or writes) a syscall's buffer in the caller's own space:
/// untouched anonymous pages are filled (shared ones copied for a write) now, so an
/// object out of memory is this call's `OutOfMemory`, not a fault in the kernel (which
/// has no way back to the caller from there), and an unmapped page is `Fault`.
fn prepare_user(ptr: u64, len: u64, write: bool) -> Result<(), Error> {
    let p = sched::current().and_then(|t| t.process.clone()).ok_or(Error::Fault)?;
    crate::mm::addrspace::touch(&p, ptr, len, write)
}

/// The W^X rule for native programs (docs/proposals/2026-11-29-native-node.md, K4), where
/// mappings are made. A native process's memory is never writable and executable at once,
/// whoever maps it, unless it has `ProcFlags::JIT_WX` (`jit = "write-execute"` in its
/// manifest). And a native process that maps into itself (code it made while
/// running) gets no executable mapping unless it has `ProcFlags::JIT`, which procd gives
/// from `jit = true` in its manifest; a creator mapping a new program's image (procd's
/// loader) is not that. Linux processes are their supervisor's business and not judged here.
fn exec_allowed(cur: &Arc<Thread>, target: &Arc<Process>, rights: Rights) -> Result<(), Error> {
    if !rights.contains(Rights::EXEC) || target.flags.contains(ProcFlags::FOREIGN_ABI) {
        return Ok(());
    }
    if rights.contains(Rights::WRITE) && !target.flags.contains(ProcFlags::JIT_WX) {
        return Err(Error::NoRights);
    }
    let itself = cur.process.as_ref().is_some_and(|p| Arc::ptr_eq(p, target));
    if itself && !target.flags.contains(ProcFlags::JIT) {
        return Err(Error::NoRights);
    }
    Ok(())
}

/// Resolve a process argument: 0 means the caller's own process.
fn target_process(cur: &Arc<Thread>, slot: u64) -> Result<Arc<Process>, Error> {
    let me = cur.process.clone().ok_or(Error::InvalidCap)?;
    if slot == 0 {
        return Ok(me);
    }
    let caps = me.caps.lock();
    let (p, _) = caps.process(slot as u32, Rights::CONTROL)?;
    Ok(p)
}

fn dispatch(cur: &Arc<Thread>, n: Syscall, f: &mut TrapFrame) -> R {
    let (a, b, c, d, e, g) = (f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9);
    let proc_ = cur.process.clone().ok_or(Error::InvalidCap)?;
    match n {
        // ------------------------------------------------------------------ misc
        Syscall::DebugLog => {
            // At most 4 KiB a call: the console prints with interrupts off.
            let bytes = copy_from_user(a, b.min(4096))?;
            let s = core::str::from_utf8(&bytes).unwrap_or("<invalid utf8>");
            if proc_.flags.contains(ProcFlags::DIAGNOSTICS) {
                crate::kprint!("{s}");
            } else {
                // Its name first: a program's line never reads as the kernel's or a service's.
                crate::kprint!("[{}] {s}", proc_.name.lock());
            }
            ok(0)
        }
        Syscall::SerialWrite => {
            // Queued for the UART (serial.rs); a program's bytes stop at the ring's
            // high-water mark. Returns how many were taken.
            // The ring takes what fits; the caller writes the rest again.
            let bytes = copy_from_user(a, b.min(64 << 10))?;
            ok(crate::arch::x86_64::serial::write(&bytes, true) as u64)
        }
        Syscall::Yield => {
            sched::yield_current();
            ok(0)
        }
        Syscall::ThreadExit => {
            // The word a joiner waits on (rdi, 0 for none): cleared and its waiters woken
            // here, where the thread has run its last user instruction. A bad address is
            // the program's loss, not a reason to keep the thread.
            if a != 0 && a.is_multiple_of(4) && !cur.is_foreign() && crate::mm::addrspace::touch(&proc_, a, 4, true).is_ok() {
                if crate::futex::write_user_u32(&proc_.space, a, 0) {
                    crate::futex::wake_in(&proc_, a, u32::MAX);
                }
            }
            sched::exit_current();
            Ok(Outcome::Blocked)
        }
        Syscall::ThreadSetFsBase => {
            if cur.is_foreign() || a >= crate::mm::addrspace::USER_END {
                return Err(Error::InvalidArgument);
            }
            cur.fs_base.store(a, core::sync::atomic::Ordering::Relaxed);
            // In force now, and at every switch back to this thread (`sched::switch_to`).
            x86_64::registers::model_specific::FsBase::write(x86_64::VirtAddr::new(if a != 0 { a } else { cur.ipc_vaddr }));
            ok(0)
        }
        Syscall::FaultHandler => {
            if cur.is_foreign() || a >= crate::mm::addrspace::USER_END {
                return Err(Error::InvalidArgument);
            }
            proc_.fault_entry.store(a, core::sync::atomic::Ordering::Relaxed);
            ok(0)
        }
        Syscall::FaultLast => {
            if cur.is_foreign() || a >= crate::mm::addrspace::USER_END {
                return Err(Error::InvalidArgument);
            }
            proc_.fault_last.store(a, core::sync::atomic::Ordering::Relaxed);
            ok(0)
        }
        Syscall::FaultStack => {
            if cur.is_foreign() || a >= crate::mm::addrspace::USER_END {
                return Err(Error::InvalidArgument);
            }
            cur.fault_stack.store(a, core::sync::atomic::Ordering::Relaxed);
            ok(0)
        }
        Syscall::FaultReturn => ok(crate::fault::resume(cur, f, a)?),
        Syscall::ThreadInterrupt => {
            if cur.is_foreign() {
                return Err(Error::InvalidArgument);
            }
            // A thread of the caller's own process, by its index: nothing of another
            // process can be named.
            let target = proc_.threads.lock().iter().filter_map(alloc::sync::Weak::upgrade).find(|t| t.index as u64 == a).ok_or(Error::InvalidArgument)?;
            target.interrupt_pending.store(true, core::sync::atomic::Ordering::Release);
            // Asleep on a futex word: the wait ends now. (About to sleep on one: its wait
            // finds the interrupt under the bucket's lock.) Running: `fault::check_interrupt`
            // takes it at the next return to its code from an interrupt.
            if target.state() == ThreadState::BlockedFutex {
                crate::futex::interrupt(&target);
            }
            ok(0)
        }
        Syscall::FutexWait => {
            if cur.is_foreign() {
                return Err(Error::InvalidArgument);
            }
            crate::futex::wait_native(cur, a, b as u32, c, d & 1 != 0)
        }
        Syscall::Uptime => ok(crate::arch::x86_64::apic::uptime_ms()),
        Syscall::UptimeUs => ok(crate::arch::x86_64::tsc::uptime_us()),
        Syscall::WallMs => ok(crate::arch::x86_64::rtc::wall_ms()),
        Syscall::SysInfo => {
            f.rdx = sched::runq_depth();
            ok(sched::idle_us())
        }
        Syscall::CpuInfo => {
            let (idle, queued, busy) = sched::cpu_info(a as u32).ok_or(Error::InvalidArgument)?;
            if a >> 32 == 1 {
                return ok(crate::cpu::apic_id(a as u32) as u64);
            }
            f.rdx = queued;
            f.rsi = busy;
            ok(idle)
        }
        // Diagnostics: other processes' names and addresses, the kernel's counters, the
        // profiler. A process holding DIAGNOSTICS only (see ProcFlags).
        Syscall::LockStats | Syscall::FutexReport | Syscall::KernelStats | Syscall::Prof if !proc_.flags.contains(ProcFlags::DIAGNOSTICS) => Err(Error::NoRights),
        Syscall::LockStats => {
            let (waited, taken) = crate::cpu::lock_stats();
            f.rdx = taken;
            f.rsi = sched::STOLEN.load(core::sync::atomic::Ordering::Relaxed) | (crate::cpu::FORWARDED.load(core::sync::atomic::Ordering::Relaxed) << 32);
            // r8/r9: pages zeroed for fresh frames and the microseconds that took.
            f.r8 = crate::obj::ZEROED_PAGES.load(core::sync::atomic::Ordering::Relaxed);
            f.r9 = crate::obj::ZEROING_US.load(core::sync::atomic::Ordering::Relaxed);
            ok(waited)
        }
        Syscall::FutexReport => ok(crate::futex::report(a.saturating_mul(1_000_000))),
        // The profiler samples every CPU and names every process's code addresses, and
        // starting it takes about 1 MiB of kernel heap per CPU: a diagnostic, built in only
        // with PRISM_KERNEL_PROF=1 (audit 2026-11-16, F11). Otherwise no caller may start it.
        Syscall::Prof if option_env!("PRISM_KERNEL_PROF") != Some("1") => Err(Error::InvalidSyscall),
        Syscall::Prof => {
            match a {
                1 => crate::prof::start(),
                _ => crate::prof::stop_and_report(),
            }
            ok(0)
        }
        Syscall::KernelStats => {
            let s = &crate::futex::STATS;
            f.rdx = s[1].load(core::sync::atomic::Ordering::Relaxed);
            f.rsi = s[2].load(core::sync::atomic::Ordering::Relaxed);
            f.r8 = crate::futex::waiting() as u64;
            f.r9 = crate::cpu::pending_mask();
            ok(s[0].load(core::sync::atomic::Ordering::Relaxed))
        }
        Syscall::MemStats => {
            // (free frames, rdx = total frames, rsi = frames holding page tables).
            let (free, total) = crate::mm::frame::stats();
            f.rdx = total as u64;
            f.rsi = crate::mm::frame::TABLE_FRAMES.load(core::sync::atomic::Ordering::Relaxed) as u64;
            // r8, r9 = the kernel heap's bytes in use and its size.
            f.r8 = crate::mm::heap::used() as u64;
            f.r9 = crate::mm::heap::size() as u64;
            ok(free as u64)
        }
        Syscall::ProcGetStats => {
            let target = target_process(cur, a)?;
            f.rdx = target.ipc_ops.load(core::sync::atomic::Ordering::Relaxed);
            ok(target.cpu_cycles() / crate::arch::x86_64::tsc::per_us().max(1))
        }
        Syscall::TimerSet => {
            let (ntf, _) = proc_.caps.lock().notification(a as u32, Rights::SEND)?;
            if b > 1 << 32 {
                return Err(Error::InvalidArgument);
            }
            if !crate::timer::set(ntf, b, c) {
                return Err(Error::OutOfMemory);
            }
            ok(0)
        }

        // ------------------------------------------------------------------ caps
        Syscall::CapCopy | Syscall::CapMint => {
            let target = target_process(cur, a)?;
            let src = {
                let caps = proc_.caps.lock();
                caps.get(b as u32)?.clone()
            };
            let mask = Rights::from_bits_truncate(d as u32);
            let mut cap = Capability {
                object: src.object.clone(),
                rights: src.rights & mask,
                badge: src.badge,
            };
            if n == Syscall::CapMint {
                src.require(Rights::DERIVE)?;
                cap.badge = e;
            }
            let slot = if Arc::ptr_eq(&target, &proc_) {
                proc_.caps.lock().insert(c as u32, cap)?
            } else {
                target.caps.lock().insert(c as u32, cap)?
            };
            ok(slot as u64)
        }
        Syscall::CapDelete => {
            proc_.caps.lock().remove(a as u32)?;
            ok(0)
        }
        Syscall::CapIdentify => {
            let caps = proc_.caps.lock();
            let cap = caps.get(a as u32)?;
            ok(cap.object.kind() as u64 | ((cap.rights.bits() as u64) << 8))
        }

        // ------------------------------------------------------------------ memory
        Syscall::MemAlloc => {
            let (pool, _) = proc_.caps.lock().pool(a as u32, Rights::empty())?;
            if b == 0 || b > 1 << 20 {
                return Err(Error::InvalidArgument);
            }
            let frame = pool.alloc(b as usize, (c as usize).max(1)).ok_or(Error::OutOfMemory)?;
            let slot = proc_
                .caps
                .lock()
                .insert(0, Capability::new(Object::Frame(frame), Rights::RWX | Rights::MAP | Rights::DERIVE))?;
            ok(slot as u64)
        }
        Syscall::AnonCreate => {
            let (pool, _) = proc_.caps.lock().pool(a as u32, Rights::empty())?;
            let obj = crate::mm::anon::AnonMem::new(pool, b).ok_or(Error::InvalidArgument)?;
            let slot = proc_
                .caps
                .lock()
                .insert(0, Capability::new(Object::Anon(obj), Rights::RWX | Rights::MAP | Rights::DERIVE))?;
            ok(slot as u64)
        }
        Syscall::AnonDecommit => {
            let (obj, _) = proc_.caps.lock().anon(a as u32, Rights::WRITE)?;
            // d & 1: the pages may still be mapped (MADV_DONTNEED): their entries go too.
            if d & 1 != 0 {
                return ok(crate::mm::anon::decommit_mapped(&obj, b, c)?);
            }
            ok(obj.decommit(b, c)?)
        }
        Syscall::AnonCopy => {
            let (dst, src) = {
                let caps = proc_.caps.lock();
                (caps.anon(a as u32, Rights::WRITE)?.0, caps.anon(b as u32, Rights::READ)?.0)
            };
            ok(dst.copy_from(&src, c, d)?)
        }
        Syscall::AnonStats => {
            let (obj, _) = proc_.caps.lock().anon(a as u32, Rights::empty())?;
            let (present, shared, prop) = obj.stats();
            f.rdx = shared;
            f.rsi = prop;
            f.r8 = obj.pages;
            f.r9 = crate::mm::anon::FILLS.load(core::sync::atomic::Ordering::Relaxed)
                | crate::mm::anon::COPIES.load(core::sync::atomic::Ordering::Relaxed) << 32;
            ok(present)
        }
        Syscall::AnonAttach => {
            // (anon, first page, frame, frame page, pages)
            let (obj, frame) = {
                let caps = proc_.caps.lock();
                (caps.anon(a as u32, Rights::WRITE)?.0, caps.frame(c as u32, Rights::MAP | Rights::READ)?.0)
            };
            ok(obj.attach(b, &frame, d, e)?)
        }
        Syscall::MemTouch => {
            // (process | 0, vaddr, len, flags: bit 0 write)
            let target = target_process(cur, a)?;
            crate::mm::addrspace::touch(&target, b, c, d & 1 != 0)?;
            ok(0)
        }
        Syscall::AnonClone => {
            let (src, _) = proc_.caps.lock().anon(a as u32, Rights::READ)?;
            let (clone, shared) = crate::mm::anon::clone_object(&src)?;
            let slot = proc_
                .caps
                .lock()
                .insert(0, Capability::new(Object::Anon(clone), Rights::RWX | Rights::MAP | Rights::DERIVE))?;
            f.rdx = shared;
            ok(slot as u64)
        }
        Syscall::MemMap => {
            let target = target_process(cur, a)?;
            // An anonymous memory object maps lazily: a record, no entries.
            let anon = {
                let caps = proc_.caps.lock();
                match caps.anon(b as u32, Rights::MAP) {
                    Ok((obj, cap)) => Some((obj, cap.rights)),
                    Err(Error::WrongObjectType) => None,
                    Err(err) => return Err(err),
                }
            };
            if let Some((obj, cap_rights)) = anon {
                let rights = Rights::from_bits_truncate(d as u32) & Rights::RWX;
                // Rights the capability lacks are refused, never quietly dropped: a service
                // that asked to write a client's memory would fault writing it.
                if !cap_rights.contains(rights) {
                    return Err(Error::NoRights);
                }
                exec_allowed(cur, &target, rights)?;
                let stale = {
                    let mut space = target.space.lock();
                    if space.deferred_overlaps(c, g) {
                        space.deferred_pages = 0;
                        space.inflight += 1;
                        Some((core::mem::take(&mut space.deferred), space.l4()))
                    } else {
                        None
                    }
                };
                if let Some((gone, l4)) = stale {
                    crate::cpu::shootdown(l4.as_u64());
                    prune_after(&target, &gone);
                    drop(gone);
                }
                // And never the same pages writable here and executable there in one
                // native process (the check and the map under one lock).
                let mut space = target.space.lock();
                if !target.flags.intersects(ProcFlags::FOREIGN_ABI | ProcFlags::JIT_WX) && obj.alias(&space.owner, e, g, rights) {
                    return Err(Error::NoRights);
                }
                space.map_anon(c, &obj, e, g, rights)?;
                return ok(0);
            }
            let (frame, cap) = {
                let caps = proc_.caps.lock();
                let (fr, cap) = caps.frame(b as u32, Rights::MAP)?;
                (fr, cap.clone())
            };
            let rights = Rights::from_bits_truncate(d as u32) & Rights::RWX;
            // As above: what the capability does not carry is refused (a read-only frame
            // sent where a writable one is needed was mapped read-only and the service that
            // wrote it died of the fault).
            if !cap.rights.contains(rights) {
                return Err(Error::NoRights);
            }
            exec_allowed(cur, &target, rights)?;
            // Pages `e`..`e + g` of this frame (a view's own count), checked here and not
            // left to `map`: the W^X check below and its arithmetic need a range inside
            // the frame (`map` refuses the same, as InvalidArgument too).
            if g == 0 || e.checked_add(g).is_none_or(|end| end > frame.count as u64) {
                return Err(Error::InvalidArgument);
            }
            // Addresses unmapped lazily are flushed everywhere before they mean something
            // new.
            let stale = {
                let mut space = target.space.lock();
                if space.deferred_overlaps(c, g) {
                    space.deferred_pages = 0;
                    space.inflight += 1;
                    Some((core::mem::take(&mut space.deferred), space.l4()))
                } else {
                    None
                }
            };
            if let Some((gone, l4)) = stale {
                crate::cpu::shootdown(l4.as_u64());
                prune_after(&target, &gone);
                drop(gone);
            }
            let mapped = {
                let mut space = target.space.lock();
                // As for anonymous memory: W^X holds across two mappings of the same frames.
                if !target.flags.intersects(ProcFlags::FOREIGN_ABI | ProcFlags::JIT_WX) && space.frame_alias(&frame, e, g, rights) {
                    return Err(Error::NoRights);
                }
                space.map(c, &frame, e, g, rights)
            };
            if mapped.is_err() {
                // A map that failed half way took its pages back: other CPUs may have
                // cached them meanwhile.
                let l4 = target.space.lock().l4().as_u64();
                crate::cpu::shootdown(l4);
            }
            mapped?;
            ok(0)
        }
        Syscall::MemUnmap => {
            let target = target_process(cur, a)?;
            // d & 1: lazy. The pages leave the tables now, but the TLB shootdown that lets
            // their frames be reused is left for a batch (linuxd's mirror of a process's
            // memory is unmapped this way: its CPUs never touch the addresses again, and a
            // shootdown per munmap or per exit was a round of IPIs to every CPU).
            let lazy = d & 1 != 0;
            let (gone, l4) = {
                let mut space = target.space.lock();
                let gone = space.unmap(b, c)?;
                if lazy {
                    space.deferred_pages += gone.iter().map(|m| m.count).sum::<u64>();
                    space.deferred.extend(gone);
                    if space.deferred.len() < crate::mm::addrspace::DEFERRED_BATCH && space.deferred_pages < crate::mm::addrspace::DEFERRED_PAGES {
                        return ok(0);
                    }
                    space.deferred_pages = 0;
                    space.inflight += 1;
                    (core::mem::take(&mut space.deferred), space.l4())
                } else {
                    let mut gone = gone;
                    gone.append(&mut space.deferred);
                    space.deferred_pages = 0;
                    space.inflight += 1;
                    (gone, space.l4())
                }
            };
            // Other CPUs drop the pages from their TLBs before the frames can be reused,
            // and tables left empty go too.
            crate::cpu::shootdown(l4.as_u64());
            prune_after(&target, &gone);
            drop(gone);
            ok(0)
        }
        Syscall::MemProtect => {
            let target = target_process(cur, a)?;
            let rights = Rights::from_bits_truncate(d as u32) & Rights::RWX;
            let l4 = {
                let mut space = target.space.lock();
                space.protect(b, c, rights)?;
                space.l4()
            };
            // Other CPUs may still have the old access cached until a shootdown; a lazy
            // call leaves that to `MemFlush` (one for a whole fork instead of one per
            // mapping).
            if e & 1 == 0 {
                crate::cpu::shootdown(l4.as_u64());
            }
            ok(0)
        }
        Syscall::MemFlush => {
            let target = target_process(cur, a)?;
            let (gone, l4) = {
                let mut space = target.space.lock();
                space.deferred_pages = 0;
                space.inflight += 1;
                (core::mem::take(&mut space.deferred), space.l4())
            };
            crate::cpu::shootdown(l4.as_u64());
            prune_after(&target, &gone);
            drop(gone);
            ok(0)
        }
        Syscall::MemQuery => {
            let target = target_process(cur, a)?;
            let mut space = target.space.lock();
            let phys = space.translate(b & !0xFFF).ok_or(Error::NotMapped)?;
            let rights = space.rights_at(b & !0xFFF).ok_or(Error::NotMapped)?;
            f.rdx = rights.bits() as u64;
            ok(phys)
        }
        Syscall::MemScan => {
            // (process | 0 = self, vaddr, count 1..=64): rax = pages present, rdx =
            // present mask, rsi = accessed mask, r8 = dirty mask. Same rights as MemQuery.
            if b & 0xFFF != 0 || c == 0 || c > 64 || b >= USER_END {
                return Err(Error::InvalidArgument);
            }
            let target = target_process(cur, a)?;
            let (present, accessed, dirty) = target.space.lock().scan(b, c);
            f.rdx = present;
            f.rsi = accessed;
            f.r8 = dirty;
            ok(present.count_ones() as u64)
        }
        Syscall::FrameSub => {
            let (parent, rights) = {
                let caps = proc_.caps.lock();
                let (frame, cap) = caps.frame(a as u32, Rights::empty())?;
                (frame, cap.rights)
            };
            let (first, count) = (usize::try_from(b).map_err(|_| Error::InvalidArgument)?, usize::try_from(c).map_err(|_| Error::InvalidArgument)?);
            let view = crate::obj::FrameObj::view(&parent, first, count).ok_or(Error::InvalidArgument)?;
            let rights = rights & Rights::from_bits_truncate(d as u32);
            ok(proc_.caps.lock().insert(0, Capability::new(Object::Frame(view), rights))? as u64)
        }
        Syscall::MemInfo => {
            let caps = proc_.caps.lock();
            let (frame, _) = caps.frame(a as u32, Rights::empty())?;
            f.rdx = frame.count as u64;
            ok(frame.phys.as_u64())
        }

        // ------------------------------------------------------------------ processes
        Syscall::ProcCreate => {
            let flags = ProcFlags::from_bits_truncate(a);
            // Creating a process needs SPAWN (audit 2026-11-21, K6/D4): each costs kernel
            // tables and threads.
            if !proc_.flags.contains(ProcFlags::SPAWN) {
                return Err(Error::NoRights);
            }
            // DIAGNOSTICS and SPAWN are passed on, never made: only a creator that has one
            // gives it.
            if flags.contains(ProcFlags::DIAGNOSTICS) && !proc_.flags.contains(ProcFlags::DIAGNOSTICS) {
                return Err(Error::NoRights);
            }
            // Its capability slots: the default, or as many as its creator asks for, never
            // more than the creator may have itself (init has the most, `MAX_SLOTS`, and
            // gives them to procd and linuxd; procd to linuxd instances).
            let own = proc_.caps.lock().limit();
            let cap_slots = match b {
                0 => crate::cap::DEFAULT_SLOTS.min(own),
                n if n <= own as u64 => n as usize,
                _ => return Err(Error::InvalidArgument),
            };
            let name = alloc::format!("proc{}", crate::obj::peek_next_id());
            // Its kernel memory is paid by the pool the creator names (procd: the program's
            // budget), else the creator's own (its MEMORY_POOL).
            let pool = match c {
                0 => proc_.caps.lock().pool(prism_abi::slots::MEMORY_POOL, Rights::empty()).ok().map(|(p, _)| p),
                slot => Some(proc_.caps.lock().pool(slot as u32, Rights::empty())?.0),
            };
            let p = Process::with_cap_slots(&name, flags, cap_slots, pool).ok_or(Error::OutOfMemory)?;
            if flags.contains(ProcFlags::FOREIGN_ABI) {
                let mut created = proc_.created.lock();
                created.retain(|w| w.strong_count() > 0);
                created.push(Arc::downgrade(&p));
            }
            let slot = proc_
                .caps
                .lock()
                .insert(0, Capability::new(Object::Process(p), Rights::ALL))?;
            ok(slot as u64)
        }
        Syscall::ProcDestroy => {
            let target = target_process(cur, a)?;
            // A process may end itself as a whole (a linuxd instance whose program has
            // ended): every other thread dies, then the caller's; its capabilities and
            // tables go when its holder destroys it (procd), or with its last reference.
            let whole_self = Arc::ptr_eq(&target, &proc_);
            // The target and every FOREIGN_ABI process it created, transitively (a
            // linuxd instance and its program).
            let mut all = alloc::vec![target.clone()];
            let mut i = 0;
            while i < all.len() {
                let more: alloc::vec::Vec<Arc<Process>> = all[i].created.lock().iter().filter_map(|w| w.upgrade()).collect();
                for m in more {
                    if !Arc::ptr_eq(&m, &proc_) && !all.iter().any(|a| Arc::ptr_eq(a, &m)) {
                        all.push(m);
                    }
                }
                i += 1;
            }
            // Kill the threads this CPU owns, then go where the rest are and do the same
            // (killing first, moving second: a process spread over two CPUs would otherwise
            // send the caller back and forth between them for ever). A thread that moves
            // meanwhile dies where it arrives (`queue_here`).
            let me = crate::cpu::current();
            let mut killed = 0;
            for p in &all {
                // The caller's own process is marked last: a marked process's threads die
                // where they arrive (`queue_here`), and the caller moves to each CPU.
                if !(whole_self && Arc::ptr_eq(p, &proc_)) {
                    p.destroyed.store(true, core::sync::atomic::Ordering::Relaxed);
                }
                let threads: alloc::vec::Vec<Arc<Thread>> =
                    p.threads.lock().iter().filter_map(|w| w.upgrade()).filter(|t| t.owner() == me).collect();
                for t in threads.iter().filter(|t| !Arc::ptr_eq(t, cur)) {
                    sched::kill_thread(t);
                }
                if Arc::ptr_eq(p, &target) {
                    killed = threads.len();
                }
            }
            let elsewhere = |p: &Arc<Process>| {
                p.threads.lock().iter().filter_map(|w| w.upgrade()).any(|t| t.state() != ThreadState::Dead && t.owner() != me && !Arc::ptr_eq(&t, cur)).then(|| ())
            };
            if all.iter().any(|p| elsewhere(p).is_some())
                && let Some(cpu) = all.iter().find_map(|p| crate::migrate::owner_cpu(p, false))
            {
                rerun_on(f, cpu);
                return Ok(Outcome::Blocked);
            }
            // Release everything the processes referenced (proxies, frames, endpoints),
            // and their page tables: no thread of them runs any more, and no CPU has
            // their tables loaded (an idle CPU runs on the kernel's).
            for p in all.iter().filter(|p| !(whole_self && Arc::ptr_eq(p, &proc_))) {
                p.parked.lock().clear();
                p.created.lock().clear();
                let mut caps = p.caps.lock();
                *caps = crate::cap::CapTable::charged_to(caps.limit(), caps.pool_charged());
                drop(caps);
                p.space.lock().release_tables();
            }
            if whole_self {
                proc_.destroyed.store(true, core::sync::atomic::Ordering::Relaxed);
                proc_.parked.lock().clear();
                sched::exit_current();
                return Ok(Outcome::Blocked);
            }
            ok(killed as u64)
        }
        Syscall::ProcSetExitNotification => {
            let target = target_process(cur, a)?;
            let (ntf, _) = proc_.caps.lock().notification(b as u32, Rights::SEND)?;
            *target.exit_notification.lock() = Some((ntf, c));
            ok(0)
        }
        Syscall::ProcGetInfo => {
            let target = target_process(cur, a)?;
            if b == 1 {
                // Variant: the kernel pid (what foreign-ABI badges carry).
                return ok(target.pid);
            }
            let pages: u64 = target.space.lock().mappings.values().map(|m| m.count).sum();
            f.rdx = pages;
            ok(target.live_threads.load(core::sync::atomic::Ordering::Relaxed) as u64)
        }
        Syscall::ProcFreeze => {
            let target = target_process(cur, a)?;
            if Arc::ptr_eq(&target, &proc_) {
                return Err(Error::InvalidArgument);
            }
            let frozen = crate::migrate::freeze(&target)?;
            // This CPU's threads are frozen (and handed to CPU 0): on to the next CPU
            // that still owns some.
            if let Some(cpu) = crate::migrate::owner_cpu(&target, true) {
                rerun_on(f, cpu);
                return Ok(Outcome::Blocked);
            }
            ok(frozen)
        }
        Syscall::ProcResume => {
            let target = target_process(cur, a)?;
            crate::MIGRATE_RESUMING.store(true, core::sync::atomic::Ordering::Relaxed);
            let r = crate::migrate::resume(&target);
            crate::MIGRATE_RESUMING.store(false, core::sync::atomic::Ordering::Relaxed);
            ok(r?)
        }
        Syscall::ProcExport => {
            let target = target_process(cur, a)?;
            if Arc::ptr_eq(&target, &proc_) {
                return Err(Error::InvalidArgument);
            }
            let needed = if c == 0 {
                crate::migrate::export(&target, None)?
            } else {
                let n = with_user(b, c, true, |buf| crate::migrate::export(&target, Some(buf)))??;
                if n > c as usize {
                    return Err(Error::OutOfMemory);
                }
                n
            };
            ok(needed as u64)
        }
        Syscall::ProcImport => {
            let target = target_process(cur, a)?;
            if Arc::ptr_eq(&target, &proc_) {
                return Err(Error::InvalidArgument);
            }
            ok(with_user(b, c, false, |blob| crate::migrate::import(&target, &proc_, blob, d))??)
        }
        Syscall::Reboot => {
            // Its own capability (review 3 H4 step 2): IRQ_CONTROL, which every driver
            // holds, no longer restarts or turns off the machine.
            proc_.caps.lock().power_control(a as u32)?;
            // b: 0 restart, 1 power off, 2 read the power button; anything else is a caller's
            // mistake, not a restart (review 3, L1).
            if b > 2 {
                return Err(Error::InvalidArgument);
            }
            // b = 2: nothing happens; where the power button is read (acpi::power_events).
            if b == 2 {
                return ok(crate::arch::x86_64::acpi::power_events());
            }
            // b = 1: off (ACPI S5) instead of a reset; an error when the machine cannot.
            if b == 1 {
                crate::kprintln!("kernel: power off requested by {}", cur.name());
                x86_64::instructions::interrupts::without_interrupts(crate::arch::x86_64::serial::flush_sync);
                crate::arch::x86_64::acpi::power_off();
                crate::kprintln!("kernel: this machine did not turn off (no ACPI S5 here)");
                return Err(Error::Unsupported);
            }
            crate::kprintln!("kernel: reboot requested by {}", cur.name());
            // The serial line is queued; the reset would take this last line with it.
            x86_64::instructions::interrupts::without_interrupts(crate::arch::x86_64::serial::flush_sync);
            crate::arch::x86_64::reboot();
        }
        Syscall::PoolInfo => {
            let (pool, _) = proc_.caps.lock().pool(a as u32, Rights::empty())?;
            f.rdx = pool.limit as u64;
            ok(pool.remaining.load(core::sync::atomic::Ordering::Relaxed) as u64)
        }
        Syscall::PoolSplit => {
            // Splitting is handing out part of a budget: the holder must be allowed to derive.
            let (pool, _) = proc_.caps.lock().pool(a as u32, Rights::DERIVE)?;
            if b == 0 || b > 1 << 32 {
                return Err(Error::InvalidArgument);
            }
            let sub = pool.split(b as usize).ok_or(Error::InvalidArgument)?;
            let slot = proc_.caps.lock().insert(0, Capability::new(Object::MemoryPool(sub), Rights::ALL))?;
            ok(slot as u64)
        }
        Syscall::ProcSetName => {
            let target = target_process(cur, a)?;
            let bytes = copy_from_user(b, c.min(32))?;
            let name = core::str::from_utf8(&bytes).map_err(|_| Error::InvalidArgument)?;
            *target.name.lock() = alloc::string::String::from(name);
            ok(0)
        }
        Syscall::ProcSetSupervisor => {
            let target = target_process(cur, a)?;
            let (ep, _) = proc_.caps.lock().endpoint(b as u32, Rights::SEND)?;
            *target.supervisor.lock() = Some(ep);
            ok(0)
        }
        Syscall::ProcSetSupervisorOn => {
            let target = target_process(cur, a)?;
            let (ep, _) = proc_.caps.lock().endpoint(b as u32, Rights::SEND)?;
            let cpu = c as usize;
            if cpu >= crate::cpu::count() as usize {
                return Err(Error::InvalidArgument);
            }
            let mut per = target.supervisors.lock();
            if per.len() <= cpu {
                per.resize(cpu + 1, None);
            }
            per[cpu] = Some(ep);
            ok(0)
        }
        Syscall::CpuPin => {
            let cpu = a as u32;
            if cpu >= crate::cpu::count() {
                return Err(Error::InvalidArgument);
            }
            cur.pinned.store(true, core::sync::atomic::Ordering::Relaxed);
            cur.home.store(cpu, core::sync::atomic::Ordering::Relaxed);
            if cpu != crate::cpu::current() {
                // The result is already in the frame; the thread continues on `cpu`.
                sched::move_current(cpu);
            }
            ok(0)
        }
        Syscall::ThreadCreate => {
            let target = target_process(cur, a)?;
            let (ipc_frame, _) = proc_.caps.lock().frame(e as u32, Rights::RW | Rights::MAP)?;
            if ipc_frame.count != 1 || ipc_frame.device {
                return Err(Error::InvalidArgument);
            }
            let t = create_thread(&target, b, c, d, ipc_frame)?;
            // Helper threads run at their creator's level: a service's poll thread must not
            // sit below the service's own threads, or a spinlock they share deadlocks.
            let inherited = cur.sched.borrow().priority;
            t.sched.borrow().priority = inherited;
            // The index within the process rides in rdx (foreign-ABI badges carry it).
            f.rdx = t.index as u64;
            let slot = proc_
                .caps
                .lock()
                .insert(0, Capability::new(Object::Thread(t), Rights::CONTROL))?;
            ok(slot as u64)
        }
        Syscall::ThreadStart => {
            let (t, _) = proc_.caps.lock().thread(a as u32, Rights::CONTROL)?;
            if t.state() != ThreadState::Suspended {
                return Err(Error::Busy);
            }
            sched::start_thread(&t);
            ok(0)
        }
        Syscall::ForeignResume => {
            let (t, _) = proc_.caps.lock().thread(a as u32, Rights::CONTROL)?;
            crate::foreign::resume(cur, &t)?;
            ok(0)
        }
        Syscall::ForeignInterrupt => {
            let (t, _) = proc_.caps.lock().thread(a as u32, Rights::CONTROL)?;
            if !t.is_foreign() {
                return Err(Error::InvalidArgument);
            }
            t.interrupt_pending.store(true, core::sync::atomic::Ordering::Relaxed);
            // Parked in a futex wait: the wait ends (EINTR) so the signal can be delivered.
            if t.state() == ThreadState::BlockedFutex {
                crate::futex::interrupt(&t);
            }
            ok(0)
        }
        Syscall::FutexWake => {
            // The supervisor wakes a word's waiters (a thread's clear_child_tid at exit).
            let target = target_process(cur, a)?;
            ok(crate::futex::wake_in(&target, b, c as u32))
        }
        Syscall::ThreadSetPriority => {
            let (t, _) = proc_.caps.lock().thread(a as u32, Rights::CONTROL)?;
            if b > prism_abi::PRIORITY_MAX {
                return Err(Error::InvalidArgument);
            }
            t.sched.borrow().priority = b as u8;
            ok(0)
        }

        // ------------------------------------------------------------------ IPC
        Syscall::EpCreate => {
            // Charged to the caller's kernel budget (D4): a program cannot make the kernel
            // keep more of them than its budget pays for.
            let ep = match &proc_.kernel_pool {
                Some(pool) => Endpoint::charged(pool).ok_or(Error::OutOfMemory)?,
                None => Endpoint::new(),
            };
            let slot = proc_
                .caps
                .lock()
                .insert(0, Capability::new(Object::Endpoint(ep), Rights::SEND | Rights::RECV | Rights::GRANT | Rights::DERIVE))?;
            ok(slot as u64)
        }
        Syscall::Send | Syscall::Call => {
            proc_.ipc_ops.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let (ep, cap) = {
                let caps = proc_.caps.lock();
                let (ep, cap) = caps.endpoint(a as u32, Rights::SEND)?;
                (ep, cap.clone())
            };
            Ok(ipc::send(cur, &ep, &cap, n == Syscall::Call))
        }
        Syscall::Recv => {
            let (ep, _) = proc_.caps.lock().endpoint(a as u32, Rights::RECV)?;
            Ok(ipc::recv(cur, &ep))
        }
        Syscall::Reply => {
            ipc::reply(cur)?;
            ok(0)
        }
        Syscall::ReplyRecv => {
            proc_.ipc_ops.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let (ep, _) = proc_.caps.lock().endpoint(a as u32, Rights::RECV)?;
            // A missing caller (it died) is not an error for the server loop.
            let _ = ipc::reply(cur);
            let owner = ep.senders.owner();
            if owner != crate::cpu::current() {
                // The receive half belongs to another CPU: re-issued there, the reply part
                // finds nothing left to reply to.
                rerun_on(f, owner);
                return Ok(Outcome::Blocked);
            }
            Ok(ipc::recv(cur, &ep))
        }
        Syscall::NtfCreate => {
            let ntf = match &proc_.kernel_pool {
                Some(pool) => Notification::charged(pool).ok_or(Error::OutOfMemory)?,
                None => Notification::new(),
            };
            let slot = proc_
                .caps
                .lock()
                .insert(0, Capability::new(Object::Notification(ntf), Rights::SEND | Rights::RECV | Rights::GRANT | Rights::DERIVE))?;
            ok(slot as u64)
        }
        Syscall::NtfSignal => {
            let (ntf, cap) = {
                let caps = proc_.caps.lock();
                let (n, c) = caps.notification(a as u32, Rights::SEND)?;
                (n, c.clone())
            };
            ipc::notification_signal(&ntf, b | cap.badge);
            ok(0)
        }
        Syscall::NtfWait => {
            let (ntf, _) = proc_.caps.lock().notification(a as u32, Rights::RECV)?;
            Ok(ipc::notification_wait(cur, &ntf))
        }
        Syscall::NtfPoll => {
            let (ntf, _) = proc_.caps.lock().notification(a as u32, Rights::RECV)?;
            ok(ipc::notification_poll(&ntf))
        }

        // ------------------------------------------------------------------ devices
        Syscall::IrqBind => {
            let ntf = {
                let caps = proc_.caps.lock();
                caps.irq_control(a as u32)?;
                caps.notification(c as u32, Rights::SEND)?.0
            };
            if b > 23 {
                return Err(Error::InvalidArgument);
            }
            let vector = crate::arch::x86_64::irq::bind(b as u8, ntf.clone(), d).ok_or(Error::OutOfSlots)?;
            let irq = Arc::new(Interrupt {
                gsi: Some(b as u8),
                vector,
                notification: ntf,
            });
            let slot = proc_
                .caps
                .lock()
                .insert(0, Capability::new(Object::Interrupt(irq), Rights::CONTROL))?;
            ok(slot as u64)
        }
        Syscall::IrqAck => {
            let (irq, _) = proc_.caps.lock().interrupt(a as u32, Rights::CONTROL)?;
            crate::arch::x86_64::irq::ack(irq.vector);
            ok(0)
        }
        Syscall::IrqBindMsi => {
            let ntf = {
                let caps = proc_.caps.lock();
                caps.irq_control(a as u32)?;
                caps.notification(b as u32, Rights::SEND)?.0
            };
            let (vector, addr, data) =
                crate::arch::x86_64::irq::bind_msi(ntf.clone(), c).ok_or(Error::OutOfSlots)?;
            let irq = Arc::new(Interrupt {
                gsi: None,
                vector,
                notification: ntf,
            });
            let slot = proc_
                .caps
                .lock()
                .insert(0, Capability::new(Object::Interrupt(irq), Rights::CONTROL))?;
            f.rdx = ((addr as u64) << 32) | data as u64;
            ok(slot as u64)
        }
        Syscall::DevMemCreate => {
            proc_.caps.lock().irq_control(a as u32)?;
            if !b.is_multiple_of(4096) || c == 0 || c > 1 << 20 || b.checked_add(c * 4096).is_none() {
                return Err(Error::InvalidArgument);
            }
            // Refuse RAM: device memory must not alias frames the allocator owns.
            if crate::mm::frame::is_ram(PhysAddr::new(b), c as usize) {
                return Err(Error::InvalidArgument);
            }
            // Only inside a PCI BAR the kernel enumerated at boot (review 3, H4 step 1): the
            // kernel image, boot page tables, ACPI tables, the APICs and firmware are not
            // device memory. Logged, and refused when the host turns devmem-scope on.
            if crate::arch::x86_64::pci::check(&cur.name(), b, c).is_err() {
                return Err(Error::NoRights);
            }
            let dm = crate::obj::FrameObj::device(PhysAddr::new(b), c as usize);
            let slot = proc_
                .caps
                .lock()
                .insert(0, Capability::new(Object::Frame(dm), Rights::RW | Rights::MAP | Rights::DERIVE))?;
            ok(slot as u64)
        }
        Syscall::IoPortIn => {
            let (range, _) = proc_.caps.lock().ioport(a as u32, Rights::READ)?;
            let port = u16::try_from(b).map_err(|_| Error::InvalidArgument)?;
            if !range.contains(port, c as u8) {
                return Err(Error::NoRights);
            }
            // SAFETY: the capability authorises access to this port range.
            let v = unsafe {
                match c {
                    1 => PortReadOnly::<u8>::new(port).read() as u64,
                    2 => PortReadOnly::<u16>::new(port).read() as u64,
                    4 => PortReadOnly::<u32>::new(port).read() as u64,
                    _ => return Err(Error::InvalidArgument),
                }
            };
            ok(v)
        }
        Syscall::IoPortOut => {
            let (range, _) = proc_.caps.lock().ioport(a as u32, Rights::WRITE)?;
            let port = u16::try_from(b).map_err(|_| Error::InvalidArgument)?;
            if !range.contains(port, c as u8) {
                return Err(Error::NoRights);
            }
            // SAFETY: the capability authorises access to this port range.
            unsafe {
                match c {
                    1 => PortWriteOnly::<u8>::new(port).write(d as u8),
                    2 => PortWriteOnly::<u16>::new(port).write(d as u16),
                    4 => PortWriteOnly::<u32>::new(port).write(d as u32),
                    _ => return Err(Error::InvalidArgument),
                }
            }
            ok(0)
        }
    }
}

/// Create a suspended thread in `process` with the given entry, stack and argument.
pub fn create_thread(
    process: &Arc<Process>,
    entry: u64,
    stack_top: u64,
    arg: u64,
    ipc_frame: Arc<crate::obj::FrameObj>,
) -> Result<Arc<Thread>, Error> {
    use core::sync::atomic::Ordering;
    if entry >= USER_END || stack_top > USER_END {
        return Err(Error::InvalidArgument);
    }
    // A gone thread's index first (see `free_thread_indices`).
    let reused = process.free_thread_indices.lock().pop();
    let index = match reused {
        Some(i) => i as u64,
        None => {
            let i = process.next_thread_index.fetch_add(1, Ordering::Relaxed) as u64;
            if i >= MAX_THREADS_PER_PROCESS {
                return Err(Error::OutOfSlots);
            }
            i
        }
    };
    let ipc_vaddr = IPC_BUFFER_BASE + index * PAGE_SIZE;
    if reused.is_some() {
        // The gone thread's IPC page is still mapped there: out, and out of every CPU's
        // TLB, before the new page goes in (its table stays: the page is mapped again).
        let (gone, l4) = {
            let mut space = process.space.lock();
            let gone = space.unmap(ipc_vaddr, 1).unwrap_or_default();
            (gone, space.l4().as_u64())
        };
        if !gone.is_empty() {
            crate::cpu::shootdown(l4);
        }
        drop(gone);
    }
    if let Err(e) = process.space.lock().map(ipc_vaddr, &ipc_frame, 0, 1, Rights::RW) {
        if reused.is_some() {
            process.free_thread_indices.lock().push(index as u32);
        }
        return Err(e.into());
    }
    // Thread block header: self pointer and index.
    {
        let block = ipc_frame.virt().as_mut_ptr::<prism_abi::ThreadBlock>();
        // SAFETY: the frame is a fresh page we own, large enough for the block.
        unsafe {
            (*block).self_addr = ipc_vaddr;
            (*block).thread_index = index;
        }
    }
    // Its kernel stack is its process's budget's (D4).
    let kstack = KernelStack::new(process.kernel_pool.as_ref()).ok_or(Error::OutOfMemory)?;
    let frame_ptr = kstack.frame_slot();
    // SAFETY: writing the initial frame into the new thread's own kernel stack.
    unsafe { frame_ptr.write(TrapFrame::new_user(entry, stack_top, arg, ipc_vaddr)) };
    let t = Arc::new(Thread {
        tid: crate::obj::peek_next_id(),
        process: Some(process.clone()),
        index: index as u32,
        kstack,
        ipc_frame: Some(ipc_frame),
        ipc_vaddr,
        sched: crate::cpu::CpuCell::new(SchedState {
            priority: prism_abi::PRIORITY_DEFAULT as u8,
            slice_left: sched::SLICE_TICKS,
            saved_frame: frame_ptr,
            pending_ret: None,
            frozen_blocked: false,
        }),
        cpu_cycles: core::sync::atomic::AtomicU64::new(0),
        fs_base: core::sync::atomic::AtomicU64::new(0),
        reply_to: crate::cpu::CpuCell::new(None),
        supervisor_call: spin::Mutex::new((false, None)),
        blocked_on: crate::cpu::CpuCell::new(None),
        wants_reply: crate::cpu::CpuCell::new(false),
        pending_send: crate::cpu::CpuCell::new((0, false)),
        run_state: crate::obj::StateWord::new(ThreadState::Suspended),
        home: core::sync::atomic::AtomicU32::new(crate::cpu::current()),
        visits: crate::cpu::CpuCell::new((0, 0, 0)),
        interrupt_pending: core::sync::atomic::AtomicBool::new(false),
        fault_stack: core::sync::atomic::AtomicU64::new(0),
        in_fault: core::sync::atomic::AtomicBool::new(false),
        fault_ended: core::sync::atomic::AtomicBool::new(false),
        pinned: core::sync::atomic::AtomicBool::new(false),
        stolen_at: core::sync::atomic::AtomicU64::new(0),
        arriving: core::sync::atomic::AtomicBool::new(false),
        linux_call: [const { core::sync::atomic::AtomicU64::new(0) }; 2],
        fpu: crate::obj::FpuArea::initial(),
    });
    process.threads.lock().push(Arc::downgrade(&t));
    process.live_threads.fetch_add(1, Ordering::Relaxed);
    Ok(t)
}

#[allow(dead_code)]
fn _unused(_: Port<u8>, _: PhysAddr) {}
