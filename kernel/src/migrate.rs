//! Process export and import for migration (spec Section 3.6.1).
//!
//! Export serialises a frozen process: its user mappings (page data, zero pages elided),
//! its capability table (kinds and slots; objects are recreated on import) and its threads
//! (register frames). Import rebuilds all of that into a fresh, empty process. Kernel
//! objects never travel: endpoints the process serves and notifications come back empty,
//! endpoints it only calls are dropped (the importer grants its services again), and a
//! thread that was blocked in a syscall resumes with `Error::Interrupted` so its runtime
//! can retry.
//!
//! Blob layout, little-endian u64 words unless noted:
//!   MAGIC VERSION n_maps n_caps n_threads next_thread_index cap_limit cap_extent
//!   maps:    vaddr count rights  then per page: tag (0 zero, 1 data) [+ 4096 bytes]
//!   caps:    slot kind rights badge aux aux2
//!   threads: index priority was_blocked  then 23 words of TrapFrame

use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::{Error, IPC_BUFFER_BASE, MAX_THREADS_PER_PROCESS, ObjectKind, PAGE_SIZE, PROGRAM_INFO_ADDR, Rights};

use crate::arch::x86_64::trap::TrapFrame;
use crate::cap::{Capability, Object};
use crate::obj::{Endpoint, FrameObj, Notification, Process, Thread, ThreadState};
use crate::sched;

const MAGIC: u64 = 0x5052_534D_5052_4F43; // "PRSMPROC"
/// 2: the capability table's limit and extent travel with it (`cap_limit cap_extent`).
const VERSION: u64 = 2;
const FRAME_WORDS: usize = core::mem::size_of::<TrapFrame>() / 8;

fn is_private_range(vaddr: u64) -> bool {
    vaddr == PROGRAM_INFO_ADDR
        || (IPC_BUFFER_BASE..IPC_BUFFER_BASE + MAX_THREADS_PER_PROCESS * PAGE_SIZE).contains(&vaddr)
}

struct Out<'a> {
    buf: Option<&'a mut [u8]>,
    pos: usize,
}

impl Out<'_> {
    fn word(&mut self, w: u64) {
        self.bytes(&w.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        if let Some(buf) = self.buf.as_deref_mut()
            && self.pos + b.len() <= buf.len()
        {
            buf[self.pos..self.pos + b.len()].copy_from_slice(b);
        }
        self.pos += b.len();
    }
}

/// The CPU a process operation must run on next (SMP): one that owns a thread of `p` still
/// to be handled. Frozen threads are gathered on CPU 0, so resume and export end up there;
/// `freezing` asks for the CPU of a thread not yet frozen (or frozen but not yet on CPU 0).
/// None when this CPU owns everything left.
pub fn owner_cpu(p: &Arc<Process>, freezing: bool) -> Option<u32> {
    let me = crate::cpu::current();
    let threads: Vec<Arc<Thread>> = p.threads.lock().iter().filter_map(|w| w.upgrade()).collect();
    threads
        .iter()
        .filter(|t| t.state() != ThreadState::Dead)
        .filter(|t| !freezing || t.state() != ThreadState::Frozen || t.owner() != 0)
        .map(|t| t.owner())
        .find(|&o| o != me)
}

/// Freeze every thread: they stop being scheduled and remember whether they were blocked.
/// Frozen threads are handed to CPU 0 (`owner_cpu` brings the caller to each CPU in turn).
pub fn freeze(p: &Arc<Process>) -> Result<u64, Error> {
    let me = crate::cpu::current();
    let threads: Vec<Arc<Thread>> =
        p.threads.lock().iter().filter_map(|w| w.upgrade()).filter(|t| t.owner() == me).collect();
    for t in &threads {
        let mut s = t.sched.borrow();
        match t.state() {
            ThreadState::Dead | ThreadState::Frozen => {}
            ThreadState::Ready | ThreadState::Running | ThreadState::Suspended => {
                t.set_state(ThreadState::Frozen);
                s.frozen_blocked = false;
            }
            _ => {
                t.set_state(ThreadState::Frozen);
                s.frozen_blocked = true;
            }
        }
        drop(s);
        *t.blocked_on.borrow() = None;
        let mut parked = p.parked.lock();
        if !parked.iter().any(|x| Arc::ptr_eq(x, t)) {
            parked.push(t.clone());
        }
        drop(parked);
        if me != 0 && t.state() == ThreadState::Frozen {
            t.hand_over(0);
        }
    }
    Ok(p.threads.lock().iter().filter_map(|w| w.upgrade()).filter(|t| t.state() == ThreadState::Frozen).count() as u64)
}

/// Resume: frozen threads become runnable; ones that were blocked see `Interrupted`.
/// Suspended threads (fresh from import) are started too.
pub fn resume(p: &Arc<Process>) -> Result<u64, Error> {
    let threads: Vec<Arc<Thread>> = p.threads.lock().iter().filter_map(|w| w.upgrade()).collect();
    let mut n = 0;
    for t in &threads {
        let (state, blocked) = {
            let s = t.sched.borrow();
            (t.state(), s.frozen_blocked)
        };
        match state {
            ThreadState::Frozen => {
                if blocked {
                    t.set_return(Error::Interrupted as i64 as u64, 0);
                }
                sched::make_ready(t);
                n += 1;
            }
            ThreadState::Suspended => {
                sched::make_ready(t);
                n += 1;
            }
            _ => {}
        }
    }
    // The queues hold them now.
    p.parked.lock().clear();
    Ok(n)
}

/// Serialise `p` into `buf`. Returns the number of bytes the blob needs; when `buf` is
/// shorter than that nothing useful was written and the caller should retry with a
/// bigger buffer.
pub fn export(p: &Arc<Process>, buf: Option<&mut [u8]>) -> Result<usize, Error> {
    let threads: Vec<Arc<Thread>> = p.threads.lock().iter().filter_map(|w| w.upgrade()).collect();
    if threads.iter().any(|t| !matches!(t.state(), ThreadState::Frozen | ThreadState::Dead)) {
        return Err(Error::Busy);
    }
    let mut out = Out { buf, pos: 0 };
    out.word(MAGIC);
    out.word(VERSION);

    let space = p.space.lock();
    // Anonymous memory objects are not exported (yet): a process mapping one stays put.
    if space.mappings.values().any(|m| m.frame().is_none()) {
        return Err(Error::NotMovable);
    }
    let maps: Vec<_> = space
        .mappings
        .values()
        .filter(|m| !is_private_range(m.vaddr))
        .filter_map(|m| Some((m.vaddr, m.count, m.frame()?.clone(), m.offset)))
        .collect();
    drop(space);
    if maps.iter().any(|(_, _, f, _)| f.device) {
        return Err(Error::NotMovable);
    }
    let caps = p.caps.lock();
    let (cap_limit, cap_extent) = (caps.limit() as u64, caps.extent() as u64);
    let mut cap_records: Vec<[u64; 6]> = Vec::new();
    for slot in 1..cap_extent as u32 {
        let Ok(c) = caps.get(slot) else { continue };
        let kind = c.object.kind();
        let (aux, aux2) = match &c.object {
            Object::Process(q) if Arc::ptr_eq(q, p) => (1, 0),
            Object::Process(_) => return Err(Error::NotMovable),
            Object::Thread(t) => match &t.process {
                Some(q) if Arc::ptr_eq(q, p) => (t.index as u64, 0),
                _ => return Err(Error::NotMovable),
            },
            Object::MemoryPool(_) => (0, 0),
            Object::Frame(f) if f.device => return Err(Error::NotMovable),
            Object::Frame(f) => {
                let mapped = maps.iter().find(|(_, _, mf, _)| Arc::ptr_eq(mf, f)).map(|(v, _, _, _)| *v);
                (mapped.unwrap_or(u64::MAX), f.count as u64)
            }
            Object::Endpoint(_) | Object::Notification(_) => (0, 0),
            Object::IoPort(_) | Object::Interrupt(_) | Object::IrqControl | Object::PowerControl | Object::Anon(_) => return Err(Error::NotMovable),
        };
        cap_records.push([slot as u64, kind as u64, c.rights.bits() as u64, c.badge, aux, aux2]);
    }
    drop(caps);

    let live: Vec<&Arc<Thread>> = threads.iter().filter(|t| t.state() == ThreadState::Frozen).collect();
    out.word(maps.len() as u64);
    out.word(cap_records.len() as u64);
    out.word(live.len() as u64);
    out.word(p.next_thread_index.load(core::sync::atomic::Ordering::Relaxed) as u64);
    out.word(cap_limit);
    out.word(cap_extent);

    // Mappings: rights are recovered from the page-table flags of the first page.
    for (vaddr, count, frame, offset) in &maps {
        let rights = p.space.lock().rights_at(*vaddr).unwrap_or(Rights::RW);
        out.word(*vaddr);
        out.word(*count);
        out.word(rights.bits() as u64);
        let data = frame.as_slice_mut();
        for page in 0..*count as usize {
            let at = (*offset as usize + page) * 4096;
            let bytes = &data[at..at + 4096];
            if bytes.iter().all(|&b| b == 0) {
                out.word(0);
            } else {
                out.word(1);
                out.bytes(bytes);
            }
        }
    }
    for r in &cap_records {
        for w in r {
            out.word(*w);
        }
    }
    for t in live {
        let s = t.sched.borrow();
        out.word(t.index as u64);
        out.word(s.priority as u64);
        out.word(s.frozen_blocked as u64);
        // SAFETY: a frozen thread's frame sits at the top of its own kernel stack.
        let frame: TrapFrame = unsafe { *s.saved_frame };
        let words: [u64; FRAME_WORDS] = unsafe { core::mem::transmute(frame) };
        for w in words {
            out.word(w);
        }
    }
    Ok(out.pos)
}

struct In<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl In<'_> {
    fn word(&mut self) -> Result<u64, Error> {
        let b = self.buf.get(self.pos..self.pos + 8).ok_or(Error::InvalidArgument)?;
        self.pos += 8;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }
    fn bytes(&mut self, n: usize) -> Result<&[u8], Error> {
        let b = self.buf.get(self.pos..self.pos + n).ok_or(Error::InvalidArgument)?;
        self.pos += n;
        Ok(b)
    }
}

/// Rebuild a process from a blob into `p` (fresh, no threads). Slots whose bit is set in
/// `reserved` (slots 0..63) are left empty for the importer to fill. Threads are created
/// suspended; `resume` starts them.
pub fn import(p: &Arc<Process>, importer: &Arc<Process>, blob: &[u8], reserved: u64) -> Result<u64, Error> {
    if !p.threads.lock().is_empty() {
        return Err(Error::Busy);
    }
    let mut inp = In { buf: blob, pos: 0 };
    if inp.word()? != MAGIC || inp.word()? != VERSION {
        return Err(Error::InvalidArgument);
    }
    let n_maps = inp.word()? as usize;
    let n_caps = inp.word()? as usize;
    let n_threads = inp.word()? as usize;
    let next_index = inp.word()?;
    let (cap_limit, cap_extent) = (inp.word()? as usize, inp.word()? as usize);
    if n_maps > 4096 || n_caps > crate::cap::MAX_SLOTS || n_threads > MAX_THREADS_PER_PROCESS as usize {
        return Err(Error::InvalidArgument);
    }
    // Its table keeps its limit, which the importer must be allowed to give (a child never
    // gets more slots than its creator); every slot must lie below the extent it had.
    if cap_limit == 0 || cap_limit > importer.caps.lock().limit() || cap_extent > cap_limit || n_caps >= cap_extent.max(1) {
        return Err(Error::InvalidArgument);
    }
    if p.caps.lock().len() != 0 {
        return Err(Error::Busy);
    }
    // Everything the blob makes the kernel allocate is the importer's: its pool pays (a
    // blob describes up to 4096 mappings of 2^16 pages each, and frame capabilities of as
    // many again; from the global allocator that was terabytes nobody was charged for), and
    // a pool capability in the blob is the importer's own, with at most its rights.
    let (importer_pool, importer_pool_rights) = {
        let caps = importer.caps.lock();
        let (pool, cap) = caps.pool(prism_abi::slots::MEMORY_POOL, Rights::empty())?;
        (pool, cap.rights)
    };

    // Mappings.
    let mut new_frames: Vec<(u64, Arc<FrameObj>)> = Vec::new();
    for _ in 0..n_maps {
        let vaddr = inp.word()?;
        let count = inp.word()? as usize;
        let rights = Rights::from_bits_truncate(inp.word()? as u32);
        if count == 0 || count > 1 << 16 || is_private_range(vaddr) {
            return Err(Error::InvalidArgument);
        }
        let frame = importer_pool.alloc(count, 1).ok_or(Error::OutOfMemory)?;
        {
            let data = frame.as_slice_mut();
            for page in 0..count {
                if inp.word()? == 1 {
                    let src = inp.bytes(4096)?;
                    data[page * 4096..(page + 1) * 4096].copy_from_slice(src);
                }
            }
        }
        p.space.lock().map(vaddr, &frame, 0, count as u64, rights).map_err(|_| Error::AlreadyMapped)?;
        new_frames.push((vaddr, frame));
    }

    // Capabilities (threads are referenced by index, so read them now and bind later).
    // Each slot is checked here, before anything is created: a slot that could not be
    // placed fails the import, it is never dropped.
    let mut cap_records: Vec<[u64; 6]> = Vec::with_capacity(n_caps);
    let mut last = 0;
    for _ in 0..n_caps {
        let mut r = [0u64; 6];
        for w in r.iter_mut() {
            *w = inp.word()?;
        }
        if r[0] <= last || r[0] >= cap_extent as u64 {
            return Err(Error::InvalidArgument);
        }
        last = r[0];
        cap_records.push(r);
    }

    // Threads.
    let mut created: Vec<Arc<Thread>> = Vec::new();
    for _ in 0..n_threads {
        let index = inp.word()?;
        let priority = inp.word()?;
        let was_blocked = inp.word()? != 0;
        let mut words = [0u64; FRAME_WORDS];
        for w in words.iter_mut() {
            *w = inp.word()?;
        }
        // SAFETY: TrapFrame is plain data of exactly FRAME_WORDS words.
        let mut frame: TrapFrame = unsafe { core::mem::transmute(words) };
        if index >= MAX_THREADS_PER_PROCESS {
            return Err(Error::InvalidArgument);
        }
        p.next_thread_index.store(index as u32, core::sync::atomic::Ordering::Relaxed);
        // The thread keeps its index: not one a gone thread left (`create_thread` takes
        // those first).
        p.free_thread_indices.lock().clear();
        let ipc = importer_pool.alloc(1, 1).ok_or(Error::OutOfMemory)?;
        let t = crate::syscall::create_thread(p, frame.rip, frame.rsp, 0, ipc)?;
        {
            let mut s = t.sched.borrow();
            s.priority = priority.min(prism_abi::PRIORITY_MAX) as u8;
            s.frozen_blocked = was_blocked;
            // Keep the imported registers, but never the exporter's segment state.
            let template = TrapFrame::new_user(frame.rip, frame.rsp, 0, 0);
            frame.cs = template.cs;
            frame.ss = template.ss;
            frame.rflags = (frame.rflags & 0xCD5) | 0x202;
            frame.vector = 0;
            frame.error_code = 0;
            if was_blocked {
                frame.rax = Error::Interrupted as i64 as u64;
            }
            // SAFETY: saved_frame is the slot at the top of the new thread's kernel stack.
            unsafe { *s.saved_frame = frame };
        }
        p.parked.lock().push(t.clone());
        created.push(t);
    }
    p.next_thread_index.store(next_index as u32, core::sync::atomic::Ordering::Relaxed);

    // Bind capabilities.
    let mut caps = p.caps.lock();
    *caps = crate::cap::CapTable::charged_to(cap_limit, p.kernel_pool.clone());
    caps.reserve(cap_extent)?;
    for r in cap_records {
        let [slot, kind, rights, badge, aux, aux2] = r;
        if slot < 64 && reserved & (1 << slot) != 0 {
            continue;
        }
        let mut rights = Rights::from_bits_truncate(rights as u32);
        let object = match ObjectKind::from_u32(kind as u32) {
            ObjectKind::Process => Object::Process(p.clone()),
            ObjectKind::Thread => match created.iter().find(|t| t.index as u64 == aux) {
                Some(t) => Object::Thread(t.clone()),
                None => continue,
            },
            ObjectKind::MemoryPool => {
                rights &= importer_pool_rights;
                Object::MemoryPool(importer_pool.clone())
            }
            ObjectKind::Frame => match new_frames.iter().find(|(v, _)| *v == aux) {
                Some((_, f)) => Object::Frame(f.clone()),
                None => {
                    let count = (aux2 as usize).clamp(1, 1 << 16);
                    Object::Frame(importer_pool.alloc(count, 1).ok_or(Error::OutOfMemory)?)
                }
            },
            // An endpoint it serves comes back empty (its clients find it again); one it only
            // calls is a service of the node it left: the slot stays empty, so a call fails at
            // once instead of waiting for a server that will never come.
            ObjectKind::Endpoint if !rights.contains(Rights::RECV) => continue,
            ObjectKind::Endpoint => Object::Endpoint(Endpoint::new()),
            ObjectKind::Notification => Object::Notification(Notification::new()),
            _ => continue,
        };
        caps.insert(slot as u32, Capability { object, rights, badge })?;
    }
    Ok(created.len() as u64)
}
