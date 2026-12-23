//! `posix-check hostile [locks | offer]`: a program that talks to procd and the store
//! itself, past the C library, and asks for what security review 4 found it could have
//! (docs/audits/2026-12-22-security-review-4.md: H4, M1, M2, M3, M11). Each step passes
//! when the request is refused, or stops at its bound.
//!
//! - `hostile`: a semaphore set of anonymous memory (H4); pipes, shared mappings, named
//!   sockets and descriptors in flight past their bounds (M1); a store handle held by
//!   nobody, by a process that is not this one, and joined by one (M3).
//! - `hostile locks`: leaves three semaphore sets locked and ends: procd says that it
//!   gave up waiting (M11).
//! - `hostile offer`: with no network, offers socket numbers and becomes another
//!   program: procd says it handed none on (M2).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use prism_abi::{link, slots, store as s};
use prism_posix::nr;
use prism_rt::{cap, ipc, mem};
use prism_store::Store;

use crate::{Check, call, say};

const EINVAL: u64 = 22;
const EMFILE: u64 = 24;
const ENFILE: u64 = 23;
const ENOBUFS: u64 = 105;

/// A request to procd on this process's link: `Err` with the errno of a refusal.
fn ask(m: ipc::Message) -> Result<ipc::Reply, u64> {
    let r = m.call(slots::LINK).map_err(|_| 5u64)?;
    if r.label() == 1 { Err(r.word(0)) } else { Ok(r) }
}

/// Send `make()` until it is refused: (how many were taken, the refusal's errno; 0: none in `most`).
fn until_refused(most: usize, mut make: impl FnMut(usize) -> Result<(), u64>) -> (usize, u64) {
    for i in 0..most {
        if let Err(e) = make(i) {
            return (i, e);
        }
    }
    (most, 0)
}

fn sets(k: &mut Check) {
    let make = |object| {
        let r = ask(ipc::Message::new(link::SEG_MAKE).word(0).word(1).word(link::SEG_CREATE | link::SEG_SEM).cap(object));
        let _ = cap::delete(object);
        r.map(|r| r.word(0))
    };
    let anon = mem::anon_create(slots::MEMORY_POOL, 1).map(make);
    k.step("a semaphore set of anonymous memory is refused", matches!(anon, Ok(Err(EINVAL))), format!("{anon:?}"));
    let two = mem::alloc_frames(2).map(make);
    k.step("a semaphore set of a two-page frame is refused", matches!(two, Ok(Err(EINVAL))), format!("{two:?}"));
    let frame = mem::alloc_frames(1).map(make);
    k.step("a semaphore set of one frame is taken", matches!(frame, Ok(Ok(_))), format!("{frame:?}"));
    // (Plain shared memory stays anonymous memory: procd never maps it.)
    let shm = mem::anon_create(slots::MEMORY_POOL, 4).map(|o| {
        let r = ask(ipc::Message::new(link::SEG_MAKE).word(0).word(4).word(link::SEG_CREATE).cap(o));
        let _ = cap::delete(o);
        r.map(|r| r.word(0))
    });
    k.step("shared memory of anonymous memory is taken", matches!(shm, Ok(Ok(_))), format!("{shm:?}"));
    // Attached again and again, never detached: procd lists each one.
    if let Ok(Ok(id)) = shm {
        let (attached, e) = until_refused(5000, |_| {
            let r = ask(ipc::Message::new(link::SEG_TAKE).word(id).word(1))?;
            if let Some(&copy) = r.caps().first() {
                let _ = cap::delete(copy);
            }
            Ok(())
        });
        k.step("attaches of a segment stop at 4,096", attached == 4096 && e == EMFILE, format!("{attached} taken, then errno {e}"));
    }
}

fn bounds(k: &mut Check) {
    // Pipes: one frame, offered again and again (procd keeps a capability and a mapping each time).
    let frame = mem::alloc_frames(1).unwrap_or(0);
    let mut first_pipe = 0;
    let (made, e) = until_refused(5000, |i| {
        let copy = cap::copy(0, frame, 0, prism_abi::Rights::ALL).map_err(|_| 12u64)?;
        let r = ask(ipc::Message::new(link::PIPE_SHARE).word(link::END_READ | link::END_WRITE).cap(copy));
        if r.is_err() {
            let _ = cap::delete(copy);
        }
        r.map(|r| {
            if i == 0 {
                first_pipe = r.word(0);
            }
        })
    });
    k.step("pipes stop at 4,096 a process", made == 4096 && e == EMFILE, format!("{made} taken, then errno {e}"));
    // Descriptors on their way through one pipe, never taken.
    let (sent, e) = until_refused(100, |_| {
        let mut m = ipc::Message::new(link::PASS).word(first_pipe).word(0).word(link::PASS_MAX as u64);
        for _ in 0..link::PASS_MAX {
            m = m.word(link::PASS_NULL);
            for _ in 1..link::PASS_WORDS {
                m = m.word(0);
            }
        }
        ask(m).map(|_| ())
    });
    k.step("descriptors in flight stop at 256 a pipe", sent * link::PASS_MAX == 256 && e == ENOBUFS, format!("{} taken, then errno {e}", sent * link::PASS_MAX));
    // Named sockets.
    let (bound, e) = until_refused(300, |i| ask(ipc::Message::new(link::UNIX_BIND).bytes(format!("/tmp/hostile-{i}").as_bytes())).map(|_| ()));
    k.step("named sockets stop at 256 a principal", bound == 256 && e == ENOBUFS, format!("{bound} taken, then errno {e}"));
    // Shared mappings: a file number and range of its own each time.
    let (mapped, e) = until_refused(5000, |i| {
        let copy = cap::copy(0, frame, 0, prism_abi::Rights::ALL).map_err(|_| 12u64)?;
        let r = ask(ipc::Message::new(link::MAP_SHARE).word(0x7000_0000 + i as u64).word(0).word(1).cap(copy));
        if r.is_err() {
            let _ = cap::delete(copy);
        }
        r.map(|_| ())
    });
    k.step("shared mappings stop at 4,096 a process", mapped == 4096 && e == EMFILE, format!("{mapped} taken, then errno {e}"));
}

fn handles(k: &mut Check) {
    let store = Store(slots::ARG6);
    // The service's own folder: this runs as a principal of its own (the console's `run`
    // is the machine's, which the store asks nothing).
    let dir = "/var/posix-hostile-handles";
    let _ = store.mkdir(dir);
    let id = match store.create(&[], Some(&format!("{dir}/file")), true) {
        Ok(id) => id,
        Err(e) => return k.step("a file to open", false, format!("errno {}: {}", e.errno, e.msg)),
    };
    let me = prism_rt::thread::process_kernel_pid(slots::SELF_PROCESS).unwrap_or(0);
    let open = |holder: u64| {
        let r = ipc::Message::new(s::OPEN).word(id).word(0).word(holder).call(slots::ARG6).map_err(|_| 5u64)?;
        if r.label() != 0 { Err(r.label()) } else { Ok(r.word(0)) }
    };
    let shut = |h: u64, pid: u64| ipc::Message::new(s::CLOSE).word(h).word(pid).call(slots::ARG6).map(|r| r.label());
    // A process this store does not know (this program's word, or a caller on another
    // node): taken, held by nobody, and closed by whoever may use the handle.
    let unknown = 0xffff_fff0u64;
    let loose = open(unknown);
    k.step("a handle for a process nobody named is taken", loose.is_ok(), format!("{loose:?}"));
    if let Ok(h) = loose {
        let closed = shut(h, unknown);
        k.step("and closed again", closed == Ok(0), format!("{closed:?}"));
    }
    // A process procd named for another principal (some service of the machine's among
    // the first few hundred): refused, as before.
    let (mut others, mut wrong) = (0, 0);
    for pid in 1..400u64 {
        if pid == me {
            continue;
        }
        match open(pid) {
            Ok(h) => {
                let _ = shut(h, pid);
            }
            Err(EINVAL) => others += 1,
            Err(_) => wrong += 1,
        }
    }
    k.step("a handle for a process of another principal's is refused", others > 0 && wrong == 0, format!("{others} refused, {wrong} other errors"));
    // Held by nobody, they count against the principal: its limit of open files holds.
    let mut taken = Vec::new();
    let refused = loop {
        match open(unknown) {
            Ok(h) => taken.push(h),
            Err(e) => break e,
        }
        if taken.len() > 5000 {
            break 0;
        }
    };
    k.step("handles held by nobody stop at the principal's 4,096", taken.len() == 4096 && refused == ENFILE, format!("{} taken, then errno {refused}", taken.len()));
    for h in taken {
        let _ = shut(h, unknown);
    }
    let mine = open(me);
    k.step("a handle held by the caller is opened", mine.is_ok(), format!("{mine:?}"));
    if let Ok(h) = mine {
        let join = ipc::Message::new(s::JOIN).word(h).word(1).call(slots::ARG6).map(|r| r.label());
        k.step("a handle is not joined by a process that is not the caller's", join == Ok(EINVAL), format!("{join:?}"));
        let lend = ipc::Message::new(s::LEND).word(h).word(1).call(slots::ARG6).map(|r| r.label());
        k.step("a handle is not lent to a process that is not the caller's", lend == Ok(EINVAL), format!("{lend:?}"));
        if let Ok(ntf) = ipc::notification_create() {
            let watch = ipc::Message::new(s::WATCH).word(1).word(1).bytes(dir.as_bytes()).cap(ntf).call(slots::ARG6).map(|r| r.label());
            k.step("a folder is not watched in the name of a process that is not the caller's", watch == Ok(EINVAL), format!("{watch:?}"));
            let _ = cap::delete(ntf);
        }
        let close = ipc::Message::new(s::CLOSE).word(h).word(1).call(slots::ARG6).map(|r| r.label());
        k.step("a handle is not closed in the name of a process that is not the caller's", close == Ok(EINVAL), format!("{close:?}"));
        let _ = store.close(h);
    }
    let _ = store.delete(id);
}

/// Three sets left locked by a process that does not exist, then this process ends.
fn locks(k: &mut Check) {
    let mut made = 0;
    for _ in 0..3 {
        let Ok(frame) = mem::alloc_frames(1) else { break };
        let Ok(at) = mem::map_anywhere(frame, prism_abi::Rights::RW, 0, 1) else { break };
        // SAFETY: a page of this program's, mapped read-write just now.
        let set = unsafe { &*(at as *const link::SemSet) };
        set.magic.store(link::SEM_MAGIC, Ordering::Release);
        set.count.store(1, Ordering::Release);
        set.lock.store(0x7fff_fff0, Ordering::Release);
        if ask(ipc::Message::new(link::SEG_MAKE).word(0).word(1).word(link::SEG_CREATE | link::SEG_SEM).cap(frame)).is_ok() {
            made += 1;
        }
    }
    k.step("three semaphore sets, each left locked", made == 3, format!("{made}"));
}

/// A fork whose snapshot's table is memory that is not there yet (an anonymous object,
/// untouched): procd reads a table from a frame only (review 4, H4), says so, and answers on.
fn fork_table(k: &mut Check) {
    let made = (|| {
        let block = mem::alloc_frames(1).ok()?;
        let snap = mem::anon_create(prism_abi::slots::MEMORY_POOL, 1).ok()?;
        let table = mem::anon_create(prism_abi::slots::MEMORY_POOL, 1).ok()?;
        Some((block, snap, table))
    })();
    let Some((block, snap, table)) = made else { return k.step("memory for a fork request", false, String::new()) };
    let r = ask(ipc::Message::new(link::FORK).word(0).word(0x40_0000).word(0x50_0000).word(0).cap(block).cap(prism_abi::slots::ARG0).cap(snap).cap(table));
    k.step("a fork whose table is not in a frame is refused", r.is_err(), format!("{:?}", r.as_ref().map(|x| x.word(0))));
    let after = ask(ipc::Message::new(link::WHOAMI));
    k.step("procd answers after the refusal", after.is_ok(), String::new());
}

/// No network: socket numbers offered, then another program in this one's place.
fn offer(k: &mut Check) -> ! {
    let mut m = ipc::Message::new(link::NET_OFFER).word(8);
    for handle in 0..8u64 {
        m = m.word(handle);
    }
    let offered = ask(m);
    k.step("socket numbers offered to the next program", offered.is_ok(), String::new());
    let path = b"/bin/c-hello\0";
    let argv = [path.as_ptr() as i64, 0];
    let envp = [0i64];
    let r = call(nr::EXECVE, [path.as_ptr() as i64, argv.as_ptr() as i64, envp.as_ptr() as i64, 0, 0, 0]);
    say(&format!("posix-check: hostile offer FAILED (execve returned {r})\n"));
    prism_posix::exit(1)
}

pub fn run<'a>(k: &mut Check, mut words: impl Iterator<Item = &'a str>) -> ! {
    let what = match words.next() {
        Some("locks") => {
            locks(k);
            "hostile locks"
        }
        Some("offer") => offer(k),
        Some("fork") => {
            fork_table(k);
            "hostile fork"
        }
        Some("handles") => {
            handles(k);
            "hostile handles"
        }
        _ => {
            sets(k);
            bounds(k);
            "hostile"
        }
    };
    say(&if k.failed == 0 { format!("posix-check: {what} OK\n") } else { format!("posix-check: {what} FAILED ({} steps)\n", k.failed) });
    prism_posix::exit(if k.failed == 0 { 0 } else { 1 })
}
