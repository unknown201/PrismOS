//! Processes for the C library: `posix_spawn`, `waitpid`, `kill` of a child, `getpid`,
//! `getppid`, and the pipes a child inherits (docs/proposals/2026-11-29-native-node.md,
//! "Processes").
//!
//! There is no `fork`. A child is a new native process procd starts (`prism_abi::link`):
//! another installed program, as this program's own principal, with no service this
//! program does not hold. What it inherits is told to it in a start block, a frame its C
//! library reads before `main`: its arguments and environment, the working directory, and
//! its descriptors, which are the console, `/dev/null`, ends of pipes and socket pairs,
//! and files in the store (opened again by the child, at the parent's position; the
//! position is then each one's own); then the spawn's file actions, which the child
//! carries out itself. TCP sockets are inherited by a child that procd puts on this
//! process's network: procd tells netd that the child holds them too, and a socket
//! closes there with its last holder. Folders, UDP sockets and the other descriptor
//! kinds are not inherited.
//!
//! A pipe a child gets an end of moves into a frame both map; procd keeps who holds which
//! end and passes wake-ups (`slots::LINK_NTF`, waited on by one thread here).

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use prism_abi::{ObjectKind, Rights, link, slots};
use prism_rt::{cap, dprintln, ipc, mem};
use spin::{Mutex, Once};

use crate::fs::{Desc, Files, Kind};
use crate::local::{Obj, Pipe, Shared, Wake};
use crate::net::Sock;
use crate::{EINVAL, EIO, ENOENT, ENOMEM, ENOSYS, R, bytes, bytes_mut, cstr, with};

const E2BIG: i64 = 7;
const ECHILD: i64 = 10;
const ENFILE: i64 = 23;
const MAGIC: u32 = 0x4350_5350; // "PSPC"
/// The start block's size: arguments, environment and descriptors must fit.
const BLOCK_PAGES: u64 = 32;

const FD_CONSOLE: u32 = 1;
const FD_NULL: u32 = 2;
/// A pipe's reading end, its writing end, an end of a socket pair: `Obj::from_pipes` + 3.
const FD_PIPE: u32 = 3;
/// A file in the store: its node and the position, for the child to open again.
const FD_FILE: u32 = 6;
/// A store file the child holds with its parent: a, b = its node, c, e = the handle.
const FD_SHARED: u32 = 11;
/// The store handles in the start block being made (`hand_over`), for `offer`.
static FILE_OFFERS: Mutex<Vec<u64>> = Mutex::new(Vec::new());
/// A TCP connection or listener: its handle at netd, good in a child that procd put on
/// this process's network and made a holder of it (`link::NET_OFFER`, `link::NET_HELD`).
const FD_TCP: u32 = 7;
/// A bound TCP socket that does not listen yet: its port, its address and the token
/// that makes it one listener for every process that has it (`net::share_of`).
const FD_TCP_NEW: u32 = 8;
/// A datagram socket: its handle at netd, its peer's address, its peer's port (bit 16:
/// connected), its port; the last word its address. Held like a TCP socket.
const FD_UDP: u32 = 9;
/// In a forked child only: a descriptor the child makes again from what its copy of the
/// parent's memory shows (an eventfd, a timerfd, an epoll instance, a named listener).
const FD_AGAIN: u32 = 10;

/// A file of the program's archive (`/app`) or of the time zone archive, which the child
/// has too (a forked child, or a program started with its caller's archive): a, b = its
/// number there, c = the position, e = bit 31: the time zone archive, the rest: the
/// low bits of its length (a child whose archive is another one does not take it for
/// its own file of that number). The position is the child's own from then on.
const FD_APP: u32 = 13;
/// `/dev/urandom` or `/dev/random`, open (a TLS library keeps one open for its life).
const FD_RANDOM: u32 = 12;

/// The spawn's file actions, as musl numbers them (src/process/fdop.h).
const FDOP_CLOSE: u32 = 1;
const FDOP_DUP2: u32 = 2;
const FDOP_OPEN: u32 = 3;
const FDOP_CHDIR: u32 = 4;
const FDOP_FCHDIR: u32 = 5;

/// Does this program have a link to procd (`spawn` in its manifest, or it is a child)?
pub fn linked() -> bool {
    static LINKED: Once<bool> = Once::new();
    *LINKED.call_once(|| matches!(cap::identify(slots::LINK), Ok((ObjectKind::Endpoint, _))))
}

/// A request to procd about this process. `Err` for a refusal (label 1) with its errno.
pub(crate) fn ask(m: ipc::Message) -> Result<ipc::Reply, i64> {
    if !linked() {
        return Err(ENOSYS);
    }
    let r = m.call(slots::LINK).map_err(|_| EIO)?;
    if r.label() == 1 { Err(r.word(0) as i64) } else { Ok(r) }
}

/// Whether `name` is a program this one could start as a child (`link::PROGRAM`).
pub(crate) fn program_exists(name: &str) -> bool {
    !name.is_empty() && ask(ipc::Message::new(link::PROGRAM).bytes(name.as_bytes())).is_ok()
}

/// A script, if the path to run is one. A path that is a file (of the store or of the
/// program's archive) is not a program: programs are installed, never something a
/// program supplies. Its first line may name its interpreter (`#!/bin/sh`,
/// `#!/usr/bin/env node`): that program is started with the line's one argument, if any,
/// and the script's path before the caller's other arguments, as a kernel does it (one
/// level: the interpreter is a program). Returned: the arguments that take the place of
/// the caller's first. A file without the line is ENOEXEC (a shell then reads it
/// itself), one without an execute bit or a folder EACCES. None for any other path: it
/// names a program by its last part. `/bin`, `/usr/bin` and `/usr/local/bin` hold
/// programs only and are not looked at.
///
/// # Safety
/// `at` is the C string `path` was read from.
unsafe fn script(at: i64, path: &str) -> Result<Option<Vec<Vec<u8>>>, i64> {
    if !path.contains('/') || ["/bin/", "/usr/bin/", "/usr/local/bin/"].iter().any(|d| path.strip_prefix(d).is_some_and(|n| !n.contains('/'))) {
        return Ok(None);
    }
    let files = |n: i64, a: [i64; 6]| with(|st| crate::fs::call(&mut st.files, n, a));
    let Ok(fd) = files(crate::nr::OPEN, [at, 0x8_0000, 0, 0, 0, 0]) else { return Ok(None) };
    let (mut head, mut stat) = ([0u8; 256], [0u8; 144]);
    let read = files(crate::nr::FSTAT, [fd, stat.as_mut_ptr() as i64, 0, 0, 0, 0]).and_then(|_| files(crate::nr::READ, [fd, head.as_mut_ptr() as i64, head.len() as i64, 0, 0, 0]));
    let _ = files(crate::nr::CLOSE, [fd, 0, 0, 0, 0, 0]);
    let Ok(n) = read else { return Err(crate::EACCES) };
    if u32::from_le_bytes(stat[24..28].try_into().unwrap()) & 0o111 == 0 {
        return Err(crate::EACCES);
    }
    let line = head[..n as usize].split(|b| *b == b'\n').next().unwrap_or(&[]);
    let Some(line) = line.strip_prefix(b"#!") else { return Err(ENOEXEC) };
    let mut words = line.trim_ascii().splitn(2, |b| *b == b' ' || *b == b'\t');
    let interpreter = words.next().unwrap_or(&[]);
    if interpreter.is_empty() {
        return Err(ENOEXEC);
    }
    let mut first = alloc::vec![interpreter.to_vec()];
    if let Some(argument) = words.next().map(|w| w.trim_ascii()).filter(|w| !w.is_empty()) {
        first.push(argument.to_vec());
    }
    first.push(path.as_bytes().to_vec());
    Ok(Some(first))
}

/// The program and the arguments of a start: the caller's, or a script's interpreter
/// with the script before the caller's other arguments.
fn target<'a>(path: &'a str, argv: Vec<&'a [u8]>, first: &'a Option<Vec<Vec<u8>>>) -> Result<(&'a str, Vec<&'a [u8]>), i64> {
    let (path, argv) = match first {
        Some(first) => (core::str::from_utf8(&first[0]).map_err(|_| ENOEXEC)?, first.iter().map(|a| a.as_slice()).chain(argv.into_iter().skip(1)).collect()),
        None => (path, argv),
    };
    Ok((path.rsplit('/').next().unwrap_or(path), argv))
}

const ENOEXEC: i64 = 8;

/// (Asked once; a forked child asks again: it is another process.)
static IDS: Mutex<Option<(u64, u64, u64)>> = Mutex::new(None);

fn ids() -> (u64, u64, u64) {
    *IDS.lock().get_or_insert_with(|| match ask(ipc::Message::new(link::WHOAMI)) {
        Ok(r) => (r.word(0), r.word(1), r.word(2)),
        // A program procd did not link: the one process it knows of is itself.
        Err(_) => (1, 0, 1),
    })
}

/// This process as procd and netd name it. `pid` is the same number unless this program
/// took another's place (`execve`): then `pid` is the id that one had, which its parent
/// and the others go on using, and this is the process's own.
pub fn real() -> u64 {
    ids().2
}

/// This process's id (procd's on this node), 1 for a program without a link.
pub fn pid() -> u64 {
    ids().0
}

pub fn ppid() -> u64 {
    ids().1.max(1)
}

// --- wake-ups from procd -----------------------------------------------------------------------

/// Bumped when a child of this process ended.
static CHILDREN: Wake = Wake::new();
/// The shared pipes this process holds.
static SHARED: Mutex<Vec<Weak<Pipe>>> = Mutex::new(Vec::new());

/// Held while this process takes the signals procd has for it and acts on them, and by
/// `execve` while it asks procd. A signal taken here just before procd accepted the exec
/// went with this process, neither acted on nor left for the program that takes its place
/// (2 of 84 with no pause between a shell's start and its SIGTERM, after the fix below).
/// With the lock a signal is either acted on before the exec is asked for, or stays at
/// procd for the new program.
static TAKING: Mutex<()> = Mutex::new(());

extern "C" fn link_thread(_arg: u64) -> ! {
    // A program that took another's place (`execve`) has the signals that one was sent
    // and had not taken: procd keeps them for it and wakes nobody, so they are asked for
    // once at the start (a SIGTERM sent to a shell while it became its command was lost:
    // one in six with no pause between start and signal, 2026-12-19).
    let mut bits = link::NTF_SIGNAL;
    loop {
        if bits & link::NTF_CHILD != 0 {
            CHILDREN.notify();
            crate::signal::send_process(crate::signal::SIGCHLD);
        }
        if bits & link::NTF_SIGNAL != 0 {
            // (Not while `execve` asks procd: see `TAKING`.)
            let _taking = TAKING.lock();
            let mut signals = ask(ipc::Message::new(link::SIGNALS)).map_or(0, |r| r.word(0));
            while signals != 0 {
                crate::signal::from_outside(signals.trailing_zeros() + 1);
                signals &= signals - 1;
            }
        }
        if bits & link::NTF_LOCK != 0 {
            crate::lock::FREED.notify();
        }
        if bits & link::NTF_UNIX != 0 {
            crate::unix::poke();
        }
        if bits & link::NTF_PIPE != 0 {
            let pipes: Vec<Arc<Pipe>> = {
                let mut shared = SHARED.lock();
                shared.retain(|p| p.strong_count() != 0);
                shared.iter().filter_map(Weak::upgrade).collect()
            };
            for p in pipes {
                p.poke();
            }
        }
        bits = ipc::wait(slots::LINK_NTF).unwrap_or(0);
    }
}

/// The thread that listens to procd runs (from the start in a child, which its parent
/// may send signals; else from the first shared pipe or child on).
pub(crate) fn watch() {
    if !WATCHING.swap(true, core::sync::atomic::Ordering::AcqRel) && prism_rt::thread::spawn(link_thread, 0).is_err() {
        dprintln!("prism-posix: no thread for procd's wake-ups: waits on children and shared pipes will hang");
    }
}

static WATCHING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// In a forked child (`fork.rs`): what this file keeps about the process is the
/// parent's. The child asks procd who it is, reads its own start block, and has no
/// thread listening to procd yet. (What is dropped here holds no capability.)
pub(crate) fn after_fork() {
    // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
    unsafe {
        IDS.force_unlock();
        // (The parent's link thread holds this while it asks procd for signals: a fork at
        // that moment left it held in the child, whose `execve` then waited for ever.)
        TAKING.force_unlock();
        FILE_OFFERS.force_unlock();
        SHARED.force_unlock();
        BLOCK.force_unlock();
        PARSED.force_unlock();
    }
    *IDS.lock() = None;
    WATCHING.store(false, core::sync::atomic::Ordering::Release);
    core::mem::forget(core::mem::take(&mut *SHARED.lock()));
    *BLOCK.lock() = None;
    core::mem::forget(PARSED.lock().take());
}

pub(crate) fn pipe_wake(id: u64) {
    let _ = ask(ipc::Message::new(link::PIPE_WAKE).word(id));
}

pub(crate) fn pipe_close(id: u64, ends: u64) {
    let _ = ask(ipc::Message::new(link::PIPE_CLOSE).word(id).word(ends));
}

/// A frame for a pipe that becomes shared, registered with procd for the ends held.
fn make_shared(ends: u64) -> Result<Shared, i64> {
    let (frame, at) = mem::alloc_mapped(link::PIPE_PAGES).map_err(|_| ENOMEM)?;
    match ask(ipc::Message::new(link::PIPE_SHARE).word(ends).cap(frame)) {
        Ok(r) => Ok(Shared { id: r.word(0), frame, at }),
        Err(e) => {
            let _ = mem::unmap_from(0, at, link::PIPE_PAGES);
            let _ = cap::delete(frame);
            Err(e)
        }
    }
}

/// A pipe of this program becomes one other processes can hold ends of; its id at procd.
pub(crate) fn share_pipe(pipe: &Arc<Pipe>) -> Result<u64, i64> {
    let id = pipe.share(make_shared)?;
    let mut shared = SHARED.lock();
    if !shared.iter().any(|w| core::ptr::eq(w.as_ptr(), Arc::as_ptr(pipe))) {
        shared.push(Arc::downgrade(pipe));
    }
    Ok(id)
}

/// A shared pipe another process made, whose frame procd handed over: this process
/// holds `ends` of it.
pub(crate) fn attach_pipe(id: u64, frame: prism_abi::CapSlot, ends: u64) -> Result<Arc<Pipe>, i64> {
    let at = mem::map_frame(frame, link::PIPE_PAGES, Rights::RW).map_err(|_| ENOMEM)?;
    let pipe = Pipe::attached(Shared { id, frame, at }, ends);
    SHARED.lock().push(Arc::downgrade(&pipe));
    watch();
    Ok(pipe)
}

/// What procd is told of descriptors that go to another process over a socket pair
/// (`sendmsg` with SCM_RIGHTS; `link::PASS`): a child could be started with each of
/// them, and a datagram socket besides. A pipe among them becomes a shared one here.
/// Anything else (a folder, an epoll instance) is not passed: EINVAL.
pub(crate) fn passable(descs: &[Arc<Mutex<Desc>>]) -> Result<Vec<[u64; link::PASS_WORDS]>, i64> {
    if descs.len() > link::PASS_MAX {
        return Err(EINVAL);
    }
    descs
        .iter()
        .map(|desc| {
            let mut d = desc.lock();
            let flags = d.flags as u64;
            if let Kind::Net(sock) = &mut d.kind {
                if let Some((port, addr, share)) = crate::net::share_of(sock) {
                    return Ok([link::PASS_TCP_NEW, share, 0, flags, port as u64, addr as u64]);
                }
                if let Some(u) = crate::net::udp_passed(sock) {
                    let [handle, peer, port, addr] = u?;
                    return Ok([link::PASS_UDP, handle, peer, flags, port, addr]);
                }
            }
            // A store file goes with its handle, held at the store for whoever receives it
            // (the receiver then shares this descriptor's position, as POSIX has it).
            if let Kind::File { id, .. } = &d.kind {
                let id = *id;
                if let Some((handle, at)) = Files::share(&mut d) {
                    return Ok(match crate::fs::store().lend(handle) {
                        Ok(()) => [link::PASS_FILE, handle, 0, flags, id, 0],
                        Err(_) => [link::PASS_FILE, 0, 0, flags, id, crate::fs::store().pos(handle, 0, 0).unwrap_or(at)],
                    });
                }
            }
            Ok(match &d.kind {
                Kind::Console => [link::PASS_CONSOLE, 0, 0, flags, 0, 0],
                Kind::Null => [link::PASS_NULL, 0, 0, flags, 0, 0],
                Kind::File { id, pos, .. } => [link::PASS_FILE, 0, 0, flags, *id, *pos],
                Kind::Net(sock) if crate::net::tcp_of(sock).is_some() => {
                    let (handle, listener) = crate::net::tcp_of(sock).unwrap();
                    let (port, addr) = listener.unwrap_or((0, 0));
                    [link::PASS_TCP, handle, 0, flags, (listener.is_some() as u64) << 16 | port as u64, addr as u64]
                }
                Kind::Net(Sock::Local(Obj::PipeRead(p))) => [link::PASS_PIPE_READ, share_pipe(p)?, 0, flags, 0, 0],
                Kind::Net(Sock::Local(Obj::PipeWrite(p))) => [link::PASS_PIPE_WRITE, share_pipe(p)?, 0, flags, 0, 0],
                Kind::Net(Sock::Local(Obj::Pair { rx, tx })) => [link::PASS_PAIR, share_pipe(rx)?, share_pipe(tx)?, flags, 0, 0],
                _ => return Err(EINVAL),
            })
        })
        .collect()
}

/// `link::PASS`: `items` go to whoever reads pipe `id`, with its bytes from `at` on.
pub(crate) fn pass(id: u64, at: u32, items: &[[u64; link::PASS_WORDS]]) -> Result<(), i64> {
    let mut m = ipc::Message::new(link::PASS).word(id).word(at as u64).word(items.len() as u64);
    for w in items.iter().flatten() {
        m = m.word(*w);
    }
    ask(m).map(|_| ())
}

/// `link::TAKE`: the next descriptor passed on pipe `id` with bytes before `upto`, as an
/// open description of this process. None: no more are due. Some(None): one was passed
/// that this process may not have.
pub(crate) fn take(id: u64, upto: u32) -> Option<Option<Arc<Mutex<Desc>>>> {
    let r = ask(ipc::Message::new(link::TAKE).word(id).word(upto as u64)).ok()?;
    if r.label() != 0 {
        return None;
    }
    let w: [u64; link::PASS_WORDS] = core::array::from_fn(|i| r.word(i));
    let caps = r.caps();
    // An end of a shared pipe: the pipe as this process has it already, or its frame.
    let mut used = 0;
    let mut pipe = |id: u64, ends: u64| -> Option<Arc<Pipe>> {
        let frame = caps.get(used).copied();
        used += 1;
        let known = SHARED.lock().iter().filter_map(Weak::upgrade).find(|p| p.shared_id() == Some(id));
        match known {
            Some(p) => {
                p.hold(ends);
                if let Some(frame) = frame {
                    let _ = cap::delete(frame);
                }
                Some(p)
            }
            None => attach_pipe(id, frame?, ends).ok(),
        }
    };
    let kind = match w[0] {
        link::PASS_CONSOLE => Some(Kind::Console),
        link::PASS_NULL => Some(Kind::Null),
        link::PASS_TCP_NEW => Some(Kind::Net(Sock::Fresh { port: w[4] as u16, addr: w[5] as u32, share: w[1] })),
        link::PASS_UDP => Some(Kind::Net(crate::net::udp_taken(w[1], w[2], w[4] as u16, w[5] as u32))),
        link::PASS_FILE if w[1] != 0 && crate::fs::store().join(w[1]).is_ok() => return Some(Some(Files::shared_node(w[1], w[4], w[3] as i64))),
        link::PASS_FILE => return Some(Files::open_node(w[4], w[3] as i64, w[5]).ok()),
        link::PASS_TCP => Some(Kind::Net(crate::net::inherited(w[1], (w[4] >> 16 != 0).then_some((w[4] as u16, w[5] as u32))))),
        link::PASS_PIPE_READ => pipe(w[1], link::END_READ).map(|p| Kind::Net(Sock::Local(Obj::PipeRead(p)))),
        link::PASS_PIPE_WRITE => pipe(w[1], link::END_WRITE).map(|p| Kind::Net(Sock::Local(Obj::PipeWrite(p)))),
        link::PASS_PAIR => match (pipe(w[1], link::END_READ), pipe(w[2], link::END_WRITE)) {
            (Some(rx), Some(tx)) => Some(Kind::Net(Sock::Local(Obj::Pair { rx, tx }))),
            (a, b) => {
                // (One of the two could not be mapped: the other is given up again.)
                if let Some(p) = a {
                    p.close_ends(link::END_READ);
                }
                if let Some(p) = b {
                    p.close_ends(link::END_WRITE);
                }
                None
            }
        },
        _ => None,
    };
    Some(kind.map(|kind| Arc::new(Mutex::new(Desc { kind, flags: w[3] as i64, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW }))))
}

/// Open an installed shared object by its file name (`link::LIB_OPEN`): its id, its
/// length, and where its bytes are mapped (read-only) with the frame's capability.
pub(crate) fn lib_open(name: &str) -> Result<(u64, u64, u64, prism_abi::CapSlot), i64> {
    let r = ask(ipc::Message::new(link::LIB_OPEN).bytes(name.as_bytes()))?;
    let (id, len) = (r.word(0), r.word(1));
    let frame = *r.caps().first().ok_or(EIO)?;
    match mem::map_frame(frame, len.div_ceil(prism_abi::PAGE_SIZE).max(1), Rights::READ) {
        Ok(at) => Ok((id, len, at, frame)),
        Err(_) => {
            let _ = cap::delete(frame);
            Err(ENOMEM)
        }
    }
}

/// Have procd map pages of an open library executable at `at` (`link::LIB_EXEC`).
pub(crate) fn lib_exec(id: u64, first_page: u64, pages: u64, at: u64) -> Result<(), i64> {
    ask(ipc::Message::new(link::LIB_EXEC).word(id).word(first_page).word(pages).word(at)).map(|_| ())
}

// --- the start block ---------------------------------------------------------------------------

struct Writer(Vec<u8>);

impl Writer {
    fn word(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn text(&mut self, s: &[u8]) {
        self.word(s.len() as u32);
        self.0.extend_from_slice(s);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn word(&mut self) -> u32 {
        let (w, rest) = self.0.split_first_chunk::<4>().map_or((0, &[][..]), |(w, rest)| (u32::from_le_bytes(*w), rest));
        self.0 = rest;
        w
    }
    fn text(&mut self) -> &'a [u8] {
        let n = self.word() as usize;
        let padded = n.next_multiple_of(4).min(self.0.len());
        let (s, rest) = self.0.split_at(padded);
        self.0 = rest;
        &s[..n.min(s.len())]
    }
}

/// A NULL-terminated array of C strings.
unsafe fn strings(at: i64) -> Result<Vec<&'static [u8]>, i64> {
    let mut out = Vec::new();
    if at == 0 {
        return Ok(out);
    }
    for i in 0.. {
        // SAFETY: the C library's array, NULL at its end.
        let p = unsafe { *(at as *const *const core::ffi::c_char).add(i) };
        if p.is_null() {
            break;
        }
        // SAFETY: a NUL-terminated string of the caller's.
        out.push(unsafe { core::ffi::CStr::from_ptr(p) }.to_bytes());
    }
    Ok(out)
}

/// A descriptor of a kind no child can be handed: a forked child does not have it, which
/// the program cannot tell from here, so it is said.
fn lost(fd: i64, fork: bool) {
    if fork {
        dprintln!("prism-posix: fork: descriptor {fd} is of a kind a child cannot be handed; the child does not have it");
    }
}

/// What a child gets of this process's descriptors, as the start block writes it: the
/// pipes handed over (id at procd, ends), the descriptor records and their count, the TCP
/// sockets on offer, and the working directory. `named`: the descriptors a spawn's file
/// actions copy from (a close-on-exec one that none of them names is not sent); None for
/// a fork, whose child has them all.
#[allow(clippy::type_complexity)]
pub(crate) fn hand_over(named: Option<&[i64]>) -> Result<(Vec<(u64, u64)>, Vec<u8>, u32, Vec<u64>, String), i64> {
    // The descriptors a child can have, and the pipes among them (shared from here on).
    let mut handed: Vec<(u64, u64)> = Vec::new();
    let mut seen: Vec<Arc<Mutex<Desc>>> = Vec::new();
    let mut fds = Writer(Vec::new());
    let mut nfd = 0u32;
    let mut sockets: Vec<u64> = Vec::new();
    // (What an earlier start block listed and no child was started with is forgotten; a
    // forked child has its parent's memory, this list too.)
    FILE_OFFERS.lock().clear();
    let cwd = with(|st| -> Result<String, i64> {
        for (fd, desc, cloexec) in st.files.all() {
            if cloexec && named.is_some_and(|n| !n.contains(&(fd as i64))) {
                continue;
            }
            let mut d = desc.lock();
            // (A bound socket gets its token now: parent and child listen on one listener.)
            let mut udp = None;
            if let Kind::Net(sock) = &mut d.kind {
                let _ = crate::net::share_of(sock);
                // (A datagram socket is bound now if it was not.)
                udp = crate::net::udp_passed(sock).and_then(Result::ok);
            }
            let mut last = 0u32;
            let mut hand = |pipe: &Arc<Pipe>, ends: u64| -> Result<u32, i64> {
                let id = pipe.share(make_shared)?;
                let mut shared = SHARED.lock();
                if !shared.iter().any(|w| core::ptr::eq(w.as_ptr(), Arc::as_ptr(pipe))) {
                    shared.push(Arc::downgrade(pipe));
                }
                match handed.iter().position(|(i, _)| *i == id) {
                    Some(at) => {
                        handed[at].1 |= ends;
                        Ok(at as u32)
                    }
                    None if handed.len() == link::SPAWN_PIPES => Err(ENFILE),
                    None => {
                        handed.push((id, ends));
                        Ok(handed.len() as u32 - 1)
                    }
                }
            };
            // A store file: the child holds this handle too (procd says so to the store).
            let shared = match &d.kind {
                Kind::File { id, .. } => {
                    let id = *id;
                    Files::share(&mut d).map(|(handle, _)| (id, handle))
                }
                _ => None,
            };
            if let Some((_, handle)) = shared {
                let mut offers = FILE_OFFERS.lock();
                if !offers.contains(&handle) {
                    offers.push(handle);
                }
            }
            let (kind, a, b, c, e) = match &d.kind {
                _ if shared.is_some() => {
                    let (id, handle) = shared.unwrap();
                    (FD_SHARED, id as u32, (id >> 32) as u32, handle as u32, (handle >> 32) as u32)
                }
                Kind::Console => (FD_CONSOLE, 0, 0, 0, 0),
                Kind::Null => (FD_NULL, 0, 0, 0, 0),
                Kind::Random => (FD_RANDOM, 0, 0, 0, 0),
                Kind::App { at, len, pos, ino, .. } if *pos <= u32::MAX as u64 => {
                    (FD_APP, *ino as u32, (*ino >> 32) as u32, *pos as u32, (crate::app::is_zone(*at, *ino) as u32) << 31 | (*len as u32 & 0x7fff_ffff))
                }
                Kind::File { id, pos, .. } => (FD_FILE, *id as u32, (*id >> 32) as u32, *pos as u32, (*pos >> 32) as u32),
                Kind::Net(Sock::Fresh { port, addr, share }) => (FD_TCP_NEW, *port as u32, *addr, *share as u32, (*share >> 32) as u32),
                Kind::Net(sock) if crate::net::tcp_of(sock).is_some() => {
                    let (handle, listener) = crate::net::tcp_of(sock).unwrap();
                    if !sockets.contains(&handle) {
                        if sockets.len() == link::SPAWN_SOCKETS {
                            continue;
                        }
                        sockets.push(handle);
                    }
                    let (port, addr) = listener.unwrap_or((0, 0));
                    (FD_TCP, handle as u32, listener.is_some() as u32, port as u32, addr)
                }
                Kind::Net(Sock::Udp(_)) if udp.is_some() => {
                    let [handle, peer, port, addr] = udp.unwrap();
                    let offer = handle | prism_abi::net::HOLD_UDP;
                    if !sockets.contains(&offer) {
                        if sockets.len() == link::SPAWN_SOCKETS {
                            lost(fd, named.is_none());
                            continue;
                        }
                        sockets.push(offer);
                    }
                    last = addr as u32;
                    (FD_UDP, handle as u32, (peer >> 16) as u32, (peer & 0xffff) as u32 | ((peer >> 63) as u32) << 16, port as u32)
                }
                // A forked child makes these again from its copy of this memory.
                Kind::Net(Sock::Local(Obj::Event(_) | Obj::Timer(_))) | Kind::Net(Sock::Epoll(_)) | Kind::Net(Sock::Unix(None)) if named.is_none() => (FD_AGAIN, 0, 0, 0, 0),
                Kind::Net(Sock::Local(Obj::Listener(l))) | Kind::Net(Sock::Unix(Some(l))) if named.is_none() && l.share() => (FD_AGAIN, 0, 0, 0, 0),
                Kind::Net(Sock::Local(obj)) => match (obj, obj.pipes().as_slice()) {
                    (Obj::PipeRead(_), [(p, e)]) => (FD_PIPE, hand(p, *e)?, 0, 0, 0),
                    (Obj::PipeWrite(_), [(p, e)]) => (FD_PIPE + 1, hand(p, *e)?, 0, 0, 0),
                    (Obj::Pair { .. }, [(rx, r), (tx, w)]) => (FD_PIPE + 2, hand(rx, *r)?, hand(tx, *w)?, 0, 0),
                    _ => {
                        lost(fd, named.is_none());
                        continue;
                    }
                },
                _ => {
                    lost(fd, named.is_none());
                    continue;
                }
            };
            let same = seen.iter().position(|s| Arc::ptr_eq(s, &desc)).map_or(u32::MAX, |i| i as u32);
            for w in [fd as u32, kind, d.flags as u32, cloexec as u32, same, a, b, c, e, last] {
                fds.word(w);
            }
            drop(d);
            seen.push(desc);
            nfd += 1;
        }
        Ok(String::from(st.files.cwd()))
    })?;
    Ok((handed, fds.0, nfd, sockets, cwd))
}

/// A frame holding a start block: its header (`count` file actions, `argc` and `envc`
/// strings, `flags`), the pipes, the descriptor records, then `rest`.
pub(crate) fn block_frame(handed: &[(u64, u64)], fds: &[u8], nfd: u32, counts: [u32; 3], flags: u32, rest: &[u8]) -> Result<prism_abi::CapSlot, i64> {
    let mut block = Writer(Vec::new());
    for w in [MAGIC, 0, handed.len() as u32, nfd, counts[0], counts[1], counts[2], flags] {
        block.word(w);
    }
    for (id, ends) in handed {
        block.word(*id as u32);
        block.word(*ends as u32);
    }
    block.0.extend_from_slice(fds);
    block.0.extend_from_slice(rest);
    if block.0.len() > (BLOCK_PAGES * prism_abi::PAGE_SIZE) as usize {
        return Err(E2BIG);
    }
    let total = block.0.len() as u32;
    block.0[4..8].copy_from_slice(&total.to_le_bytes());
    let (frame, at) = mem::alloc_mapped(BLOCK_PAGES).map_err(|_| ENOMEM)?;
    // SAFETY: BLOCK_PAGES pages just mapped writable; the block fits.
    unsafe { core::ptr::copy_nonoverlapping(block.0.as_ptr(), at as *mut u8, block.0.len()) };
    let _ = mem::unmap_from(0, at, BLOCK_PAGES);
    Ok(frame)
}

/// The TCP sockets on offer to the child about to be made: procd makes the child a
/// holder of them at netd if it puts the child on this process's network, and tells the
/// child so.
pub(crate) fn offer(sockets: &[u64]) {
    let files = core::mem::take(&mut *FILE_OFFERS.lock());
    for some in files.chunks(link::FILE_OFFER_MAX) {
        let mut offer = ipc::Message::new(link::FILE_OFFER).word(some.len() as u64);
        for handle in some {
            offer = offer.word(*handle);
        }
        let _ = ask(offer);
    }
    if !sockets.is_empty() {
        let mut offer = ipc::Message::new(link::NET_OFFER).word(sockets.len() as u64);
        for handle in sockets {
            offer = offer.word(*handle);
        }
        let _ = ask(offer);
    }
}

/// A text of a start block (`Writer::text`), for `fork.rs`.
pub(crate) fn block_text(s: &[u8]) -> Vec<u8> {
    let mut w = Writer(Vec::new());
    w.text(s);
    w.0
}

/// The flag of a start block's header: a forked child's (its descriptors are all its
/// parent's, close-on-exec ones too, and it has no arguments of its own).
pub(crate) const BLOCK_FORK: u32 = 1;

/// `posix_spawn` (the C side, libc/musl/src/process/posix_spawn.c, flattens the file
/// actions): `pid_out` gets the child's id. `actions` is `count` records of
/// `{ int cmd, fd, srcfd, oflag; unsigned mode; const char *path; }`.
///
/// # Safety
/// The pointers are the C library's own arguments.
pub unsafe fn spawn(pid_out: i64, path: i64, actions: i64, count: i64, argv: i64, envp: i64) -> R {
    if !linked() {
        dprintln!("prism-posix: posix_spawn needs `spawn` among the program's services (its manifest)");
        return Err(ENOSYS);
    }
    // (posix_spawn.c: above the count of actions, whether the child is a detached one.)
    let (count, detached) = (count & 0xffff_ffff, count >> 32 & 1 != 0);
    // SAFETY: the caller's contract.
    let (at, path, argv, envp) = unsafe { (path, cstr(path)?, strings(argv)?, strings(envp)?) };
    // SAFETY: `at` is `path`'s string.
    let first = unsafe { script(at, path)? };
    let (program, argv) = target(path, argv, &first)?;
    // The descriptors the file actions copy from: a close-on-exec one that none of them
    // names can never be the child's, and is not sent (a program with several children
    // holds pipes to each; all of them together are more than one spawn carries).
    // SAFETY: `count` records of 32 bytes, the C side's.
    let named: Vec<i64> = unsafe { bytes(actions, count.checked_mul(32).ok_or(EINVAL)?)? }
        .chunks_exact(32)
        .filter(|r| u32::from_le_bytes(r[0..4].try_into().unwrap()) == FDOP_DUP2)
        .map(|r| i32::from_le_bytes(r[8..12].try_into().unwrap()) as i64)
        .collect();
    // SAFETY: `count` records of 32 bytes, the C side's.
    let records = unsafe { bytes(actions, count.checked_mul(32).ok_or(EINVAL)?)? };
    // A folder to start in that is not there is this call's error, as where the child
    // is the caller's own copy until it runs the program: asked before anything starts.
    let mut at_folder = with(|st| String::from(st.files.cwd()));
    for r in records.chunks_exact(32) {
        if u32::from_le_bytes(r[0..4].try_into().unwrap()) == FDOP_CHDIR {
            let to = i64::from_le_bytes(r[24..32].try_into().unwrap());
            // SAFETY: the action's own path.
            at_folder = crate::fs::folder_from(&at_folder, unsafe { cstr(to)? })?;
        }
    }
    let _gate = crate::FORK_GATE.write();
    let (handed, fds, nfd, sockets, cwd) = hand_over(Some(&named))?;
    let mut rest = Writer(Vec::new());
    for r in records.chunks_exact(32) {
        for i in 0..5 {
            rest.word(u32::from_le_bytes(r[i * 4..i * 4 + 4].try_into().unwrap()));
        }
        let path = i64::from_le_bytes(r[24..32].try_into().unwrap());
        // SAFETY: NULL or the action's own path.
        rest.text(if path == 0 { b"" } else { unsafe { cstr(path)? }.as_bytes() });
    }
    rest.text(cwd.as_bytes());
    for s in argv.iter().chain(&envp) {
        rest.text(s);
    }
    let frame = block_frame(&handed, &fds, nfd, [count as u32, argv.len() as u32, envp.len() as u32], 0, &rest.0)?;
    watch();
    offer(&sockets);
    let mut m = ipc::Message::new(link::SPAWN).word(handed.len() as u64 | if detached { link::SPAWN_DETACHED } else { 0 });
    for (id, ends) in &handed {
        m = m.word(id | ends << 32);
    }
    // The child's console is this program's own.
    let r = ask(m.bytes(program.as_bytes()).cap(frame).cap(slots::ARG0));
    let _ = cap::delete(frame);
    let child = r?.word(0);
    if pid_out != 0 {
        // SAFETY: the C library's `pid_t`.
        unsafe { bytes_mut(pid_out, 4)? }.copy_from_slice(&(child as i32).to_le_bytes());
    }
    Ok(0)
}

static BLOCK: Mutex<Option<Option<&'static [u8]>>> = Mutex::new(None);

/// The start block of a child, if this process is one.
fn block() -> Option<&'static [u8]> {
    *BLOCK.lock().get_or_insert_with(|| {
        if !matches!(cap::identify(slots::SPAWN_BLOCK), Ok((ObjectKind::Frame, _))) {
            return None;
        }
        let at = mem::map_frame(slots::SPAWN_BLOCK, BLOCK_PAGES, Rights::READ).ok()?;
        // SAFETY: BLOCK_PAGES pages mapped readable for the life of the program.
        let all = unsafe { core::slice::from_raw_parts(at as *const u8, (BLOCK_PAGES * prism_abi::PAGE_SIZE) as usize) };
        let mut r = Reader(all);
        let (magic, total) = (r.word(), r.word() as usize);
        (magic == MAGIC && total <= all.len()).then(|| &all[..total])
    })
}

struct Parsed {
    files: Files,
    argv: Vec<&'static [u8]>,
    envp: Vec<&'static [u8]>,
}

fn fail(what: &str, errno: i64) -> ! {
    dprintln!("prism-posix: a spawned program could not start: {what} (errno {errno})");
    let _ = ask(ipc::Message::new(link::EXIT).word(127 << 8));
    let _ = prism_rt::thread::process_destroy(slots::SELF_PROCESS);
    prism_rt::sys::thread_exit()
}

/// A child's descriptors, arguments and environment from its start block, the file
/// actions done.
fn parse(block: &'static [u8]) -> Parsed {
    let mut r = Reader(block);
    let [_, _, npipes, nfd, nact, argc, envc, flags] = [(); 8].map(|_| r.word());
    let mut pipes: Vec<Arc<Pipe>> = Vec::new();
    for i in 0..npipes.min(link::SPAWN_PIPES as u32) {
        let (id, ends) = (r.word() as u64, r.word() as u64);
        let slot = slots::PIPE0 + i;
        let at = mem::map_frame(slot, link::PIPE_PAGES, Rights::RW).unwrap_or_else(|_| fail("an inherited pipe is not there", EIO));
        let pipe = Pipe::attached(Shared { id, frame: slot, at }, ends);
        SHARED.lock().push(Arc::downgrade(&pipe));
        pipes.push(pipe);
    }
    if !pipes.is_empty() {
        watch();
    }
    let mut files = Files::empty();
    // (None: a descriptor the child does not get, a socket on a network it is not on.)
    let mut descs: Vec<Option<Arc<Mutex<Desc>>>> = Vec::new();
    let mut held: Option<bool> = None;
    let mut files_held: Option<bool> = None;
    // A forked child: its parent's descriptors as its copy of the parent's memory has them.
    let old = OLD.lock().take();
    let mut epolls: Vec<(Arc<Mutex<Desc>>, Arc<Mutex<Desc>>)> = Vec::new();
    for _ in 0..nfd {
        let [fd, kind, flags, cloexec, same, a, b, c, e, last] = [(); 10].map(|_| r.word());
        let pipe = |i: u32| pipes.get(i as usize).cloned();
        let desc = match descs.get(same as usize) {
            Some(d) => d.clone(),
            // The parent's open file, which this process holds with it.
            None if kind == FD_SHARED => {
                if !*files_held.get_or_insert_with(|| ask(ipc::Message::new(link::FILES_HELD)).is_ok_and(|r| r.word(0) == 1)) {
                    fail("the store did not take procd's word that this program holds its parent's files", EIO);
                }
                Some(Files::shared_node(c as u64 | (e as u64) << 32, a as u64 | (b as u64) << 32, flags as i64))
            }
            None if kind == FD_APP => match crate::app::by_number(a as u64 | (b as u64) << 32, e >> 31 != 0).filter(|f| f.len as u32 & 0x7fff_ffff == e & 0x7fff_ffff) {
                Some(f) => Some(Arc::new(Mutex::new(Desc {
                    kind: Kind::App { at: f.at, len: f.len, pos: (c as u64).min(f.len), ino: f.ino, modified_ms: f.modified_ms, mode: f.mode },
                    flags: flags as i64,
                    epoll: None,
                    timeouts: [0; 2],
                    tcp: crate::fs::TcpOptions::NEW,
                }))),
                None => {
                    lost(fd as i64, true);
                    None
                }
            },
            // The parent's open file, opened again here by its node.
            None if kind == FD_FILE => match Files::open_node(a as u64 | (b as u64) << 32, flags as i64, c as u64 | (e as u64) << 32) {
                Ok(d) => Some(d),
                // A forked child has every descriptor of its parent's, also one whose file
                // another process has removed since (the name and the node are gone at
                // once then; only the remover keeps a removed file while it is open). The
                // parent's descriptor is dead too: the child is without it, not ended.
                Err(errno) if old.is_some() && errno == ENOENT => None,
                Err(errno) => fail("an inherited file could not be opened", errno),
            },
            // The parent's socket, if procd says this process holds what was offered.
            None if kind == FD_TCP => {
                let held = *held.get_or_insert_with(|| ask(ipc::Message::new(link::NET_HELD)).is_ok_and(|r| r.word(0) == 1));
                held.then(|| {
                    let sock = crate::net::inherited(a as u64, (b != 0).then_some((c as u16, e)));
                    Arc::new(Mutex::new(Desc { kind: Kind::Net(sock), flags: flags as i64, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW }))
                })
            }
            None if kind == FD_UDP => {
                let held = *held.get_or_insert_with(|| ask(ipc::Message::new(link::NET_HELD)).is_ok_and(|r| r.word(0) == 1));
                held.then(|| {
                    let peer = if c >> 16 & 1 != 0 { 1 << 63 | (b as u64) << 16 | (c & 0xffff) as u64 } else { 0 };
                    let sock = crate::net::udp_taken(a as u64, peer, e as u16, last);
                    Arc::new(Mutex::new(Desc { kind: Kind::Net(sock), flags: flags as i64, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW }))
                })
            }
            None if kind == FD_AGAIN => {
                let was = old.as_ref().and_then(|o| o.get(fd as i64).ok());
                let made = was.as_ref().and_then(|was| {
                    // SAFETY: a copy of the parent's memory that nothing else here uses; a
                    // lock it shows held was held by a thread of the parent.
                    unsafe { was.force_unlock() };
                    let Kind::Net(sock) = &was.lock().kind else { return None };
                    crate::net::again(sock)
                });
                match (made, was) {
                    (Some(sock), Some(was)) => {
                        let epoll = matches!(sock, Sock::Epoll(_));
                        let desc = Arc::new(Mutex::new(Desc { kind: Kind::Net(sock), flags: flags as i64, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW }));
                        if epoll {
                            epolls.push((desc.clone(), was));
                        }
                        Some(desc)
                    }
                    _ => {
                        lost(fd as i64, true);
                        None
                    }
                }
            }
            None => Some({
                let kind = match kind {
                    FD_TCP_NEW => Kind::Net(Sock::Fresh { port: a as u16, addr: b, share: c as u64 | (e as u64) << 32 }),
                    FD_CONSOLE => Kind::Console,
                    FD_NULL => Kind::Null,
                    FD_RANDOM => Kind::Random,
                    k => match pipe(a).and_then(|pa| Obj::from_pipes(k.wrapping_sub(FD_PIPE), pa, pipe(b))) {
                        Some(obj) => Kind::Net(Sock::Local(obj)),
                        None => fail("a descriptor of an unknown kind", EINVAL),
                    },
                };
                Arc::new(Mutex::new(Desc { kind, flags: flags as i64, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW }))
            }),
        };
        descs.push(desc.clone());
        if let Some(desc) = desc {
            files.put(fd as usize, desc, cloexec != 0);
        }
    }
    drop(descs);
    for (new, was) in epolls {
        crate::net::epoll_refill(&new, &was, &files);
    }
    // (Never dropped: closing the parent's descriptors here would close them there.)
    core::mem::forget(old);
    // The pipes live on in the descriptors that hold them; one that none holds is given up.
    for p in pipes {
        if Arc::strong_count(&p) == 1 {
            p.close_ends(link::END_READ | link::END_WRITE);
        }
    }
    let actions: Vec<([u32; 5], &[u8])> = (0..nact).map(|_| ([(); 5].map(|_| r.word()), r.text())).collect();
    let cwd = r.text();
    files.set_cwd(core::str::from_utf8(cwd).unwrap_or("/"));
    for ([cmd, fd, srcfd, oflag, _mode], path) in actions {
        let (fd, srcfd) = (fd as i32 as i64, srcfd as i32 as i64);
        let path = core::str::from_utf8(path).unwrap_or("");
        let done = match cmd {
            FDOP_CLOSE => files.close(fd).map(|_| ()),
            FDOP_DUP2 => files.dup2(srcfd, fd),
            FDOP_OPEN => files.open_from_cwd(path, oflag as i32 as i64).and_then(|got| {
                if got == fd {
                    return Ok(());
                }
                files.dup2(got, fd)?;
                files.close(got).map(|_| ())
            }),
            FDOP_CHDIR => files.chdir(path),
            FDOP_FCHDIR => Err(ENOSYS),
            _ => Err(EINVAL),
        };
        if let Err(e) = done {
            fail("a file action failed", e);
        }
    }
    // (A forked child keeps them: they close when it becomes another program.)
    if flags & BLOCK_FORK == 0 {
        files.close_cloexec();
    }
    // Its parent may send it signals from now on.
    watch();
    let mut text = |n: u32| -> Vec<&'static [u8]> { (0..n).map(|_| r.text()).collect() };
    let argv = text(argc);
    let envp = text(envc);
    Parsed { files, argv, envp }
}

static PARSED: Mutex<Option<Parsed>> = Mutex::new(None);

/// In a forked child, until its start block is read: the parent's descriptor table.
static OLD: Mutex<Option<Files>> = Mutex::new(None);

/// In a forked child (`crate::after_fork`): the descriptor table its memory came with.
pub(crate) fn keep_old(files: Files) {
    // SAFETY: the one thread of a new process.
    unsafe { OLD.force_unlock() };
    *OLD.lock() = Some(files);
}

fn parsed<T>(f: impl FnOnce(&mut Parsed) -> T) -> Option<T> {
    let block = block()?;
    let mut p = PARSED.lock();
    Some(f(p.get_or_insert_with(|| parse(block))))
}

/// The descriptors a program starts with: the console three times, or what its parent
/// handed it.
pub(crate) fn initial_files() -> Files {
    parsed(|p| core::mem::replace(&mut p.files, Files::empty())).unwrap_or_else(Files::new)
}

/// Whether a parent started this program (`posix_spawn`): its descriptors, arguments,
/// environment and working directory are what the parent gave.
pub(crate) fn spawned() -> bool {
    block().is_some()
}

/// A child's arguments and environment as its parent gave them.
pub(crate) fn args() -> Option<(Vec<&'static [u8]>, Vec<&'static [u8]>)> {
    parsed(|p| (p.argv.clone(), p.envp.clone()))
}

// --- the end, waiting, ending a child ----------------------------------------------------------

/// Tell procd how this process ends (its parent's `waitpid` reads it).
pub(crate) fn report_exit(status: u64) {
    if linked() {
        let _ = ask(ipc::Message::new(link::EXIT).word(status));
    }
}

/// `wait4(pid, status, options, rusage)`.
pub fn wait4(pid: i64, status: i64, options: i64, _rusage: i64) -> R {
    const WNOHANG: i64 = 1;
    if !linked() {
        return Err(ECHILD);
    }
    watch();
    // A process group is the process itself here: 0, -1 and -n all mean any child.
    let which = if pid > 0 { pid as u64 } else { 0 };
    let mut interrupted = false;
    loop {
        let seen = CHILDREN.version();
        let r = ask(ipc::Message::new(link::WAIT).word(which))?;
        if r.label() == 0 {
            let (child, how) = (r.word(0), r.word(1));
            if status != 0 {
                // SAFETY: the C library's `int`.
                unsafe { bytes_mut(status, 4)? }.copy_from_slice(&(how as u32).to_le_bytes());
            }
            return Ok(child as i64);
        }
        if options & WNOHANG != 0 {
            return Ok(0);
        }
        // A signal ends the wait, but not before one more look: the signal is often
        // SIGCHLD for the very child waited for.
        if interrupted {
            return Err(crate::signal::EINTR);
        }
        interrupted = CHILDREN.sleep(seen, 0);
    }
}

/// `waitid(idtype, id, info, options)`: `wait4` with its answer as a `siginfo_t`. A child
/// that ended is all there is to wait for (nothing stops or continues here), so WEXITED
/// must be asked for; WNOWAIT (look without taking) and a pidfd are not done (EINVAL).
pub fn waitid(idtype: i64, id: i64, info: i64, options: i64) -> R {
    const P_ALL: i64 = 0;
    const P_PID: i64 = 1;
    const P_PGID: i64 = 2;
    const WNOHANG: i64 = 1;
    const WSTOPPED: i64 = 2;
    const WEXITED: i64 = 4;
    const WCONTINUED: i64 = 8;
    if options & !(WNOHANG | WSTOPPED | WEXITED | WCONTINUED) != 0 || options & WEXITED == 0 {
        return Err(EINVAL);
    }
    let pid = match idtype {
        P_ALL | P_PGID => -1,
        P_PID if id > 0 => id,
        _ => return Err(EINVAL),
    };
    let mut status = 0u32;
    let child = wait4(pid, &mut status as *mut u32 as i64, options & WNOHANG, 0)?;
    if info != 0 {
        // SAFETY: the C library's `siginfo_t` (128 bytes): signo, errno, code, then for
        // SIGCHLD the child's id, its user and its exit code or signal.
        let out = unsafe { bytes_mut(info, 128)? };
        out.fill(0);
        if child != 0 {
            let (code, value) = if status & 0x7f == 0 { (1u32, status >> 8 & 0xff) } else { (2, status & 0x7f) };
            out[..4].copy_from_slice(&(crate::signal::SIGCHLD).to_le_bytes());
            out[8..12].copy_from_slice(&code.to_le_bytes());
            out[16..20].copy_from_slice(&(child as u32).to_le_bytes());
            out[24..28].copy_from_slice(&value.to_le_bytes());
        }
    }
    Ok(0)
}

/// `kill(pid, sig)` of a child. SIGKILL: procd ends it. Any other signal goes to the
/// child's C library (its handler, or the default action there). Signal 0 only asks
/// whether the child is there.
pub fn kill_child(pid: i64, sig: i64) -> R {
    if !(0..=64).contains(&sig) {
        return Err(EINVAL);
    }
    let m = if sig == 0 || sig == crate::signal::SIGKILL as i64 { ipc::Message::new(link::KILL) } else { ipc::Message::new(link::SIGNAL) };
    ask(m.word(pid as u64).word(sig as u64)).map(|_| 0)
}

const ESRCH: i64 = 3;

/// `kill(0, sig)`, `kill(-group, sig)`, `kill(-1, sig)`: the processes of this one's tree
/// in a group (0: its own), or all of them. procd signals the others; this process, if it
/// is among them, signals itself.
pub fn kill_group(group: u64, all: bool, sig: i64) -> R {
    let own = if linked() {
        let m = if sig == 0 || sig == crate::signal::SIGKILL as i64 { ipc::Message::new(link::KILL) } else { ipc::Message::new(link::SIGNAL) };
        ask(m.word(group).word(sig as u64).word(if all { link::TO_ALL } else { link::TO_GROUP }))?.word(0) != 0
    } else {
        // Alone: its group is itself.
        if group != 0 && group != pid() {
            return Err(ESRCH);
        }
        true
    };
    // (`kill(-1)` leaves the caller out.)
    if own && !all && sig != 0 {
        crate::signal::send_process(sig as u32);
    }
    Ok(0)
}

/// `getpgid`, `setpgid`, `getsid`, `setsid` (`link::GROUP_*`): names within the tree.
pub fn group(what: u64, pid: i64, group: i64) -> R {
    if pid < 0 || group < 0 {
        return Err(EINVAL);
    }
    if !linked() {
        // Alone: it leads its own group and session.
        return match what {
            link::GROUP_NEW_SESSION => Err(crate::EPERM),
            _ if pid != 0 && pid as u64 != self::pid() => Err(ESRCH),
            link::GROUP_SET if group != 0 && group as u64 != self::pid() => Err(crate::EPERM),
            _ => Ok(self::pid() as i64),
        };
    }
    ask(ipc::Message::new(link::GROUP).word(what).word(pid as u64).word(group as u64)).map(|r| if what == link::GROUP_SET { 0 } else { r.word(0) as i64 })
}

/// `execve`: the program named by the last part of `path` (or the interpreter of the
/// script `path` is, see `script`) takes this process's place
/// (`link::EXEC`): with `argv` and `envp`, the descriptors that are not close-on-exec, the
/// working directory, and this process's place among the others (its parent waits for
/// it under the id it knows). Not carried: the signal mask and ignored signals, and the
/// id the new program sees as its own (`getpid` there is a new one). Returns only if
/// refused.
///
/// # Safety
/// The pointers are the C library's own arguments.
pub unsafe fn exec(path: i64, argv: i64, envp: i64) -> R {
    if !linked() {
        dprintln!("prism-posix: execve needs `spawn` among the program's services (its manifest)");
        return Err(ENOSYS);
    }
    // SAFETY: the caller's contract.
    let (at, path, argv, envp) = unsafe { (path, cstr(path)?, strings(argv)?, strings(envp)?) };
    // SAFETY: `at` is `path`'s string.
    let first = unsafe { script(at, path)? };
    let (program, argv) = target(path, argv, &first)?;
    let _gate = crate::FORK_GATE.write();
    let (handed, fds, nfd, sockets, cwd) = hand_over(Some(&[]))?;
    let mut rest = Writer(Vec::new());
    rest.text(cwd.as_bytes());
    for s in argv.iter().chain(&envp) {
        rest.text(s);
    }
    let frame = block_frame(&handed, &fds, nfd, [0, argv.len() as u32, envp.len() as u32], 0, &rest.0)?;
    offer(&sockets);
    // Nothing of this process runs once procd accepts. Its store files stay open: the
    // new program holds them too (procd's word to the store), and this process's hold
    // ends with it.
    let taking = TAKING.lock();
    let mut m = ipc::Message::new(link::EXEC).word(handed.len() as u64);
    for (id, ends) in &handed {
        m = m.word(id | ends << 32);
    }
    let r = ask(m.bytes(program.as_bytes()).cap(frame).cap(slots::ARG0));
    let _ = cap::delete(frame);
    if let Err(errno) = r {
        drop(taking);
        return Err(errno);
    }
    // procd ends this process; nothing of it runs on.
    loop {
        prism_rt::sys::yield_now();
    }
}
