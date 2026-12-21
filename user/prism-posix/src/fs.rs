//! Descriptors and files for a native program: the console it was started on, `/dev/null`,
//! `/dev/urandom`, and the store as the program's principal sees it. A path is a store
//! alias path; there are no mount points, no owners and no modes beyond what the store
//! keeps. Symbolic links are this library's own (see `real` below): the store has none.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use prism_abi::{console, slots, store as s};
use prism_rt::{dprintln, ipc};
use prism_store::{Entry, ListEntry, Store};
use spin::Mutex;

use crate::{EACCES, EBADF, EEXIST, ELOOP, ENAMETOOLONG, EFAULT, EINVAL, EIO, EISDIR, EMFILE, ENOENT, ENOSYS, ENOTDIR, ENOTTY, EPERM, ERANGE, EROFS, ESPIPE, R, bytes, bytes_mut, cstr, nr};

const O_ACCMODE: i64 = 3;
const O_WRONLY: i64 = 1;
const O_RDWR: i64 = 2;
const O_CREAT: i64 = 0x40;
const O_EXCL: i64 = 0x80;
const O_TRUNC: i64 = 0x200;
const O_APPEND: i64 = 0x400;
const O_DIRECTORY: i64 = 0x1_0000;
const O_NOFOLLOW: i64 = 0x2_0000;
const O_CLOEXEC: i64 = 0x8_0000;
const AT_FDCWD: i64 = -100;
const AT_REMOVEDIR: i64 = 0x200;
const AT_SYMLINK_NOFOLLOW: i64 = 0x100;
const AT_EMPTY_PATH: i64 = 0x1000;
const S_IFCHR: u32 = 0o020000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_IFMT: u32 = 0o170000;
const MAX_FDS: usize = 1024;

pub(crate) fn store() -> Store {
    Store(slots::ARG6)
}

/// Everything written to the store so far is durable when this returns: casd's answer
/// to an fsync of no one file. `sync`, `syncfs` and the fsync of a folder.
/// A program without a store has written nothing that could be lost.
fn sync_all() -> Result<i64, i64> {
    if !matches!(prism_rt::cap::identify(slots::ARG6), Ok((prism_abi::ObjectKind::Endpoint, _))) {
        return Ok(0);
    }
    store().fsync(0).map(|_| 0).map_err(errno)
}

/// Bytes of an open file from `offset`, as many as there are up to `out.len()`.
pub(crate) fn read_at(handle: u64, offset: u64, out: &mut [u8]) -> Result<usize, i64> {
    let st = store();
    let mut done = 0;
    while done < out.len() {
        let piece = &mut out[done..];
        let n = if piece.len() <= s::MAX_BYTES { st.read(handle, offset + done as u64, piece) } else { st.read_bulk(handle, offset + done as u64, piece) }.map_err(errno)?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

pub(crate) fn errno(e: prism_store::Error) -> i64 {
    if e.errno == 0 { EIO } else { e.errno as i64 }
}

/// A store file's size now.
pub(crate) fn size_of(id: u64) -> Result<u64, i64> {
    store().stat(id).map(|st| st.size).map_err(errno)
}

/// Bytes of an open file written at `offset`.
pub(crate) fn write_at(handle: u64, offset: u64, data: &[u8]) -> Result<(), i64> {
    store().write(handle, offset, data).map(|_| ()).map_err(errno)
}

pub(crate) fn sync(handle: u64) -> Result<(), i64> {
    store().fsync(handle).map_err(errno)
}

/// `/dev/shm` is a folder of the store like any other, made when it is first written to
/// (POSIX shared memory and named semaphores keep their files there).
fn shm_folder(path: &str) {
    if path.starts_with("/dev/shm/") {
        let _ = store().mkdir("/dev");
        let _ = store().mkdir("/dev/shm");
    }
    // /tmp likewise, for a program that may write there (`tmpfile`, `mkstemp`): files are
    // made only in folders that are there, and nothing else makes this one.
    if path.starts_with("/tmp/") {
        let _ = store().mkdir("/tmp");
    }
}

/// `utimensat`'s time for the file: None to leave it (UTIME_OMIT), else milliseconds.
/// The store keeps one time for a file, its modification time, so the access time given
/// is not kept (it reads as the modification time).
fn time_given(times: i64) -> Result<Option<u64>, i64> {
    const UTIME_NOW: i64 = 0x3fff_ffff;
    const UTIME_OMIT: i64 = 0x3fff_fffe;
    if times == 0 {
        return Ok(Some(prism_rt::sys::wall_ms()));
    }
    // SAFETY: the C library's `struct timespec[2]`; the second is the modification time.
    let t = unsafe { bytes(times + 16, 16)? };
    let (sec, nsec) = (i64::from_le_bytes(t[..8].try_into().unwrap()), i64::from_le_bytes(t[8..].try_into().unwrap()));
    match nsec {
        UTIME_NOW => Ok(Some(prism_rt::sys::wall_ms())),
        UTIME_OMIT => Ok(None),
        _ if sec < 0 || !(0..1_000_000_000).contains(&nsec) => Err(EINVAL),
        _ => Ok(Some(sec as u64 * 1000 + nsec as u64 / 1_000_000)),
    }
}

/// The files this program gave a time and has not written since. The store drops a set
/// time when it next stamps the file, which is when written bytes settle and may be
/// after the close; a write of this program's own drops it at once (`written`).
static TIMES_SET: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// This program wrote to (or cut) the file: a time it was given no longer stands.
fn written(id: u64) {
    let mut set = TIMES_SET.lock();
    if let Some(at) = set.iter().position(|x| *x == id) {
        set.swap_remove(at);
        let _ = store().del_attr(id, "posix.mtime");
    }
}

/// A file whose name went is deleted, unless another name (a link) still has it.
/// Where a service's first process starts: its home in the store (`/var/<name>`, the
/// only place a service may write), made if it is not there, with a `tmp` folder in it
/// that is emptied now. None for any other program: a person's starts in `/`, a spawned
/// one where its parent says. (docs/proposals/2026-11-29-native-node.md, "A native
/// service's home".)
pub(crate) fn service_home() -> Option<&'static str> {
    static HOME: spin::Once<Option<String>> = spin::Once::new();
    HOME.call_once(|| {
        if crate::proc::spawned() || !matches!(prism_rt::cap::identify(slots::ARG6), Ok((prism_abi::ObjectKind::Endpoint, _))) {
            return None;
        }
        let st = store();
        let (service, home) = st.home().ok()?;
        if !service {
            return None;
        }
        let _ = st.mkdir(&home);
        let tmp = alloc::format!("{home}/tmp");
        empty(&st, &tmp, 0);
        let _ = st.mkdir(&tmp);
        Some(home)
    })
    .as_deref()
}

/// The home of the service this program belongs to, whose `tmp` folder is its `/tmp`
/// (asked of the store when a path first names `/tmp`; a service's first process knows
/// it from its start). None for a person's program.
fn service_tmp() -> Option<&'static str> {
    static HOME: spin::Once<Option<String>> = spin::Once::new();
    HOME.call_once(|| {
        if let Some(home) = service_home() {
            return Some(String::from(home));
        }
        if !matches!(prism_rt::cap::identify(slots::ARG6), Ok((prism_abi::ObjectKind::Endpoint, _))) {
            return None;
        }
        match store().home() {
            Ok((true, home)) => Some(home),
            _ => None,
        }
    })
    .as_deref()
}

/// Remove what a folder holds (what an earlier run left in the temporary folder).
fn empty(st: &Store, path: &str, depth: usize) {
    let Ok(entries) = st.list(path) else { return };
    for e in entries {
        let at = alloc::format!("{path}/{}", e.name);
        if e.folder {
            if depth < 16 {
                empty(st, &at, depth + 1);
            }
            let _ = st.rmdir(&at);
        } else if st.alias_del(&at).is_ok() {
            let _ = delete_unnamed(e.id);
        }
    }
}

fn delete_unnamed(id: u64) -> Result<(), i64> {
    let st = store();
    match st.stat(id) {
        Ok(s) if !s.aliases.is_empty() => Ok(()),
        Ok(_) => match st.delete(id) {
            Ok(()) => Ok(()),
            Err(e) if e.not_found() => Ok(()),
            Err(e) => Err(errno(e)),
        },
        Err(e) if e.not_found() => Ok(()),
        Err(e) => Err(errno(e)),
    }
}

/// Give a store file a modification time: the `posix.mtime` attribute beside the store's
/// own time at this moment, which stands until the file is written again (as linuxd
/// keeps it, `prism_abi::store::set_mtime`).
fn set_mtime(id: u64, ms: u64) -> Result<(), i64> {
    let mut set = TIMES_SET.lock();
    if !set.contains(&id) {
        set.push(id);
    }
    let st = store();
    // What was written is the file's contents before its time is read (the store stamps
    // a node when its bytes settle): asking for the digest settles it.
    st.digest(id).map_err(errno)?;
    let now = st.stat(id).map_err(errno)?.modified;
    st.set_attr(id, "posix.mtime", alloc::format!("{ms}@{now}").as_bytes()).map_err(errno)
}

/// `struct statfs` (120 bytes) of the store as the program's principal sees it: the
/// pool's size and free space, within the principal's quota if it has one.
fn put_statfs(at: i64) -> R {
    let st = store();
    let info = st.info().map_err(errno)?;
    let total = info[4].saturating_mul(info[5]);
    let free = info[4].saturating_sub(info[3]).saturating_mul(info[5]).saturating_add(info[15]).min(total);
    let (total, free) = match st.usage() {
        Ok([used, quota, ..]) if quota != u64::MAX => (quota.min(total), free.min(quota.saturating_sub(used))),
        _ => (total, free),
    };
    // SAFETY: the C library's `struct statfs`.
    let out = unsafe { bytes_mut(at, 120)? };
    out.fill(0);
    // Type ("pris"), block size, blocks, free, available, files and free files (the
    // store has no table of files to run out of: as many as there are blocks), the
    // longest name, the fragment size.
    for (offset, value) in [(0, 0x7072_6973u64), (8, 4096), (16, total / 4096), (24, free / 4096), (32, free / 4096), (40, total / 4096), (48, free / 4096), (64, 255), (72, 4096)] {
        out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    Ok(0)
}

pub(crate) enum Kind {
    /// A socket, an eventfd or an epoll instance (`net.rs`).
    Net(crate::net::Sock),
    Console,
    Null,
    Random,
    /// A read-only file made up here (`/etc/resolv.conf` from the network's DNS server).
    Text { data: Vec<u8>, pos: usize },
    /// A store node open through `handle`.
    /// `shared`: a child or another process holds the handle too, and the position is
    /// the one they have in common, kept at the store (`store::POS`); `pos` is unused.
    File { handle: u64, id: u64, pos: u64, shared: bool },
    /// An installed shared object, opened by name through procd (`/lib/<name>`;
    /// "Dynamic linking" in the proposal): its bytes mapped read-only at `at`.
    Lib { id: u64, at: u64, len: u64, pos: u64, frame: prism_abi::CapSlot },
    /// A file of the program's own archive (`/app`, `app.rs`): its bytes, mapped read-only
    /// for the life of the process.
    App { at: u64, len: u64, pos: u64, ino: u64, modified_ms: u64, mode: u32 },
    /// A folder; its listing is taken when it is first read.
    Dir { path: String, entries: Option<Vec<ListEntry>>, next: usize },
}

/// An open file description: what `dup` shares.
pub(crate) struct Desc {
    pub kind: Kind,
    /// The O_ flags it was opened with (access mode, O_APPEND, O_NONBLOCK).
    pub flags: i64,
    /// The epoll instance it is registered in (one: the instance a wait outside it gives
    /// it back to).
    pub epoll: Option<alloc::sync::Weak<crate::net::Epoll>>,
    /// How long a blocking receive and a blocking send wait, in microseconds (0: for
    /// ever): SO_RCVTIMEO and SO_SNDTIMEO.
    pub timeouts: [u64; 2],
    /// A TCP socket's options, kept here so that they can be set before it is connected.
    pub tcp: TcpOptions,
}

/// TCP_NODELAY, SO_KEEPALIVE and the keep-alive times (seconds, a count), as set; the
/// defaults are Linux's.
#[derive(Clone, Copy)]
pub struct TcpOptions {
    pub nodelay: bool,
    pub keepalive: bool,
    pub idle: u32,
    pub interval: u32,
    pub count: u32,
}

impl TcpOptions {
    pub const NEW: TcpOptions = TcpOptions { nodelay: false, keepalive: false, idle: 7200, interval: 75, count: 9 };
}

pub struct Files {
    fds: Vec<Option<(Arc<Mutex<Desc>>, bool)>>,
    cwd: String,
}

// --- Symbolic links ---------------------------------------------------------------------------
//
// The store has no links: a path is looked up as it is written. A link is this library's:
// a store file whose `posix.mode` attribute has the file type of a link (0120777) and
// whose content is the target. The store returns that attribute with every lookup, so a
// path without links costs what it did; a lookup that fails costs one more (its folder is
// looked up: if that is a real folder no link was in the way). A followed link is a new
// path looked up in the store as the same principal, so a link reaches nothing its
// program could not name itself. See "Symbolic links" in
// docs/proposals/2026-11-29-native-node.md.

/// How many links one path may pass through (Linux's limit).
const MAX_LINKS: usize = 40;
const PATH_MAX: usize = 4096;

/// The last lookup `real` made, for the call that asked: it would make the same one next.
static LOOKED_UP: Mutex<Option<(String, Result<prism_store::Resolved, prism_store::Error>)>> = Mutex::new(None);

/// In a forked child (`fork.rs`).
pub(crate) fn after_fork() {
    // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
    unsafe {
        LOOKED_UP.force_unlock();
        TIMES_SET.force_unlock();
    }
    *LOOKED_UP.lock() = None;
    prism_store::after_fork();
}

/// The store's lookup of `path`, taken from `real`'s if that was the same path just now.
fn resolve(path: &str) -> Result<prism_store::Resolved, prism_store::Error> {
    if let Some((p, r)) = LOOKED_UP.lock().take()
        && p == path
    {
        return r;
    }
    store().resolve(path)
}

fn is_link(r: &prism_store::Resolved) -> bool {
    matches!(r.entry, Entry::Node(_)) && r.mode & S_IFMT == S_IFLNK
}

/// A file's permission bits as `stat` shows them, with its type.
fn file_mode(r: &prism_store::Resolved) -> u32 {
    if is_link(r) { S_IFLNK | 0o777 } else { S_IFREG | if r.mode != 0 { r.mode & 0o777 } else { 0o644 } }
}

/// A link's target.
fn link_target(id: u64, size: u64) -> Result<String, i64> {
    if size as usize > PATH_MAX {
        return Err(EIO);
    }
    let mut out = alloc::vec![0u8; size as usize];
    let n = read_at(s::NODE | id, 0, &mut out)?;
    out.truncate(n);
    String::from_utf8(out).map_err(|_| EIO)
}

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(at) => &path[..at],
    }
}

/// A name is made only in a folder that is there. (The store would take any path and show
/// the folders on the way for as long as something is below them: a folder made that way
/// goes when it empties, and the `rmdir` that should remove it finds nothing. So `mkdir`
/// and a file's creation ask first, as POSIX has it: ENOENT without the folder.)
fn in_a_folder(path: &str) -> Result<(), i64> {
    let folder = parent(path);
    if folder == "/" {
        return Ok(());
    }
    match store().resolve(folder).map_err(errno)?.entry {
        Entry::Folder(_) => Ok(()),
        Entry::Node(_) => Err(ENOTDIR),
    }
}

fn mkdir(path: &str) -> R {
    let path = real(path, false)?;
    in_a_folder(&path)?;
    match store().mkdir(&path) {
        Ok(_) => Ok(0),
        // (`mkdir -p` and its kin walk down from the root.)
        Err(_) if above_home(&path) => Err(crate::EEXIST),
        Err(e) => Err(errno(e)),
    }
}

/// Is `path` a folder above the service's home? A service's principal may see its home
/// (`/var/NAME`) and nothing of the folders above it. They are there all the same, as
/// folders that can be entered and not changed: a program that makes its folders from
/// the root down (`mkdir -p`, PostgreSQL's `initdb`) finds each of them.
fn above_home(path: &str) -> bool {
    service_tmp().is_some_and(|h| h.len() > path.len() && h.starts_with(path) && h.as_bytes()[path.len()] == b'/')
}

/// `path` (absolute, normalised) with the links in it followed: those among its folders
/// always, one that is its last name only if `last`. A path that names nothing comes back
/// as far as it could be followed, for the call to report in its own way.
pub(crate) fn real(path: &str, last: bool) -> Result<String, i64> {
    let mut path = String::from(path);
    for _ in 0..=MAX_LINKS {
        // The program's archive and the device files hold no links.
        if crate::app::lookup(&path).is_some() || path.starts_with("/dev/") {
            return Ok(path);
        }
        let found = store().resolve(&path);
        match &found {
            Ok(r) if last && is_link(r) => {
                let Entry::Node(id) = r.entry else { unreachable!() };
                path = absolute(parent(&path), &link_target(id, r.size)?);
                continue;
            }
            Err(e) if e.errno as i64 == ENOENT || e.errno as i64 == ENOTDIR => {
                // A link among its folders? The nearest one that is there says: a real
                // folder means none (the store looked the names up as written).
                let mut at = parent(&path);
                let mut through = None;
                while at != "/" {
                    match store().resolve(at) {
                        Ok(r) if is_link(&r) => {
                            let Entry::Node(id) = r.entry else { unreachable!() };
                            through = Some((at.len(), link_target(id, r.size)?));
                            break;
                        }
                        Ok(_) => break,
                        Err(_) => at = parent(at),
                    }
                }
                if let Some((len, target)) = through {
                    let rest = String::from(&path[len..]);
                    path = absolute(parent(&path[..len]), &alloc::format!("{target}{rest}"));
                    continue;
                }
            }
            _ => {}
        }
        *LOOKED_UP.lock() = Some((path.clone(), found));
        return Ok(path);
    }
    Err(ELOOP)
}

/// `symlink`: a link at `path` (its folders followed, itself not) to `target`, which is
/// kept as written and looked up only when the link is used.
fn symlink(target: &str, path: &str) -> R {
    if target.is_empty() {
        return Err(ENOENT);
    }
    if target.len() > PATH_MAX {
        return Err(ENAMETOOLONG);
    }
    if crate::app::lookup(path).is_some() {
        return Err(EROFS);
    }
    if path.starts_with("/dev/") {
        return Err(EPERM);
    }
    let path = real(path, false)?;
    if resolve(&path).is_ok() {
        return Err(EEXIST);
    }
    in_a_folder(&path)?;
    let st = store();
    let (id, _) = st.put(&[], Some(&path), false, target.as_bytes()).map_err(errno)?;
    if let Err(e) = st.set_attr(id, "posix.mode", b"120777") {
        // Not a link without the attribute: nothing is left behind.
        let _ = st.alias_del(&path);
        let _ = st.delete(id);
        return Err(errno(e));
    }
    Ok(0)
}

/// `readlink`: the target into the caller's buffer, as much as fits, without an end mark.
///
/// # Safety
/// `out` and `len` are the C library's buffer.
unsafe fn readlink(path: &str, out: i64, len: i64) -> R {
    let path = real(path, false)?;
    if crate::app::lookup(&path).is_some() || path.starts_with("/dev/") {
        return exists(&path).and(Err(EINVAL));
    }
    let r = resolve(&path).map_err(errno)?;
    let Entry::Node(id) = r.entry else { return Err(EINVAL) };
    if !is_link(&r) {
        return Err(EINVAL);
    }
    let target = link_target(id, r.size)?;
    let n = target.len().min(usize::try_from(len).map_err(|_| EINVAL)?);
    if n == 0 {
        return Err(EINVAL);
    }
    // SAFETY: the caller's contract.
    unsafe { bytes_mut(out, n as i64)? }.copy_from_slice(&target.as_bytes()[..n]);
    Ok(n as i64)
}


/// An absolute, normalised path of `path` seen from `base`.
pub(crate) fn absolute(base: &str, path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let joined = if path.starts_with('/') { String::from(path) } else { alloc::format!("{base}/{path}") };
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    // A service's `/tmp` is the `tmp` folder of its home: programs that name `/tmp`
    // themselves (`tmpfile`, `mkstemp("/tmp/...")`) work, and what they keep there is the
    // service's own. (A person's program: `/tmp` is the store's folder of that name.)
    if parts.first() == Some(&"tmp")
        && let Some(home) = service_tmp()
    {
        let mut out = alloc::format!("{home}/tmp");
        for p in &parts[1..] {
            out.push('/');
            out.push_str(p);
        }
        return out;
    }
    let mut out = String::from("/");
    out.push_str(&parts.join("/"));
    out
}

/// The x86_64 `struct stat` (144 bytes).
fn put_stat(at: i64, ino: u64, mode: u32, size: u64, modified_ms: u64) -> R {
    // SAFETY: the C library's `struct stat`.
    let b = unsafe { bytes_mut(at, 144)? };
    b.fill(0);
    b[8..16].copy_from_slice(&ino.to_le_bytes());
    b[16..24].copy_from_slice(&1u64.to_le_bytes());
    b[24..28].copy_from_slice(&mode.to_le_bytes());
    b[28..32].copy_from_slice(&1000u32.to_le_bytes());
    b[32..36].copy_from_slice(&1000u32.to_le_bytes());
    b[48..56].copy_from_slice(&size.to_le_bytes());
    b[56..64].copy_from_slice(&4096u64.to_le_bytes());
    b[64..72].copy_from_slice(&size.div_ceil(512).to_le_bytes());
    let (sec, nsec) = (modified_ms / 1000, modified_ms % 1000 * 1_000_000);
    for off in [72, 88, 104] {
        b[off..off + 8].copy_from_slice(&sec.to_le_bytes());
        b[off + 8..off + 16].copy_from_slice(&nsec.to_le_bytes());
    }
    Ok(0)
}

/// Write to the console the program was started on; a newline is the console's CR LF.
fn console_write(data: &[u8]) -> R {
    let mut out: Vec<u8> = Vec::with_capacity(data.len() + 8);
    for &b in data {
        if b == b'\n' {
            out.push(b'\r');
        }
        out.push(b);
    }
    for chunk in out.chunks(console::MAX_BYTES) {
        ipc::Message::new(console::WRITE).bytes(chunk).call(slots::ARG0).map_err(|_| EIO)?;
    }
    Ok(data.len() as i64)
}

/// The folder a `chdir(path)` from `cwd` would lead to, or why there is none. Nothing
/// changes: `posix_spawn` asks this before it starts a child with such a file action,
/// since the error is the caller's to get (a started child could only end).
pub(crate) fn folder_from(cwd: &str, path: &str) -> Result<String, i64> {
    let path = real(&absolute(cwd, path), true)?;
    // The folder of the devices: there to be in, with the five names in it.
    if path == "/dev" {
        return Ok(path);
    }
    match resolve(&path).map_err(errno)?.entry {
        Entry::Folder(_) => Ok(path),
        Entry::Node(_) => Err(ENOTDIR),
    }
}

impl Files {
    pub fn new() -> Files {
        // 0, 1 and 2: the console.
        let console = || Some((Arc::new(Mutex::new(Desc { kind: Kind::Console, flags: O_RDWR, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW })), false));
        Files { fds: alloc::vec![console(), console(), console()], cwd: String::from(service_home().unwrap_or("/")) }
    }

    /// No descriptors at all (a spawned program's table before its start block fills it).
    pub(crate) fn empty() -> Files {
        Files { fds: Vec::new(), cwd: String::from("/") }
    }

    /// Every open descriptor: (number, what it is open on, close-on-exec).
    pub(crate) fn all(&self) -> Vec<(i64, Arc<Mutex<Desc>>, bool)> {
        self.fds.iter().enumerate().filter_map(|(fd, f)| f.as_ref().map(|(d, c)| (fd as i64, d.clone(), *c))).collect()
    }

    pub(crate) fn put(&mut self, fd: usize, desc: Arc<Mutex<Desc>>, cloexec: bool) {
        if fd < MAX_FDS {
            if fd >= self.fds.len() {
                self.fds.resize_with(fd + 1, || None);
            }
            self.fds[fd] = Some((desc, cloexec));
        }
    }

    pub(crate) fn cwd(&self) -> &str {
        &self.cwd
    }

    pub(crate) fn set_cwd(&mut self, path: &str) {
        self.cwd = absolute("/", path);
    }

    pub(crate) fn chdir(&mut self, path: &str) -> Result<(), i64> {
        self.cwd = folder_from(&self.cwd, path)?;
        Ok(())
    }

    pub(crate) fn open_from_cwd(&mut self, path: &str, flags: i64) -> R {
        let path = absolute(&self.cwd, path);
        self.open(&path, flags, 0o644)
    }

    /// `dup2`: `to` becomes another descriptor of what `from` is open on (and is not
    /// close-on-exec); what `to` was open on is closed.
    pub(crate) fn dup2(&mut self, from: i64, to: i64) -> Result<(), i64> {
        let desc = self.get(from)?;
        let slot = usize::try_from(to).ok().filter(|&t| t < MAX_FDS).ok_or(EBADF)?;
        if from != to {
            let _ = self.close(to);
        }
        self.put(slot, desc, false);
        Ok(())
    }

    /// What `exec` would close.
    pub(crate) fn close_cloexec(&mut self) {
        for fd in 0..self.fds.len() {
            if self.fds[fd].as_ref().is_some_and(|f| f.1) {
                let _ = self.close(fd as i64);
            }
        }
    }

    pub(crate) fn get(&self, fd: i64) -> Result<Arc<Mutex<Desc>>, i64> {
        self.fds.get(usize::try_from(fd).map_err(|_| EBADF)?).and_then(|f| f.as_ref()).map(|f| f.0.clone()).ok_or(EBADF)
    }

    pub(crate) fn install(&mut self, desc: Arc<Mutex<Desc>>, cloexec: bool, min: usize) -> R {
        let slot = (min..MAX_FDS).find(|&i| self.fds.get(i).is_none_or(|f| f.is_none())).ok_or(EMFILE)?;
        if slot >= self.fds.len() {
            self.fds.resize_with(slot + 1, || None);
        }
        self.fds[slot] = Some((desc, cloexec));
        Ok(slot as i64)
    }

    /// The path a call names: `path` from the directory `dirfd` is open on, or from the
    /// working directory.
    fn path_at(&self, dirfd: i64, path: &str) -> Result<String, i64> {
        if path.starts_with('/') || dirfd == AT_FDCWD {
            return Ok(absolute(&self.cwd, path));
        }
        match &self.get(dirfd)?.lock().kind {
            Kind::Dir { path: base, .. } => Ok(absolute(base, path)),
            _ => Err(ENOTDIR),
        }
    }

    /// `mode`: the permission bits of a file this creates (`O_CREAT`).
    fn open(&mut self, path: &str, flags: i64, mode: i64) -> R {
        let writing = flags & O_ACCMODE != 0;
        // A link as the last name is followed, unless the file must be new (then a link
        // there is "exists") or the caller said not to (then it is ELOOP, below).
        let path = real(path, flags & O_NOFOLLOW == 0 && flags & (O_CREAT | O_EXCL) != O_CREAT | O_EXCL)?;
        let path = path.as_str();
        // The program's own archive: read-only, answered here.
        if let Some(found) = crate::app::lookup(path) {
            let kind = match found {
                None => return Err(if flags & O_CREAT != 0 { EROFS } else { ENOENT }),
                Some(_) if writing || flags & O_CREAT != 0 && flags & O_EXCL != 0 => return Err(EROFS),
                Some(e) if e.dir => Kind::Dir { path: String::from(path), entries: crate::app::list(path), next: 0 },
                Some(_) if flags & O_DIRECTORY != 0 => return Err(ENOTDIR),
                Some(e) => Kind::App { at: e.at, len: e.len, pos: 0, ino: e.ino, modified_ms: e.modified_ms, mode: e.mode },
            };
            return self.install(Arc::new(Mutex::new(Desc { kind, flags, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW })), flags & O_CLOEXEC != 0, 0);
        }
        let kind = match path {
            "/dev/null" => Kind::Null,
            "/dev/urandom" | "/dev/random" => Kind::Random,
            "/dev/tty" | "/dev/console" => Kind::Console,
            _ => {
                let st = store();
                let id = match resolve(path) {
                    Ok(r) => match r.entry {
                        Entry::Node(_) if is_link(&r) => return Err(if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL { EEXIST } else { ELOOP }),
                        Entry::Folder(_) if writing || flags & O_CREAT != 0 => return Err(EISDIR),
                        Entry::Folder(_) => {
                            let desc = Desc { kind: Kind::Dir { path: String::from(path), entries: None, next: 0 }, flags, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW };
                            return self.install(Arc::new(Mutex::new(desc)), flags & O_CLOEXEC != 0, 0);
                        }
                        Entry::Node(_) if flags & O_DIRECTORY != 0 => return Err(ENOTDIR),
                        Entry::Node(_) if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL => return Err(EEXIST),
                        // A file whose owner may not write it (`chmod`): every file is the caller's.
                        Entry::Node(_) if writing && r.mode != 0 && r.mode & 0o200 == 0 => return Err(EACCES),
                        Entry::Node(id) => Kind::File { handle: 0, id, pos: 0, shared: false },
                    },
                    Err(e) if e.not_found() && flags & O_CREAT != 0 => {
                        shm_folder(path);
                        in_a_folder(path)?;
                        // (0644 is what a file without the attribute shows.)
                        // The file creation mask (`umask`) takes its bits off.
                        // The mode is part of the creation: set afterwards it was a
                        // second event for whoever watches the folder (IN_ATTRIB after
                        // IN_CREATE; libuv's fs_event_watch_dir counts events).
                        let mode = mode & 0o777 & !(MASK.load(core::sync::atomic::Ordering::Relaxed) as i64);
                        let born = alloc::format!("{mode:o}");
                        let id = st.create_with(&[], Some(path), false, (mode != 0o644).then_some(("posix.mode", born.as_str()))).map_err(errno)?;
                        Kind::File { handle: 0, id, pos: 0, shared: false }
                    }
                    // `/lib/<name>`: an installed shared object, which procd knows.
                    Err(e) if !writing && e.not_found() && path.starts_with("/lib/") && !path[5..].contains('/') && crate::proc::linked() => {
                        let (id, len, at, frame) = crate::proc::lib_open(&path[5..]).map_err(|_| ENOENT)?;
                        Kind::Lib { id, at, len, pos: 0, frame }
                    }
                    // What a C library's resolver reads, when the store holds (or shows) no such
                    // files: the DNS server the program's network was told, and localhost. And
                    // what `getpwuid` and `getgrgid` read: the one user and group every program
                    // is (ids 1000), named `user`, at home in the service's home folder.
                    Err(_) if !writing && matches!(path, "/etc/resolv.conf" | "/etc/hosts" | "/etc/passwd" | "/etc/group") => {
                        let data = if path == "/etc/hosts" {
                            Vec::from(&b"127.0.0.1 localhost\n"[..])
                        } else if path == "/etc/passwd" {
                            alloc::format!("user:x:1000:1000::{}:/bin/sh\n", service_tmp().unwrap_or("/")).into_bytes()
                        } else if path == "/etc/group" {
                            Vec::from(&b"user:x:1000:\n"[..])
                        } else {
                            let server = crate::net::dns_server().ok_or(ENOENT)?.to_be_bytes();
                            alloc::format!("nameserver {}.{}.{}.{}\n", server[0], server[1], server[2], server[3]).into_bytes()
                        };
                        return self.install(Arc::new(Mutex::new(Desc { kind: Kind::Text { data, pos: 0 }, flags, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW })), flags & O_CLOEXEC != 0, 0);
                    }
                    Err(e) => return Err(errno(e)),
                };
                match id {
                    Kind::File { id, .. } => {
                        let how = (if writing { s::OPEN_WRITE } else { 0 }) | (if writing && flags & O_TRUNC != 0 { s::OPEN_TRUNC } else { 0 });
                        let (handle, _) = st.open(id, how).map_err(errno)?;
                        Kind::File { handle, id, pos: 0, shared: false }
                    }
                    lib => lib,
                }
            }
        };
        self.install(Arc::new(Mutex::new(Desc { kind, flags, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW })), flags & O_CLOEXEC != 0, 0)
    }

    /// A store file a parent had open, opened again by its node in a child: the same
    /// file, flags and position, but an open of its own (the position is not shared).
    pub(crate) fn open_node(id: u64, flags: i64, pos: u64) -> Result<Arc<Mutex<Desc>>, i64> {
        let how = if flags & O_ACCMODE != 0 { s::OPEN_WRITE } else { 0 };
        let (handle, _) = store().open(id, how).map_err(errno)?;
        Ok(Arc::new(Mutex::new(Desc { kind: Kind::File { handle, id, pos, shared: false }, flags, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW })))
    }

    /// `unlink` (and `rmdir`): the name goes at once; a file that is open, here or in
    /// another process, goes at the store when its last handle closes.
    fn unlink(&mut self, path: &str, dir: bool) -> R {
        let st = store();
        let path = real(path, false)?;
        let path = path.as_str();
        if dir {
            // (A link is not a folder, whatever it points at.)
            return match resolve(path) {
                Ok(r) if is_link(&r) => Err(ENOTDIR),
                _ => st.rmdir(path).map(|_| 0).map_err(errno),
            };
        }
        let id = match resolve(path).map_err(errno)?.entry {
            Entry::Folder(_) => return Err(EISDIR),
            Entry::Node(id) => id,
        };
        st.alias_del(path).map_err(errno)?;
        // (Open here or in any other process, it stays at the store until its last
        // handle closes: the store keeps a removed node that is open.)
        delete_unnamed(id).map(|_| 0)
    }

    pub(crate) fn close(&mut self, fd: i64) -> R {
        let slot = self.fds.get_mut(usize::try_from(fd).map_err(|_| EBADF)?).ok_or(EBADF)?;
        let (desc, _) = slot.take().ok_or(EBADF)?;
        // It leaves the epoll instances it is in.
        for other in self.fds.iter().flatten() {
            if let Some(d) = other.0.try_lock()
                && let Kind::Net(crate::net::Sock::Epoll(ep)) = &d.kind
            {
                ep.remove(fd, &desc);
            }
        }
        // Its file locks: the process's own on the file go with any descriptor of it.
        let token = Arc::as_ptr(&desc) as u64;
        let file = desc.try_lock().and_then(|d| if let Kind::File { id, .. } = &d.kind { Some(*id) } else { None });
        if let Some(id) = file {
            crate::lock::closed(id, (Arc::strong_count(&desc) == 1).then_some(token));
        }
        self.release(desc)
    }

    /// A store file's handle is about to be another process's too (a child's, or one a
    /// descriptor is passed to over a socket): from here on its position is the one all
    /// its descriptors have in common, at the store. Returns the handle and where the
    /// position is now.
    pub(crate) fn share(desc: &mut Desc) -> Option<(u64, u64)> {
        let Kind::File { handle, pos, shared, .. } = &mut desc.kind else { return None };
        if *handle == 0 {
            return None;
        }
        if !*shared {
            store().pos(*handle, 1, *pos).ok()?;
            *shared = true;
        }
        Some((*handle, *pos))
    }

    /// A store file another process handed over with its handle: this process holds the
    /// handle too (procd's word to the store for a child, `store::JOIN` otherwise).
    pub(crate) fn shared_node(handle: u64, id: u64, flags: i64) -> Arc<Mutex<Desc>> {
        Arc::new(Mutex::new(Desc { kind: Kind::File { handle, id, pos: 0, shared: true }, flags, epoll: None, timeouts: [0; 2], tcp: crate::fs::TcpOptions::NEW }))
    }

    /// One holder less of an open file: its last (a descriptor, or a shared mapping of
    /// it) closes it in the store (a socket: at netd).
    pub(crate) fn release(&mut self, desc: Arc<Mutex<Desc>>) -> R {
        if let Ok(desc) = Arc::try_unwrap(desc) {
            match desc.into_inner().kind {
                Kind::File { handle, .. } => {
                    store().close(handle).map_err(errno)?;
                }
                Kind::Net(sock) => crate::net::close(sock),
                Kind::Lib { at, len, frame, .. } => {
                    let _ = prism_rt::mem::unmap_from(0, at, len.div_ceil(4096).max(1));
                    let _ = prism_rt::cap::delete(frame);
                }
                _ => {}
            }
        }
        // What had been passed over a socket pair whose reading end just closed, and was
        // never received, is closed with it.
        while let Some(passed) = crate::local::dropped() {
            let _ = self.release(passed);
        }
        Ok(0)
    }

    /// What a program could try behind the library's back: map the frame procd handed
    /// out for the library on `fd` writable. The kernel gives a mapping no right its
    /// capability lacks (it maps with what is left): Ok(0) when the page it made is
    /// not writable, or none was made.
    pub(crate) fn library_writable(&self, fd: i64) -> R {
        match &self.get(fd)?.lock().kind {
            Kind::Lib { frame, .. } => match prism_rt::mem::map_frame(*frame, 1, prism_abi::Rights::RW) {
                Ok(at) => {
                    let writable = prism_rt::mem::query(0, at).is_ok_and(|(_, rights)| rights.contains(prism_abi::Rights::WRITE));
                    let _ = prism_rt::mem::unmap_from(0, at, 1);
                    Ok(writable as i64)
                }
                Err(_) => Ok(0),
            },
            _ => Err(EINVAL),
        }
    }

    /// The bytes of the installed shared object open on `fd`, and its id at procd.
    pub(crate) fn library(&self, fd: i64) -> Option<(u64, &'static [u8])> {
        match &self.get(fd).ok()?.lock().kind {
            // SAFETY: `len` bytes mapped readable until the last descriptor closes; a
            // mapping made from them is made under the lock that a close also takes.
            Kind::Lib { id, at, len, .. } => Some((*id, unsafe { core::slice::from_raw_parts(*at as *const u8, *len as usize) })),
            _ => None,
        }
    }

    /// The store handle of a regular file open for reading, for `mmap`.
    /// The bytes of an open file of a read-only archive (`/app`, the time zone data):
    /// mapped readable for the life of the process.
    pub(crate) fn archived(&self, fd: i64) -> Option<&'static [u8]> {
        match &self.get(fd).ok()?.lock().kind {
            // SAFETY: `app.rs` mapped the archive readable and never unmaps it.
            Kind::App { at, len, .. } => Some(unsafe { core::slice::from_raw_parts(*at as *const u8, *len as usize) }),
            _ => None,
        }
    }

    pub(crate) fn mappable(&self, fd: i64) -> Result<u64, i64> {
        let desc = self.get(fd)?;
        let d = desc.lock();
        match &d.kind {
            Kind::File { .. } if d.flags & O_ACCMODE == O_WRONLY => Err(crate::EACCES),
            Kind::File { handle, .. } => Ok(*handle),
            // Not something whose contents can be memory (ENODEV, as Linux says).
            _ => Err(crate::ENODEV),
        }
    }

    /// Every file closed (at exit: what was written reaches the store).
    pub fn close_all(&mut self) {
        // Epoll instances last: a descriptor leaves them as it closes (`close`), and one
        // that an instance still held would never be closed at netd (a listener's port
        // stayed taken after its program was ended while it waited).
        for epolls in [false, true] {
            for fd in 0..self.fds.len() {
                let epoll = self.fds[fd].as_ref().is_some_and(|f| f.0.try_lock().is_some_and(|d| matches!(d.kind, Kind::Net(crate::net::Sock::Epoll(_)))));
                if epoll == epolls {
                    let _ = self.close(fd as i64);
                }
            }
        }
    }

    fn read(&mut self, fd: i64, out: &mut [u8], at: Option<u64>) -> R {
        let desc = self.get(fd)?;
        let mut d = desc.lock();
        if d.flags & O_ACCMODE == O_WRONLY {
            return Err(EBADF);
        }
        match &mut d.kind {
            Kind::Null => Ok(0),
            Kind::Net(_) => Err(EINVAL),
            Kind::Random => crate::__random(out),
            // `read` of the console is taken before this layer (net.rs: it may sleep);
            // what gets here is a read at a position.
            Kind::Console => Err(ESPIPE),
            Kind::Dir { .. } => Err(EISDIR),
            Kind::Text { data, pos } => {
                let off = at.map_or(*pos, |a| a as usize).min(data.len());
                let n = (data.len() - off).min(out.len());
                out[..n].copy_from_slice(&data[off..off + n]);
                if at.is_none() {
                    *pos = off + n;
                }
                Ok(n as i64)
            }
            Kind::Lib { at: base, len, pos, .. } | Kind::App { at: base, len, pos, .. } => {
                let off = at.unwrap_or(*pos).min(*len);
                let n = (*len - off).min(out.len() as u64) as usize;
                // SAFETY: `len` bytes mapped readable while the descriptor is open.
                out[..n].copy_from_slice(unsafe { core::slice::from_raw_parts((*base + off) as *const u8, n) });
                if at.is_none() {
                    *pos = off + n as u64;
                }
                Ok(n as i64)
            }
            Kind::File { handle, pos, shared, .. } => {
                let st = store();
                // A shared position: the range is taken first, in one step at the store,
                // and what was not read of it is given back.
                let taken = at.is_none() && *shared;
                let off = match at {
                    Some(off) => off,
                    None if taken => st.pos(*handle, 2, out.len() as u64).map_err(errno)?,
                    None => *pos,
                };
                let n = if out.len() <= s::MAX_BYTES { st.read(*handle, off, out) } else { st.read_bulk(*handle, off, out) };
                if taken {
                    let short = out.len() - *n.as_ref().unwrap_or(&0);
                    if short != 0 {
                        let _ = st.pos(*handle, 2, (short as u64).wrapping_neg());
                    }
                }
                let n = n.map_err(errno)?;
                if at.is_none() && !taken {
                    *pos += n as u64;
                }
                Ok(n as i64)
            }
        }
    }

    fn write(&mut self, fd: i64, data: &[u8], at: Option<u64>) -> R {
        let desc = self.get(fd)?;
        let mut d = desc.lock();
        if d.flags & O_ACCMODE == 0 {
            return Err(EBADF);
        }
        let append = d.flags & O_APPEND != 0;
        match &mut d.kind {
            Kind::Null => Ok(data.len() as i64),
            Kind::Net(_) => Err(EINVAL),
            Kind::Console => console_write(data),
            Kind::Random | Kind::Text { .. } | Kind::Lib { .. } | Kind::App { .. } => Err(EBADF),
            Kind::Dir { .. } => Err(EISDIR),
            Kind::File { handle, id, pos, shared } => {
                let st = store();
                let off = match at {
                    Some(off) => off,
                    None if append => st.stat(s::HANDLE | *handle).map_err(errno)?.size,
                    None if *shared => st.pos(*handle, 2, data.len() as u64).map_err(errno)?,
                    None => *pos,
                };
                st.write(*handle, off, data).map_err(errno)?;
                written(*id);
                if at.is_none() {
                    if !*shared {
                        *pos = off + data.len() as u64;
                    } else if append {
                        let _ = st.pos(*handle, 1, off + data.len() as u64);
                    }
                }
                Ok(data.len() as i64)
            }
        }
    }

    fn seek(&mut self, fd: i64, offset: i64, whence: i64) -> R {
        let desc = self.get(fd)?;
        let mut d = desc.lock();
        match &mut d.kind {
            Kind::File { handle, pos, shared, .. } => {
                let base = match whence {
                    0 => 0,
                    1 if *shared => store().pos(*handle, 0, 0).map_err(errno)? as i64,
                    1 => *pos as i64,
                    2 => store().stat(s::HANDLE | *handle).map_err(errno)?.size as i64,
                    _ => return Err(EINVAL),
                };
                let to = base.checked_add(offset).filter(|&v| v >= 0).ok_or(EINVAL)?;
                if *shared {
                    store().pos(*handle, 1, to as u64).map_err(errno)?;
                } else {
                    *pos = to as u64;
                }
                Ok(to)
            }
            Kind::Text { data, pos } => {
                let base = match whence {
                    0 => 0,
                    1 => *pos as i64,
                    2 => data.len() as i64,
                    _ => return Err(EINVAL),
                };
                let to = base.checked_add(offset).filter(|&v| v >= 0).ok_or(EINVAL)?;
                *pos = to as usize;
                Ok(to)
            }
            Kind::Lib { len, pos, .. } | Kind::App { len, pos, .. } => {
                let base = match whence {
                    0 => 0,
                    1 => *pos as i64,
                    2 => *len as i64,
                    _ => return Err(EINVAL),
                };
                let to = base.checked_add(offset).filter(|&v| v >= 0).ok_or(EINVAL)?;
                *pos = to as u64;
                Ok(to)
            }
            Kind::Dir { next, .. } if offset == 0 && whence == 0 => {
                *next = 0;
                Ok(0)
            }
            _ => Err(ESPIPE),
        }
    }

    fn fstat(&mut self, fd: i64, at: i64) -> R {
        let desc = self.get(fd)?;
        let d = desc.lock();
        match &d.kind {
            Kind::Console | Kind::Null | Kind::Random => put_stat(at, 1, S_IFCHR | 0o620, 0, 0),
            // A pipe's end is a FIFO; every other kind here shows as a socket.
            Kind::Net(crate::net::Sock::Local(crate::local::Obj::PipeRead(_) | crate::local::Obj::PipeWrite(_))) => put_stat(at, 1, 0o010000 | 0o600, 0, 0),
            Kind::Net(_) => put_stat(at, 1, 0o140000 | 0o600, 0, 0),
            Kind::Text { data, .. } => put_stat(at, 2, S_IFREG | 0o444, data.len() as u64, 0),
            // (An inode of its own kind: the dynamic linker tells libraries apart by it.)
            Kind::Lib { id, len, .. } => put_stat(at, 0x4c49_4200_0000_0000 | *id, S_IFREG | 0o555, *len, 0),
            Kind::App { len, ino, modified_ms, mode, .. } => put_stat(at, *ino, S_IFREG | *mode, *len, *modified_ms),
            // By its node (`#id`): the answer carries a time the program set, as a path's does.
            Kind::File { handle, id, .. } => match store().resolve(&alloc::format!("#{id}")) {
                Ok(r) => put_stat(at, *id, file_mode(&r), r.size, r.modified),
                // (No name any more, removed while open: what its handle says.)
                Err(_) => {
                    let st = store().stat(s::HANDLE | *handle).map_err(errno)?;
                    put_stat(at, *id, S_IFREG | 0o644, st.size, st.modified)
                }
            },
            Kind::Dir { path, .. } => stat_path(path, at, true),
        }
    }

    /// `getdents64`: as many `linux_dirent64` records as fit.
    fn getdents(&mut self, fd: i64, out: &mut [u8]) -> R {
        let desc = self.get(fd)?;
        let mut d = desc.lock();
        let Kind::Dir { path, entries, next } = &mut d.kind else { return Err(ENOTDIR) };
        if entries.is_none() {
            let mut list = store().list(path).map_err(errno)?;
            // "." and "..", as a POSIX directory has them.
            for name in ["..", "."] {
                list.insert(0, ListEntry { folder: true, id: 1, size: 0, name: String::from(name) });
            }
            *entries = Some(list);
        }
        let list = entries.as_ref().unwrap();
        let mut used = 0;
        while *next < list.len() {
            let e = &list[*next];
            let reclen = (19 + e.name.len() + 1).next_multiple_of(8);
            if used + reclen > out.len() {
                if used == 0 {
                    return Err(EINVAL);
                }
                break;
            }
            let r = &mut out[used..used + reclen];
            r.fill(0);
            r[0..8].copy_from_slice(&e.id.max(1).to_le_bytes());
            r[8..16].copy_from_slice(&(*next as u64 + 1).to_le_bytes());
            r[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
            // DT_DIR, DT_REG; DT_UNKNOWN for a file small enough to be a link (the store's
            // listing does not say which it is: the caller asks `lstat`).
            r[18] = if e.folder { 4 } else if e.id > 1 && e.size as usize <= PATH_MAX && path.as_str() != "/app" && !path.starts_with("/app/") { 0 } else { 8 };
            r[19..19 + e.name.len()].copy_from_slice(e.name.as_bytes());
            used += reclen;
            *next += 1;
        }
        Ok(used as i64)
    }
}

/// An installed shared object by its path under `/lib` (procd knows them, the store does
/// not): its id and length, for `stat` and `access`.
fn library_length(path: &str) -> Option<(u64, u64)> {
    let name = path.strip_prefix("/lib/").filter(|n| !n.contains('/') && crate::proc::linked())?;
    let (id, len, at, frame) = crate::proc::lib_open(name).ok()?;
    let _ = prism_rt::mem::unmap_from(0, at, len.div_ceil(4096).max(1));
    let _ = prism_rt::cap::delete(frame);
    Some((id, len))
}

/// The file creation mask: the permission bits a new file does not get. 022 at start.
/// A forked child has its parent's; a program started by `posix_spawn` or `exec` starts
/// at 022 again (the mask is not handed over). Folders are not touched by it: the store
/// keeps no mode for a folder.
static MASK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0o022);

/// `umask`: sets the mask, returns the one before.
pub fn umask(mask: i64) -> i64 {
    MASK.swap(mask as u32 & 0o777, core::sync::atomic::Ordering::Relaxed) as i64
}

/// `chmod`: a store file's permission bits, kept as its `posix.mode` attribute (octal, as
/// linuxd and casd read it). A folder keeps none, and a device file's are not a program's
/// to change.
fn set_mode(id: u64, mode: i64) -> R {
    store().set_attr(id, "posix.mode", alloc::format!("{:o}", mode & 0o7777).as_bytes()).map(|_| 0).map_err(errno)
}

fn chmod_path(path: &str, mode: i64) -> R {
    if path.starts_with("/dev/") {
        return Err(EPERM);
    }
    match resolve(&real(path, true)?).map_err(errno)?.entry {
        Entry::Node(id) => set_mode(id, mode),
        // The store keeps no mode for a folder: every folder is 0755. Asking for that
        // changes nothing and is done; any other mode cannot be kept and is refused.
        Entry::Folder(_) if mode & 0o7777 == 0o755 => Ok(0),
        Entry::Folder(_) => Err(EPERM),
    }
}

/// `chown`: every file is its program's principal's, shown as user and group 1000. Giving
/// a file to that same owner changes nothing and succeeds; to any other it is refused.
fn chown(exists: bool, uid: i64, gid: i64) -> R {
    let same = |id: i64| id as u32 == u32::MAX || id as u32 == 1000;
    match (exists, same(uid) && same(gid)) {
        (false, _) => Err(ENOENT),
        (true, true) => Ok(0),
        (true, false) => Err(EPERM),
    }
}

fn exists(path: &str) -> Result<(), i64> {
    let path = path;
    if let Some(found) = crate::app::lookup(path) {
        return found.map(|_| ()).ok_or(ENOENT);
    }
    if matches!(path, "/dev/null" | "/dev/urandom" | "/dev/random" | "/dev/tty" | "/dev/console") || library_length(path).is_some() {
        return Ok(());
    }
    resolve(path).map(|_| ()).map_err(errno)
}

/// `access`: is the path there, and do its owner's permission bits allow what is asked
/// (R_OK 4, W_OK 2, X_OK 1)? Every file is the caller's own.
fn access(path: &str, want: i64) -> R {
    if !(0..=7).contains(&want) {
        return Err(EINVAL);
    }
    // The program's own archive: there to read (and a folder to enter), never to write.
    if let Some(found) = crate::app::lookup(path) {
        let mode = if found.ok_or(ENOENT)?.dir { 5 } else { 4 };
        return if mode & want == want { Ok(0) } else { Err(EACCES) };
    }
    let path = real(path, true)?;
        let path = path.as_str();
    let mode = match resolve(path) {
        Ok(r) => match r.entry {
            Entry::Folder(_) => 0o755,
            // (A principal that sees the node's own files sees a program's file here.)
            Entry::Node(_) if program_at(path).is_some_and(crate::proc::program_exists) => 0o755,
            Entry::Node(_) if r.mode != 0 => r.mode & 0o777,
            Entry::Node(_) => 0o644,
        },
        Err(_) if library_length(path).is_some() => 0o555,
        Err(_) if matches!(path, "/dev/null" | "/dev/urandom" | "/dev/random" | "/dev/tty" | "/dev/console") => 0o620,
        Err(_) if path == "/dev" || above_home(path) => 0o555,
        Err(_) if program_at(path).is_some_and(crate::proc::program_exists) => 0o555,
        Err(e) => return Err(errno(e)),
    };
    if (mode >> 6) as i64 & want == want { Ok(0) } else { Err(EACCES) }
}

/// The program `/bin/NAME` or `/usr/bin/NAME` is, if the path has that shape. A program
/// this one may start is there as a file to look at (a shell searches its PATH with
/// `stat`, a program looks for `/bin/sh` before it uses it): 0555, no content to read.
/// The two folders themselves are not there (nothing lists the programs).
fn program_at(path: &str) -> Option<&str> {
    path.strip_prefix("/bin/").or_else(|| path.strip_prefix("/usr/bin/")).filter(|n| !n.is_empty() && !n.contains('/'))
}

/// `follow`: `stat`; not: `lstat`, which shows a link itself.
fn stat_path(path: &str, at: i64, follow: bool) -> R {
    let path = real(path, follow)?;
        let path = path.as_str();
    if let Some(found) = crate::app::lookup(path) {
        let e = found.ok_or(ENOENT)?;
        return if e.dir { put_stat(at, e.ino, S_IFDIR | 0o755, 0, 0) } else { put_stat(at, e.ino, S_IFREG | e.mode, e.len, e.modified_ms) };
    }
    match path {
        "/dev/null" | "/dev/urandom" | "/dev/random" | "/dev/tty" | "/dev/console" => return put_stat(at, 1, S_IFCHR | 0o620, 0, 0),
        _ => {}
    }
    let r = match resolve(path) {
        Ok(r) => r,
        Err(e) => {
            return match library_length(path) {
                Some((id, len)) => put_stat(at, 0x4c49_4200_0000_0000 | id, S_IFREG | 0o555, len, 0),
                None if path == "/dev" => put_stat(at, 2, S_IFDIR | 0o555, 0, 0),
                None if above_home(path) => put_stat(at, 0x484f_4d45_0000_0000 | path.len() as u64, S_IFDIR | 0o555, 0, 0),
                None => match program_at(path) {
                    // (The number: the name's bytes folded, under a prefix of its own.)
                    Some(name) if crate::proc::program_exists(name) => put_stat(at, 0x5052_4f47_0000_0000 | name.bytes().fold(5381u64, |h, b| (h * 33 + b as u64) & 0xffff_ffff), S_IFREG | 0o555, 0, 0),
                    _ => Err(errno(e)),
                },
            };
        }
    };
    match r.entry {
        Entry::Folder(id) => put_stat(at, id.max(1), S_IFDIR | 0o755, 0, r.modified),
        // A program this one may start can be run, whatever the file's own mode says
        // (a principal that sees the node's own files sees the program's file here; a
        // shell and `access(X_OK)` must agree with what starting it will do).
        Entry::Node(id) if program_at(path).is_some_and(crate::proc::program_exists) => put_stat(at, id, file_mode(&r) | 0o111, r.size, r.modified),
        Entry::Node(id) => put_stat(at, id, file_mode(&r), r.size, r.modified),
    }
}

/// The (base, length) pairs of an `iovec` array.
pub(crate) fn iovecs(at: i64, count: i64) -> Result<Vec<(i64, i64)>, i64> {
    if !(0..=1024).contains(&count) {
        return Err(EINVAL);
    }
    // SAFETY: the C library's array of `count` iovecs.
    let raw = unsafe { bytes(at, count * 16)? };
    Ok(raw.chunks_exact(16).map(|c| (i64::from_le_bytes(c[..8].try_into().unwrap()), i64::from_le_bytes(c[8..].try_into().unwrap()))).collect())
}

pub fn call(f: &mut Files, n: i64, a: [i64; 6]) -> R {
    // (No lookup of an earlier call is taken for this one's.)
    LOOKED_UP.lock().take();
    // SAFETY (for every `cstr`, `bytes` and `bytes_mut` below): the arguments are the C
    // library's own strings and buffers for the call `n`.
    unsafe {
        match n {
            nr::OPEN => {
                let path = absolute(&f.cwd, cstr(a[0])?);
                f.open(&path, a[1], a[2])
            }
            nr::OPENAT => {
                let path = f.path_at(a[0], cstr(a[1])?)?;
                f.open(&path, a[2], a[3])
            }
            nr::CLOSE => f.close(a[0]),
            nr::READ => f.read(a[0], bytes_mut(a[1], a[2])?, None),
            nr::PREAD64 => f.read(a[0], bytes_mut(a[1], a[2])?, Some(u64::try_from(a[3]).map_err(|_| EINVAL)?)),
            nr::WRITE => f.write(a[0], bytes(a[1], a[2])?, None),
            nr::PWRITE64 => f.write(a[0], bytes(a[1], a[2])?, Some(u64::try_from(a[3]).map_err(|_| EINVAL)?)),
            // `sendfile(out, in, offset, count)`: from a file into a file, copied here in
            // pieces (there is nothing in the store that would move the bytes itself). Into
            // a socket or a pipe it is EINVAL, which tells the caller to read and write.
            nr::SENDFILE => {
                if !matches!(f.get(a[0])?.lock().kind, Kind::File { .. } | Kind::Null) || !matches!(f.get(a[1])?.lock().kind, Kind::File { .. } | Kind::App { .. }) {
                    return Err(EINVAL);
                }
                let mut at = if a[2] == 0 { None } else { Some(u64::from_le_bytes(bytes(a[2], 8)?.try_into().unwrap())) };
                let mut left = usize::try_from(a[3]).map_err(|_| EINVAL)?;
                let mut buf = alloc::vec![0u8; left.min(256 << 10)];
                let mut done = 0usize;
                while left != 0 {
                    let want = left.min(buf.len());
                    let n = f.read(a[1], &mut buf[..want], at)? as usize;
                    if n == 0 {
                        break;
                    }
                    let mut put = 0;
                    while put < n {
                        put += f.write(a[0], &buf[put..n], None)? as usize;
                    }
                    at = at.map(|o| o + n as u64);
                    done += n;
                    left -= n;
                }
                if let Some(o) = at {
                    bytes_mut(a[2], 8)?.copy_from_slice(&o.to_le_bytes());
                }
                Ok(done as i64)
            }
            // `copy_file_range`: between two store files, each at the offset given or at
            // its own position (which then moves).
            nr::COPY_FILE_RANGE => {
                if a[5] != 0 || !matches!(f.get(a[0])?.lock().kind, Kind::File { .. }) || !matches!(f.get(a[2])?.lock().kind, Kind::File { .. }) {
                    return Err(EINVAL);
                }
                let offset = |at: i64| -> Result<Option<u64>, i64> { if at == 0 { Ok(None) } else { Ok(Some(u64::from_le_bytes(bytes(at, 8)?.try_into().unwrap()))) } };
                let (mut from, mut to) = (offset(a[1])?, offset(a[3])?);
                let mut left = usize::try_from(a[4]).map_err(|_| EINVAL)?;
                let mut buf = alloc::vec![0u8; left.min(256 << 10)];
                let mut done = 0usize;
                while left != 0 {
                    let want = left.min(buf.len());
                    let n = f.read(a[0], &mut buf[..want], from)? as usize;
                    if n == 0 {
                        break;
                    }
                    let mut put = 0;
                    while put < n {
                        let w = f.write(a[2], &buf[put..n], to)? as usize;
                        put += w;
                        to = to.map(|o| o + w as u64);
                    }
                    from = from.map(|o| o + n as u64);
                    done += n;
                    left -= n;
                }
                for (at, o) in [(a[1], from), (a[3], to)] {
                    if let Some(o) = o {
                        bytes_mut(at, 8)?.copy_from_slice(&o.to_le_bytes());
                    }
                }
                Ok(done as i64)
            }
            nr::READV => {
                let mut total = 0;
                for (base, len) in iovecs(a[1], a[2])? {
                    let got = f.read(a[0], bytes_mut(base, len)?, None)?;
                    total += got;
                    if got < len {
                        break;
                    }
                }
                Ok(total)
            }
            nr::WRITEV => {
                // One write for the lot: a line built from several pieces reaches the
                // console whole.
                let mut all: Vec<u8> = Vec::new();
                for (base, len) in iovecs(a[1], a[2])? {
                    all.extend_from_slice(bytes(base, len)?);
                }
                f.write(a[0], &all, None)
            }
            nr::LSEEK => f.seek(a[0], a[1], a[2]),
            nr::FSTAT => f.fstat(a[0], a[1]),
            nr::STAT | nr::LSTAT => stat_path(&absolute(&f.cwd, cstr(a[0])?), a[1], n == nr::STAT),
            nr::NEWFSTATAT => {
                let path = cstr(a[1])?;
                if path.is_empty() {
                    if a[3] & AT_EMPTY_PATH == 0 {
                        return Err(ENOENT);
                    }
                    return f.fstat(a[0], a[2]);
                }
                stat_path(&f.path_at(a[0], path)?, a[2], a[3] & AT_SYMLINK_NOFOLLOW == 0)
            }
            nr::ACCESS => access(&absolute(&f.cwd, cstr(a[0])?), a[1]),
            nr::FACCESSAT => access(&f.path_at(a[0], cstr(a[1])?)?, a[2]),
            // `faccessat2`: with the effective ids (AT_EACCESS; they are the real ones here).
            // The link itself in place of what it points at (AT_SYMLINK_NOFOLLOW) is not done.
            nr::FACCESSAT2 if a[3] & !0x200 != 0 => Err(EINVAL),
            nr::FACCESSAT2 => access(&f.path_at(a[0], cstr(a[1])?)?, a[2]),
            nr::CHMOD => chmod_path(&absolute(&f.cwd, cstr(a[0])?), a[1]),
            nr::FCHMODAT => chmod_path(&f.path_at(a[0], cstr(a[1])?)?, a[2]),
            // `fchmodat2`: with flags. A link's own mode cannot be set (as on Linux).
            nr::FCHMODAT2 if a[3] & !AT_SYMLINK_NOFOLLOW != 0 => Err(EINVAL),
            nr::FCHMODAT2 => {
                let path = f.path_at(a[0], cstr(a[1])?)?;
                if a[3] & AT_SYMLINK_NOFOLLOW != 0 && matches!(resolve(&real(&path, false)?), Ok(r) if is_link(&r)) {
                    return Err(95);
                }
                chmod_path(&path, a[2])
            }
            nr::FCHMOD => match &f.get(a[0])?.lock().kind {
                Kind::File { id, .. } => set_mode(*id, a[1]),
                _ => Err(EPERM),
            },
            nr::CHOWN | nr::LCHOWN => chown(exists(&real(&absolute(&f.cwd, cstr(a[0])?), n == nr::CHOWN)?).is_ok(), a[1], a[2]),
            nr::FCHOWNAT => chown(exists(&real(&f.path_at(a[0], cstr(a[1])?)?, a[4] & AT_SYMLINK_NOFOLLOW == 0)?).is_ok(), a[2], a[3]),
            nr::FCHOWN => {
                f.get(a[0])?;
                chown(true, a[1], a[2])
            }
            nr::READLINK => readlink(&absolute(&f.cwd, cstr(a[0])?), a[1], a[2]),
            nr::READLINKAT => readlink(&f.path_at(a[0], cstr(a[1])?)?, a[2], a[3]),
            nr::SYMLINK => symlink(cstr(a[0])?, &absolute(&f.cwd, cstr(a[1])?)),
            nr::SYMLINKAT => symlink(cstr(a[0])?, &f.path_at(a[1], cstr(a[2])?)?),
            nr::INOTIFY_ADD_WATCH | nr::INOTIFY_RM_WATCH => {
                let instance = match &f.get(a[0])?.lock().kind {
                    Kind::Net(crate::net::Sock::Local(crate::local::Obj::Watch(i))) => i.clone(),
                    _ => return Err(EINVAL),
                };
                if n == nr::INOTIFY_RM_WATCH {
                    instance.remove(a[1] as i32)
                } else {
                    // (An empty path names nothing.)
                    let path = cstr(a[1])?;
                    if path.is_empty() { Err(ENOENT) } else { instance.add(&absolute(&f.cwd, path), a[2] as u32) }
                }
            }
            nr::GETDENTS64 => f.getdents(a[0], bytes_mut(a[1], a[2])?),
            nr::FSYNC | nr::FDATASYNC => match &f.get(a[0])?.lock().kind {
                Kind::File { handle, .. } => store().fsync(*handle).map(|_| 0).map_err(errno),
                // A folder of the store: every create, removal and rename in it so far is
                // durable when this returns (the store's durability is whole: `sync_all`).
                // A folder of the program's own archive is never written.
                Kind::Dir { path, .. } if crate::app::lookup(path).is_none() => sync_all(),
                Kind::Dir { .. } | Kind::Null => Ok(0),
                _ => Err(EINVAL),
            },
            nr::SYNC => sync_all(),
            nr::SYNCFS => {
                f.get(a[0])?;
                sync_all()
            }
            // posix_fadvise: advice about how a file will be read. Nothing here reads
            // ahead or keeps pages on such advice, and Linux too may ignore every kind:
            // a known kind for a file is accepted and changes nothing.
            nr::FADVISE64 => match &f.get(a[0])?.lock().kind {
                _ if !(0..=5).contains(&a[3]) || a[1] < 0 || a[2] < 0 => Err(EINVAL),
                Kind::Net(_) | Kind::Console => Err(ESPIPE),
                _ => Ok(0),
            },
            nr::FTRUNCATE => match &f.get(a[0])?.lock().kind {
                Kind::File { handle, id, .. } => {
                    written(*id);
                    store().truncate(*handle, u64::try_from(a[1]).map_err(|_| EINVAL)?).map(|_| 0).map_err(errno)
                }
                _ => Err(EINVAL),
            },
            // `posix_fallocate` (mode 0): the file is at least offset + length long
            // afterwards, the new part reading as zeros. The store keeps no space aside
            // for a file, so a later write can still find it full; the other modes
            // (holes, keeping the size) are not there (EOPNOTSUPP).
            nr::FALLOCATE => match &f.get(a[0])?.lock().kind {
                Kind::File { handle, id, .. } => {
                    let end = match (u64::try_from(a[2]), u64::try_from(a[3])) {
                        (Ok(at), Ok(len)) if len > 0 => at.checked_add(len).ok_or(EINVAL)?,
                        _ => return Err(EINVAL),
                    };
                    if a[1] != 0 {
                        return Err(95);
                    }
                    if size_of(*id)? < end {
                        written(*id);
                        store().truncate(*handle, end).map_err(errno)?;
                    }
                    Ok(0)
                }
                _ => Err(19),
            },
            nr::UTIMENSAT => {
                let set = time_given(a[2])?;
                // The file: the one `dirfd` is open on (`futimens`), or a path's.
                let id = if a[1] == 0 {
                    match &f.get(a[0])?.lock().kind {
                        Kind::File { id, .. } => Some(*id),
                        _ => None,
                    }
                } else {
                    let path = f.path_at(a[0], cstr(a[1])?)?;
                    // (A name below one of the device files: that is no folder.)
                    if ["/dev/null/", "/dev/urandom/", "/dev/random/", "/dev/tty/", "/dev/console/"].iter().any(|d| path.starts_with(d)) {
                        return Err(ENOTDIR);
                    }
                    let path = real(&path, a[3] & AT_SYMLINK_NOFOLLOW == 0)?;
                    match resolve(&path).map_err(errno)?.entry {
                        Entry::Node(id) => Some(id),
                        // A folder keeps no time a program can set.
                        Entry::Folder(_) => None,
                    }
                };
                match (id, set) {
                    (Some(id), Some(ms)) => set_mtime(id, ms).map(|_| 0),
                    // A folder (or what is no store file) keeps no time: a time for it
                    // is refused, not dropped.
                    (None, Some(_)) => Err(EPERM),
                    (_, None) => Ok(0),
                }
            }
            nr::STATFS => {
                let path = absolute(&f.cwd, cstr(a[0])?);
                if !path.starts_with("/dev/") {
                    resolve(&real(&path, true)?).map_err(errno)?;
                }
                put_statfs(a[1])
            }
            nr::FSTATFS => {
                f.get(a[0])?;
                put_statfs(a[1])
            }
            // A second name for a file (the store's aliases): never for a folder.
            nr::LINK | nr::LINKAT => {
                // (A link named as `from` is not followed: the new name is the link's.
                // `linkat` may ask for it to be followed; a descriptor in place of a name
                // (AT_EMPTY_PATH) is not done.)
                const AT_SYMLINK_FOLLOW: i64 = 0x400;
                let (from, to, follow) = if n == nr::LINK {
                    (absolute(&f.cwd, cstr(a[0])?), absolute(&f.cwd, cstr(a[1])?), false)
                } else if a[4] & !AT_SYMLINK_FOLLOW != 0 {
                    return Err(EINVAL);
                } else {
                    (f.path_at(a[0], cstr(a[1])?)?, f.path_at(a[2], cstr(a[3])?)?, a[4] != 0)
                };
                let (from, to) = (real(&from, follow)?, real(&to, false)?);
                match store().resolve(&from).map_err(errno)?.entry {
                    Entry::Node(id) => {
                        if store().resolve(&to).is_ok() {
                            return Err(EEXIST);
                        }
                        shm_folder(&to);
                        store().alias_set(id, &to, false).map(|_| 0).map_err(errno)
                    }
                    Entry::Folder(_) => Err(crate::EPERM),
                }
            }
            // `truncate(path, length)`: the file opened for writing, cut or grown, closed.
            nr::TRUNCATE => {
                let length = u64::try_from(a[1]).map_err(|_| EINVAL)?;
                match resolve(&real(&absolute(&f.cwd, cstr(a[0])?), true)?).map_err(errno)?.entry {
                    Entry::Folder(_) => Err(EISDIR),
                    Entry::Node(id) => {
                        let st = store();
                        let (handle, _) = st.open(id, s::OPEN_WRITE).map_err(errno)?;
                        written(id);
                        let r = st.truncate(handle, length).map(|_| 0).map_err(errno);
                        let _ = st.close(handle);
                        r
                    }
                }
            }
            // `fchdir(fd)`: the folder the descriptor is open on.
            nr::FCHDIR => {
                let path = match &f.get(a[0])?.lock().kind {
                    Kind::Dir { path, .. } => path.clone(),
                    _ => return Err(ENOTDIR),
                };
                f.chdir(&path).map(|_| 0)
            }
            nr::UNLINK => f.unlink(&absolute(&f.cwd, cstr(a[0])?), false),
            nr::RMDIR => f.unlink(&absolute(&f.cwd, cstr(a[0])?), true),
            nr::UNLINKAT => f.unlink(&f.path_at(a[0], cstr(a[1])?)?, a[2] & AT_REMOVEDIR != 0),
            nr::MKDIR => mkdir(&absolute(&f.cwd, cstr(a[0])?)),
            nr::MKDIRAT => mkdir(&f.path_at(a[0], cstr(a[1])?)?),
            // (A link is renamed itself, and replaced itself: neither name's last part is followed.)
            nr::RENAME => store().alias_move(&real(&absolute(&f.cwd, cstr(a[0])?), false)?, &real(&absolute(&f.cwd, cstr(a[1])?), false)?, true).map(|_| 0).map_err(errno),
            // renameat2's flags (no-replace, exchange) are not done: only the plain form.
            nr::RENAMEAT2 if a[4] != 0 => Err(EINVAL),
            nr::RENAMEAT | nr::RENAMEAT2 => {
                let (from, to) = (real(&f.path_at(a[0], cstr(a[1])?)?, false)?, real(&f.path_at(a[2], cstr(a[3])?)?, false)?);
                store().alias_move(&from, &to, true).map(|_| 0).map_err(errno)
            }
            nr::GETCWD => {
                let out = bytes_mut(a[0], a[1])?;
                if out.len() < f.cwd.len() + 1 {
                    return Err(ERANGE);
                }
                out[..f.cwd.len()].copy_from_slice(f.cwd.as_bytes());
                out[f.cwd.len()] = 0;
                Ok(f.cwd.len() as i64 + 1)
            }
            nr::CHDIR => f.chdir(cstr(a[0])?).map(|_| 0),
            nr::DUP => {
                let desc = f.get(a[0])?;
                f.install(desc, false, 0)
            }
            // (`dup2` of a descriptor onto itself only checks it; `dup3` refuses that.)
            nr::DUP2 if a[0] == a[1] => f.get(a[0]).map(|_| a[1]),
            nr::DUP3 if a[0] == a[1] || a[2] & !O_CLOEXEC != 0 => Err(EINVAL),
            nr::DUP2 | nr::DUP3 => {
                f.dup2(a[0], a[1])?;
                if n == nr::DUP3 && a[2] & O_CLOEXEC != 0 {
                    f.fds[a[1] as usize].as_mut().unwrap().1 = true;
                }
                Ok(a[1])
            }
            nr::IOCTL => {
                const TIOCGWINSZ: i64 = 0x5413;
                // FIONBIO: O_NONBLOCK on or off by an int, as F_SETFL does it (Rust's
                // std makes a descriptor non-blocking this way). FIOCLEX and FIONCLEX:
                // close-on-exec on and off.
                match a[1] {
                    0x5421 => {
                        let on = i32::from_le_bytes(bytes_mut(a[2], 4)?[..4].try_into().unwrap()) != 0;
                        let desc = f.get(a[0])?;
                        let mut d = desc.lock();
                        d.flags = (d.flags & !0x800) | if on { 0x800 } else { 0 };
                        return Ok(0);
                    }
                    0x5451 | 0x5450 => {
                        f.get(a[0])?;
                        f.fds[a[0] as usize].as_mut().unwrap().1 = a[1] == 0x5451;
                        return Ok(0);
                    }
                    _ => {}
                }
                let desc = f.get(a[0])?;
                let d = desc.lock();
                match (&d.kind, a[1]) {
                    // The console's text grid; it does not report another size.
                    // The terminal settings (`tcgetattr`, `tcsetattr`): TCGETS, TCSETS,
                    // TCSETSW, TCSETSF.
                    (Kind::Console, 0x5401) => crate::tty::get(a[2]),
                    (Kind::Console, 0x5402..=0x5404) => crate::tty::set(a[2], a[1] == 0x5404),
                    (Kind::Console, TIOCGWINSZ) => {
                        if a[2] == 0 {
                            return Err(EFAULT);
                        }
                        let out = bytes_mut(a[2], 8)?;
                        out[0..2].copy_from_slice(&25u16.to_le_bytes());
                        out[2..4].copy_from_slice(&80u16.to_le_bytes());
                        out[4..8].fill(0);
                        Ok(0)
                    }
                    _ => Err(ENOTTY),
                }
            }
            nr::FCNTL => {
                const F_DUPFD: i64 = 0;
                const F_GETFD: i64 = 1;
                const F_SETFD: i64 = 2;
                const F_GETFL: i64 = 3;
                const F_SETFL: i64 = 4;
                const F_DUPFD_CLOEXEC: i64 = 1030;
                let desc = f.get(a[0])?;
                match a[1] {
                    F_DUPFD | F_DUPFD_CLOEXEC => f.install(desc, a[1] == F_DUPFD_CLOEXEC, usize::try_from(a[2]).map_err(|_| EINVAL)?),
                    F_GETFD => Ok(f.fds[a[0] as usize].as_ref().is_some_and(|x| x.1) as i64),
                    F_SETFD => {
                        if let Some(x) = f.fds[a[0] as usize].as_mut() {
                            x.1 = a[2] & 1 != 0;
                        }
                        Ok(0)
                    }
                    F_GETFL => Ok(desc.lock().flags & (O_ACCMODE | O_APPEND | 0x800)),
                    F_SETFL => {
                        // O_APPEND and O_NONBLOCK (0x800) are what may change.
                        let mut d = desc.lock();
                        d.flags = (d.flags & !(O_APPEND | 0x800)) | (a[2] & (O_APPEND | 0x800));
                        Ok(0)
                    }
                    other => {
                        dprintln!("prism-posix: fcntl {other} is not implemented");
                        Err(EINVAL)
                    }
                }
            }
            _ => Err(ENOSYS),
        }
    }
}
