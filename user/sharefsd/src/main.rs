//! `sharefsd`: remote shares for Linux programs. A manifest mounts
//! `share://<server>/<share>[/<path>]`; linuxd asks this service to connect to the share
//! (SMB2/3 over `netd` TCP, as a named user, an anonymous or a guest session) and to open,
//! read, list and, where the share's record allows it, write files (`prism_abi::share`).
//!
//! One connection per (server, share), made on first use and remade after a transport
//! error (open handles on it are then gone: their next use fails with EIO). Every request
//! is answered within TIMEOUT_MS; for RETRY_MS after a failure the share's requests fail
//! at once, so a stalled or unreachable server costs a program one wait, not one per call. Directory
//! listings are cached for a second so a walk does not round-trip per entry.
//!
//! Who asks is the badge on the capability a request comes through (procd mints one per
//! program, badged with its principal; linuxd one per Linux program's owner). A tree id is
//! a view of a share for one badge, and an open handle belongs to the badge that opened
//! it: another badge naming either gets EBADF. Connections to a server are shared.
//!
//! Declared shares (`share define`, a manifest's `[[component.share]]`): procd, having
//! checked the policy (`use share:<name>`) and the record, tells this service which
//! records a badge may use (`share::GRANT`); the program then connects to `@<name>` and
//! sees only the record's folders, writing only when the record and its manifest both
//! say `rw`. A legacy connection by `server/share` (a `share://` mount) keeps the old rule
//! (writes only under LEGACY_WRITABLE) while the node allows legacy mounts
//! (`shares-legacy`), and is refused otherwise.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, net, share, slots};
use prism_rt::{cap, dprintln, ipc, mem, sys};
use prism_smb::{Credentials, DirEntry, Error as Smb, FileId, Session, access, status};

mod zfs;

prism_rt::entry!(main);

const SHARE_EP: CapSlot = slots::ARG0;
const NET: CapSlot = slots::ARG1;
const BIT_TCP: u64 = 1;
const BIT_TIMEOUT: u64 = 2;
/// One request's whole budget, however many exchanges it takes (a reconnect is five): a
/// program gets an answer or an error within this, never a hang on a stalled server.
const TIMEOUT_MS: u64 = 20_000;
/// After a share's connection fails, requests fail at once (with the same errno) for this
/// long instead of each waiting out another TIMEOUT_MS; the next one after it tries again.
const RETRY_MS: u64 = 3_000;
/// How long a hypervisor's word to take a ZFS pool over is kept for that pool's mount.
const TAKEOVER_KEPT_MS: u64 = 30 * 60_000;
/// After the server refuses this node (no or wrong credentials), for this long: retrying
/// sooner cannot change it (the host's credentials come once, at boot).
const REFUSED_RETRY_MS: u64 = 30_000;
/// The receive frame: one SMB READ reply of READ_CHUNK plus headers.
const READ_CHUNK: usize = 1 << 20;
const RECV_FRAME_PAGES: u64 = (READ_CHUNK as u64 >> 12) + 4;
const LISTING_FRESH_MS: u64 = 1000;
/// statfs answers from the last QUERY_INFO of the tree for this long (Frigate asks every
/// few seconds; the volume's free space does not need to be fresher).
const STATFS_FRESH_MS: u64 = 2000;
/// netd's send and receive buffers for a share connection: a 1 MiB WRITE or READ reply
/// fits in flight, instead of waiting on 8 KiB (the default send buffer) at a time.
const SOCKET_KIB: u64 = 1024;

// Linux errno values.
const EIO: u64 = 5;
const ENOENT: u64 = 2;
const EACCES: u64 = 13;
const EEXIST: u64 = 17;
const ENOTDIR: u64 = 20;
const EISDIR: u64 = 21;
const EINVAL: u64 = 22;
const EBUSY: u64 = 16;
const EROFS: u64 = 30;
const ENOTEMPTY: u64 = 39;
const EBADF: u64 = 9;
const ETIMEDOUT: u64 = 110;
const ECONNRESET: u64 = 104;
const EHOSTUNREACH: u64 = 113;
const ENXIO: u64 = 6;
const EREMOTEIO: u64 = 121;
/// The server will not open this name as a file: a socket, a device or a symbolic link it
/// presents as a reparse point (Samba answers IO_REPARSE_TAG_NOT_HANDLED, or
/// STOPPED_ON_SYMLINK).
const STATUS_IO_REPARSE_TAG_NOT_HANDLED: u32 = 0xC000_0279;
const STATUS_STOPPED_ON_SYMLINK: u32 = 0x8000_002D;

type R<T> = core::result::Result<T, u64>;

/// When the request being served must be answered by (set per IPC request in `main`).
static REQUEST_DEADLINE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);

fn deadline() -> u64 {
    (sys::uptime_ms() + TIMEOUT_MS).min(REQUEST_DEADLINE.load(core::sync::atomic::Ordering::Relaxed))
}

// --- what the service did, every 30 s on the console ---------------------------------------------

/// SMB exchanges (request out, reply in) and the time spent in them, since the last summary.
static EXCHANGES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static EXCHANGE_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Per request label: count, bytes (READ/WRITE and their frame forms), time, longest.
struct Stats {
    since_us: u64,
    busy_us: u64,
    by_label: [(u64, u64, u64, u64); 20],
}

impl Stats {
    fn new() -> Stats {
        Stats { since_us: sys::uptime_us(), busy_us: 0, by_label: [(0, 0, 0, 0); 20] }
    }

    fn add(&mut self, label: u64, bytes: u64, us: u64) {
        self.busy_us += us;
        if let Some(e) = self.by_label.get_mut(label as usize) {
            e.0 += 1;
            e.1 += bytes;
            e.2 += us;
            e.3 = e.3.max(us);
        }
        let span = sys::uptime_us() - self.since_us;
        if span < 30_000_000 {
            return;
        }
        // Reads and writes queue behind each other here (one thread, one connection per
        // share): busy near 100% while playback is slow says they wait for each other; a
        // long exchange time with the service mostly idle says the server is slow.
        let names = ["", "connect", "stat", "open", "close", "read", "read-frame", "write", "write-frame", "readdir", "truncate", "unlink", "mkdir", "rename", "fstat", "flush", "credentials", "statfs", "", ""];
        let exchanges = EXCHANGES.swap(0, core::sync::atomic::Ordering::Relaxed);
        let exchange_us = EXCHANGE_US.swap(0, core::sync::atomic::Ordering::Relaxed);
        let mut line = alloc::format!(
            "sharefsd: in {} s: busy {}%; {} SMB exchanges, {} ms avg on the wire;",
            span / 1_000_000,
            self.busy_us * 100 / span.max(1),
            exchanges,
            exchange_us / exchanges.max(1) / 1000
        );
        for (i, e) in self.by_label.iter().enumerate().filter(|(_, e)| e.0 > 0) {
            line.push_str(&alloc::format!(" {} {} ({} KiB) {} ms avg {} ms max;", names[i], e.0, e.1 >> 10, e.2 / e.0 / 1000, e.3 / 1000));
        }
        dprintln!("{line}");
        *self = Stats::new();
    }
}

// --- transport over netd -----------------------------------------------------------------------

struct Conn {
    h: u64,
    ntf: CapSlot,
    frame: CapSlot,
    frame_va: u64,
    /// Requests larger than a message go to netd through this frame (TCP_SEND_FRAME).
    send_frame: CapSlot,
    send_va: u64,
    /// What netd is sent of the two frames: one copy each for the connection's life. IPC
    /// gives the receiver a copy and leaves the sender's, so a copy made per call and never
    /// deleted took one slot of this service's 65536 per TCP_RECV_FRAME and TCP_SEND_FRAME:
    /// with five cameras recording to a share the table was full after about 27 minutes
    /// (VM 136, 2026-11-15 19:09 UTC). From then every copy failed, every request answered
    /// EIO, and so did every reconnect (it copies too): the share was gone until a reboot.
    frame_for_netd: CapSlot,
    send_for_netd: CapSlot,
    session: Session,
}

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = ipc::Message::new(net::TCP_CLOSE).word(self.h).call(NET);
        let _ = mem::unmap_from(0, self.frame_va, RECV_FRAME_PAGES);
        let _ = cap::delete(self.frame);
        let _ = mem::unmap_from(0, self.send_va, RECV_FRAME_PAGES);
        let _ = cap::delete(self.send_frame);
        let _ = cap::delete(self.frame_for_netd);
        let _ = cap::delete(self.send_for_netd);
        let _ = cap::delete(self.ntf);
    }
}

fn net_call(m: ipc::Message) -> R<ipc::Reply> {
    m.call(NET).map_err(|_| EIO)
}

impl Conn {
    fn connect(ip: u32, port: u16) -> R<Conn> {
        let r = net_call(ipc::Message::new(net::TCP_CONNECT).word(ip as u64).word(port as u64).word(SOCKET_KIB).word(SOCKET_KIB))?;
        if r.label() != 0 {
            return Err(EHOSTUNREACH);
        }
        let h = r.word(0);
        let close = |e: u64| {
            let _ = net_call(ipc::Message::new(net::TCP_CLOSE).word(h));
            e
        };
        let ntf = ipc::notification_create().map_err(|_| close(EIO))?;
        let Ok(for_netd) = cap::copy(0, ntf, 0, Rights::SEND) else {
            let _ = cap::delete(ntf);
            return Err(close(EIO));
        };
        // netd keeps a copy of its own; this one is done with once sent.
        let r = net_call(ipc::Message::new(net::TCP_SUBSCRIBE).word(h).word(BIT_TCP).cap(for_netd));
        let _ = cap::delete(for_netd);
        if !matches!(&r, Ok(r) if r.label() == 0) {
            let _ = cap::delete(ntf);
            return Err(close(EIO));
        }
        let Ok((frame, frame_va)) = mem::alloc_mapped(RECV_FRAME_PAGES) else {
            let _ = cap::delete(ntf);
            return Err(close(EIO));
        };
        let (send_frame, send_va) = match mem::alloc_mapped(RECV_FRAME_PAGES) {
            Ok(f) => f,
            Err(_) => {
                let _ = mem::unmap_from(0, frame_va, RECV_FRAME_PAGES);
                let _ = cap::delete(frame);
                let _ = cap::delete(ntf);
                return Err(close(EIO));
            }
        };
        let copies = (cap::copy(0, frame, 0, Rights::RW | Rights::MAP), cap::copy(0, send_frame, 0, Rights::READ | Rights::MAP));
        let (Ok(frame_for_netd), Ok(send_for_netd)) = copies else {
            if let Ok(c) = copies.0 {
                let _ = cap::delete(c);
            }
            if let Ok(c) = copies.1 {
                let _ = cap::delete(c);
            }
            let _ = mem::unmap_from(0, frame_va, RECV_FRAME_PAGES);
            let _ = cap::delete(frame);
            let _ = mem::unmap_from(0, send_va, RECV_FRAME_PAGES);
            let _ = cap::delete(send_frame);
            let _ = cap::delete(ntf);
            return Err(close(EIO));
        };
        // The client GUID only has to differ between connections of this node.
        let mut guid = [0u8; 16];
        guid[..8].copy_from_slice(&sys::uptime_us().to_le_bytes());
        guid[8..].copy_from_slice(&(ip as u64 ^ 0x5052_4953_4D4F_5331).to_le_bytes());
        Ok(Conn { h, ntf, frame, frame_va, send_frame, send_va, frame_for_netd, send_for_netd, session: Session::new(guid) })
    }

    fn wait(&self, deadline: u64) -> R<()> {
        let now = sys::uptime_ms();
        if now >= deadline {
            return Err(ETIMEDOUT);
        }
        let _ = ipc::timer_set(self.ntf, deadline - now, BIT_TIMEOUT);
        let _ = ipc::wait(self.ntf);
        Ok(())
    }

    fn send_all(&self, data: &[u8]) -> R<()> {
        let deadline = deadline();
        let mut sent = 0;
        // Small requests travel inline; large ones (WRITE) through the send frame, a frame
        // load per call instead of a message (under a KiB) per call.
        let frame_bytes = RECV_FRAME_PAGES as usize * 4096;
        let mut staged = 0..0;
        while sent < data.len() {
            if data.len() > net::MAX_BYTES {
                if !staged.contains(&sent) {
                    let end = (sent + frame_bytes).min(data.len());
                    // SAFETY: the send frame is mapped read-write at send_va, frame_bytes long.
                    let frame = unsafe { core::slice::from_raw_parts_mut(self.send_va as *mut u8, frame_bytes) };
                    frame[..end - sent].copy_from_slice(&data[sent..end]);
                    staged = sent..end;
                }
                let r = net_call(ipc::Message::new(net::TCP_SEND_FRAME).word(self.h).word((staged.end - sent) as u64).word((sent - staged.start) as u64).cap(self.send_for_netd))?;
                if r.label() != 0 {
                    return Err(ECONNRESET);
                }
                let n = r.word(0) as usize;
                if n == 0 {
                    self.wait(deadline)?;
                }
                sent += n;
                continue;
            }
            let chunk = &data[sent..(sent + net::MAX_BYTES).min(data.len())];
            let r = net_call(ipc::Message::new(net::TCP_SEND).word(self.h).bytes(chunk))?;
            if r.label() != 0 {
                return Err(ECONNRESET);
            }
            let n = r.word(0) as usize;
            if n == 0 {
                self.wait(deadline)?;
            }
            sent += n;
        }
        Ok(())
    }

    /// Exactly `need` bytes into `out`, through the receive frame.
    fn recv_exact(&self, out: &mut Vec<u8>, need: usize) -> R<()> {
        let deadline = deadline();
        let start = out.len();
        while out.len() < start + need {
            let want = (start + need - out.len()).min(RECV_FRAME_PAGES as usize * 4096);
            let r = net_call(ipc::Message::new(net::TCP_RECV_FRAME).word(self.h).word(want as u64).word(0).cap(self.frame_for_netd))?;
            if r.label() != 0 {
                return Err(ECONNRESET);
            }
            let (state, n) = (r.word(0), r.word(1) as usize);
            if n > 0 {
                // SAFETY: netd wrote n bytes at the start of the mapped receive frame.
                let data = unsafe { core::slice::from_raw_parts(self.frame_va as *const u8, n) };
                out.extend_from_slice(data);
                continue;
            }
            if state == net::TCP_FINISHED {
                return Err(ECONNRESET);
            }
            self.wait(deadline)?;
        }
        Ok(())
    }

    /// Send one request and read one reply message (without its transport header).
    fn exchange(&self, request: &[u8]) -> R<Vec<u8>> {
        let t = sys::uptime_us();
        let r = self.send_all(request).and_then(|_| self.recv_message());
        EXCHANGES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        EXCHANGE_US.fetch_add(sys::uptime_us() - t, core::sync::atomic::Ordering::Relaxed);
        r
    }

    fn recv_message(&self) -> R<Vec<u8>> {
        let mut head = Vec::with_capacity(4);
        self.recv_exact(&mut head, 4)?;
        let len = prism_smb::frame_len(&head).ok_or(ECONNRESET)?;
        let mut body = Vec::with_capacity(len);
        self.recv_exact(&mut body, len)?;
        Ok(body)
    }

    /// One SMB2 exchange: `request` as the session built it, `on` decoding the reply
    /// (called again for the reply that follows an interim STATUS_PENDING).
    fn smb<T>(&mut self, request: Result<Vec<u8>, Smb>, mut on: impl FnMut(&mut Session, &[u8]) -> Result<T, Smb>) -> R<T> {
        let request = request.map_err(|e| {
            // A request that could not be made (too large for the credits held, say) is
            // said: it used to come back as a bare EINVAL nobody could place.
            dprintln!("sharefsd: request not made: {e:?} ({} credit(s) held)", self.session.credits());
            errno_of(e)
        })?;
        let mut reply = self.exchange(&request)?;
        loop {
            match on(&mut self.session, &reply) {
                Err(Smb::Status(status::PENDING)) => reply = self.recv_message()?,
                Err(e) => {
                    if let Smb::Status(s) = e {
                        // Refusals at login and tree connect are reported once by `conn`.
                        if !matches!(s, status::NO_SUCH_FILE | status::OBJECT_NAME_NOT_FOUND | status::OBJECT_PATH_NOT_FOUND | status::OBJECT_NAME_COLLISION | status::NO_MORE_FILES | status::END_OF_FILE | status::ACCESS_DENIED | status::LOGON_FAILURE) {
                            dprintln!("sharefsd: NT status {s:#010x}");
                        }
                    } else {
                        dprintln!("sharefsd: {e:?}");
                    }
                    return Err(errno_of(e));
                }
                Ok(v) => return Ok(v),
            }
        }
    }

    fn setup(&mut self, server: &str, share_name: &str, creds: &Credentials) -> R<()> {
        let req = self.session.negotiate_request();
        self.smb(req, |s, r| s.on_negotiate(r).map(|_| ()))?;
        let req = self.session.session_setup_request();
        let mut client_challenge = [0u8; 8];
        client_challenge.copy_from_slice(&sys::uptime_us().rotate_left(17).to_le_bytes());
        let time = prism_smb::unix_to_filetime((sys::wall_ms() / 1000) as i64, 0);
        let auth = self.smb(req, |s, r| s.session_setup_finish(r, creds, client_challenge, time))?;
        self.smb(Ok(auth), |s, r| s.on_session_setup(r))?;
        let req = self.session.tree_connect_request(server, share_name);
        // A refusal is reported once per share by `Service::conn`.
        let (kind, _) = self.smb(req, |s, r| s.on_tree_connect(r))?;
        if kind != 1 {
            return Err(ENOTDIR);
        }
        Ok(())
    }
}

fn errno_of(e: Smb) -> u64 {
    match e {
        Smb::Status(s) => match s {
            status::NO_SUCH_FILE | status::OBJECT_NAME_NOT_FOUND | status::OBJECT_PATH_NOT_FOUND | status::BAD_NETWORK_NAME => ENOENT,
            status::ACCESS_DENIED | status::LOGON_FAILURE => EACCES,
            status::OBJECT_NAME_COLLISION => EEXIST,
            status::NOT_A_DIRECTORY => ENOTDIR,
            status::FILE_IS_A_DIRECTORY => EISDIR,
            status::DIRECTORY_NOT_EMPTY => ENOTEMPTY,
            status::SHARING_VIOLATION => EBUSY,
            status::INVALID_PARAMETER => EINVAL,
            status::USER_SESSION_DELETED | status::NETWORK_NAME_DELETED => ECONNRESET,
            STATUS_IO_REPARSE_TAG_NOT_HANDLED | STATUS_STOPPED_ON_SYMLINK => ENXIO,
            // The server answered: the connection is fine, this request was refused. Not
            // EIO, which `fatal` takes for a broken transport (a socket file in a folder
            // being copied ended the connection, and every file after it failed: VM 137's
            // copy of the skydrive share, 2026-11-21).
            _ => EREMOTEIO,
        },
        Smb::TooLarge => EINVAL,
        _ => EIO,
    }
}

/// Transport errors end the connection; the next request makes a new one.
fn fatal(e: u64) -> bool {
    matches!(e, EIO | ETIMEDOUT | ECONNRESET | EHOSTUNREACH)
}

// --- shares and open files --------------------------------------------------------------------

struct Tree {
    ip: u32,
    port: u16,
    /// As the mount names it (`host` or `host:port`); the UNC path carries the host only.
    server: String,
    share: String,
    creds: Credentials,
    conn: Option<Conn>,
    /// The connection the open handles below belong to (bumped on every reconnect).
    generation: u64,
    /// The last volume size: (when, total, free to this user, free).
    fs: Option<(u64, [u64; 3])>,
    /// Requests fail with `down.1` until uptime `down.0` (the server just failed: RETRY_MS).
    down: (u64, u64),
    /// The server's refusal was logged (once per share, not per call).
    refusal_logged: bool,
}

/// A share as one badge sees it: the id CONNECT returns (its index here).
struct View {
    badge: u64,
    tree: usize,
    /// A declared share's folders (share-relative) and whether it may write; None: a
    /// legacy connection by `server/share`.
    scope: Option<(Vec<String>, bool)>,
}

/// What procd granted a badge (`share::GRANT`): a declared share record.
struct Grant {
    badge: u64,
    name: String,
    /// `server[:port]/share`.
    target: String,
    folders: Vec<String>,
    rw: bool,
    /// The host credential line to use (its first field), or empty: the record's name,
    /// then `server/share`.
    credential: String,
    /// The component's mounts inside this share: (label, path), for MOUNT.
    mounts: Vec<(String, String)>,
}

/// Legacy `share://` connections may write only under these top-level folders (the
/// scratch folder of the tests and Frigate's, as before declared shares); declared shares
/// say their own.
const LEGACY_WRITABLE: &[&str] = &["prismos-scratch", "prismos-frigate"];

struct Open {
    /// Who opened it: only that badge may use or close it.
    badge: u64,
    tree: usize,
    generation: u64,
    id: FileId,
    path: String,
    dir: bool,
    /// STAT's words for this file, kept current by this client's writes (FSTAT answers
    /// from here instead of opening the file again: two round trips).
    attrs: [u64; 4],
    /// Read-ahead: bytes of the file from `ahead_off`, fetched by a sequential reader's
    /// small reads in one larger SMB READ. Dropped when this client writes the file.
    ahead_off: u64,
    ahead: Vec<u8>,
    /// Where the file ended at the last short read (later reads at or past it are empty).
    eof: Option<u64>,
    /// Where the last read ended, and the read-ahead window for the next sequential one.
    last_end: u64,
    window: usize,
}

/// The first read-ahead window of a sequential reader; it doubles up to READ_CHUNK.
const AHEAD_MIN: usize = 64 << 10;

struct Listing {
    at_ms: u64,
    entries: Vec<DirEntry>,
}

struct Service {
    trees: Vec<Tree>,
    views: Vec<View>,
    grants: Vec<Grant>,
    /// Legacy `server/share` connections are allowed (the node's `shares-legacy`).
    legacy: bool,
    opens: Vec<Option<Open>>,
    listings: BTreeMap<(usize, String), Listing>,
    /// The host's share credentials (server, share, login), from init once.
    credentials: Vec<(String, String, Credentials)>,
    credentials_set: bool,
    /// ZFS datasets mounted from this machine's own disks (zfs.rs), and what is open on them.
    zfs: Vec<zfs::Mount>,
    zopens: Vec<Option<zfs::ZOpen>>,
    /// This node's name, as procd said it with a grant (empty until then): the name ZFS
    /// pools are held in.
    node: String,
    /// Pools that may be taken from a host that left them in use, each at its next
    /// mount and not later than `Seen::until_ms`: a hypervisor's word at start, from init
    /// (`share::TAKEOVER` with `TAKEOVER_AT_MOUNT`). Never written anywhere.
    takeover: Vec<zfs::Seen>,
}

/// `server/share user password` lines (`user` may be `DOMAIN\user`; the password is the
/// rest of the line, so it may hold spaces). Malformed lines are skipped.
fn parse_credentials(text: &str) -> Vec<(String, String, Credentials)> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut f = line.splitn(3, ' ');
        let (Some(target), Some(login), password) = (f.next(), f.next(), f.next().unwrap_or("")) else { continue };
        // `server/share user password`, or `<name> user password` for the declared share
        // records that name that credential (or are called that).
        let (server, share_name) = target.trim_matches('/').split_once('/').unwrap_or((target, ""));
        let (domain, user) = login.split_once('\\').unwrap_or(("", login));
        out.push((String::from(server), String::from(share_name.trim_matches('/')), Credentials {
            user: String::from(user), domain: String::from(domain), password: String::from(password.trim()), workstation: String::from("prismos"),
        }));
    }
    out
}

fn parse_ipv4(s: &str) -> Option<u32> {
    let mut parts = s.split('.');
    let mut ip = 0u32;
    for _ in 0..4 {
        ip = (ip << 8) | parts.next()?.parse::<u8>().ok()? as u32;
    }
    parts.next().is_none().then_some(ip)
}

/// A share-relative path, cleaned: no leading or trailing separators, no `.` or `..`.
fn clean(path: &str) -> R<String> {
    let mut parts: Vec<&str> = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop().ok_or(EINVAL)?;
            }
            x => parts.push(x),
        }
    }
    Ok(parts.join("/"))
}

/// `path` is `dir` or lies under it (share-relative, cleaned).
fn under(path: &str, dir: &str) -> bool {
    path == dir || path.starts_with(dir) && path.as_bytes().get(dir.len()) == Some(&b'/')
}

impl Service {
    /// The connection of `tree`, made (or remade) as needed.
    fn conn(&mut self, tree: usize) -> R<&mut Conn> {
        let t = self.trees.get_mut(tree).ok_or(EBADF)?;
        if t.conn.is_none() && sys::uptime_ms() < t.down.0 {
            return Err(t.down.1);
        }
        if t.conn.is_none() {
            // The given credentials first; without any, anonymous and then a user name the
            // server does not know (its guest mapping), as Windows clients end up doing.
            let attempts: Vec<Credentials> = if t.creds.user.is_empty() {
                alloc::vec![Credentials { workstation: String::from("prismos"), ..Default::default() }, Credentials { user: String::from("prismos"), workstation: String::from("prismos"), ..Default::default() }]
            } else {
                alloc::vec![t.creds.clone()]
            };
            let mut last = EIO;
            for creds in &attempts {
                let mut c = match Conn::connect(t.ip, t.port) {
                    Ok(c) => c,
                    Err(e) => {
                        dprintln!("sharefsd: {}: cannot connect to port {}: errno {e}", t.server, t.port);
                        t.down = (sys::uptime_ms() + RETRY_MS, e);
                        return Err(e);
                    }
                };
                let host = t.server.split(':').next().unwrap_or(&t.server);
                match c.setup(host, &t.share, creds) {
                    Ok(()) => {
                        t.refusal_logged = false;
                        dprintln!("sharefsd: connected to \\\\{}\\{} (SMB {:x}, {}{})", t.server, t.share, c.session.negotiated.dialect,
                            if c.session.session_flags & 1 != 0 { "guest" } else if c.session.session_flags & 2 != 0 { "anonymous" } else { "user" },
                            if creds.user.is_empty() { String::new() } else { alloc::format!(" {}", creds.user) });
                        t.conn = Some(c);
                        t.generation += 1;
                        break;
                    }
                    Err(e) => {
                        last = e;
                    }
                }
            }
            if t.conn.is_none() {
                if fatal(last) {
                    t.down = (sys::uptime_ms() + RETRY_MS, last);
                } else if last == EACCES {
                    // Refused (login or tree connect): say why once, then answer EACCES at
                    // once for a while; retrying sooner cannot change it.
                    t.down = (sys::uptime_ms() + REFUSED_RETRY_MS, EACCES);
                    if !t.refusal_logged {
                        t.refusal_logged = true;
                        if t.creds.user.is_empty() {
                            dprintln!("sharefsd: \\\\{}\\{} refuses this node: no credentials from the host for this share (fw_cfg opt/prism/share-credentials, a `{}/{} user password` line); its mounts answer EACCES", t.server, t.share, t.server, t.share);
                        } else {
                            dprintln!("sharefsd: \\\\{}\\{} refuses user {} (wrong password, or not in the share's valid users); its mounts answer EACCES", t.server, t.share, t.creds.user);
                        }
                    }
                }
                return Err(last);
            }
        }
        Ok(t.conn.as_mut().unwrap())
    }

    /// Run `f` on the tree's connection; a transport error drops the connection.
    fn with<T>(&mut self, tree: usize, f: impl FnOnce(&mut Conn) -> R<T>) -> R<T> {
        let r = f(self.conn(tree)?);
        if let Err(e) = &r
            && fatal(*e)
        {
            dprintln!("sharefsd: tree {tree}: connection lost (errno {e})");
            self.trees[tree].conn = None;
            self.trees[tree].down = (sys::uptime_ms() + RETRY_MS, *e);
        }
        r
    }

    /// An admin's word that the host which left a pool in use is gone (`share::TAKEOVER`,
    /// now): not a pool this machine writes, not one with files open through this
    /// service; then `zfs::take_over`'s checks. Its mounts here (read-only: the pool was
    /// another host's) are opened again, the first that was asked for writable as such.
    fn take_over(&mut self, seen: &zfs::Seen) -> Result<String, String> {
        if self.zfs.iter().any(|m| m.guid == seen.guid && m.writable()) {
            return Err(alloc::format!("pool {:#x} is not taken over: it is mounted for writing here, it is this machine's", seen.guid));
        }
        if self.zopens.iter().flatten().any(|o| self.zfs.get(o.mount).is_some_and(|m| m.guid == seen.guid)) {
            return Err(alloc::format!("pool {:#x} is not taken over: files of it are open here; stop the programs that use its share and ask again", seen.guid));
        }
        let name = zfs::take_over(seen, &self.node)?;
        let mut writer_given = false;
        for at in 0..self.zfs.len() {
            if self.zfs[at].guid != seen.guid {
                continue;
            }
            let (target, want) = (self.zfs[at].target.clone(), self.zfs[at].asked_rw && !writer_given);
            match zfs::Mount::open(&target, want, &self.node, &mut Vec::new()) {
                Ok(m) => {
                    writer_given |= m.writable();
                    core::mem::replace(&mut self.zfs[at], m).close();
                }
                Err(e) => dprintln!("sharefsd: zfs: {target}: could not be mounted again after the takeover (error {e}): it stays as it was until the next start"),
            }
        }
        Ok(alloc::format!("pool {name:?} ({:#x}) is taken over from host {:?}: it is this machine's", seen.guid, seen.host))
    }

    /// `[user[:password]@]server[:port]/share`, for `badge`: the id of its view.
    fn connect(&mut self, spec: &str, badge: u64) -> R<u64> {
        let (tree, scope) = match spec.strip_prefix('@') {
            // A declared share: only one procd granted this badge.
            Some(name) => {
                let g = self.grants.iter().find(|g| g.badge == badge && g.name == name).ok_or(EACCES)?;
                let (target, credential, scope) = (g.target.clone(), if g.credential.is_empty() { g.name.clone() } else { g.credential.clone() }, (g.folders.clone(), g.rw));
                if target.starts_with("zfs/") {
                    // A dataset of a pool on this machine's disks: writable when the share
                    // is declared so and the mount came out writable (zfs.rs says when).
                    let at = match self.zfs.iter().position(|m| m.target == target) {
                        Some(at) => at,
                        None => {
                            // One pool is written through one mount. Its other datasets
                            // can be mounted beside it for reading: nothing a writer does
                            // to one dataset frees a block of another.
                            let pool = target.split(':').next().unwrap_or("");
                            if scope.1 && self.zfs.iter().any(|m| m.writable() && m.target.split(':').next() == Some(pool)) {
                                dprintln!("sharefsd: zfs: {target}: another dataset of its pool is mounted writable; one writable dataset per pool for now");
                                return Err(EBUSY);
                            }
                            self.zfs.push(zfs::Mount::open(&target, scope.1, &self.node, &mut self.takeover)?);
                            self.zfs.len() - 1
                        }
                    };
                    (zfs::TREE | at, Some((scope.0, scope.1 && self.zfs[at].writable())))
                } else {
                    (self.connect_tree_as(&target, Some(&credential))?, Some(scope))
                }
            }
            None if !self.legacy => {
                dprintln!("sharefsd: legacy share {spec} refused (shares-legacy is off: declare the share, `share define`)");
                return Err(EACCES);
            }
            None => (self.connect_tree(spec)?, None),
        };
        if let Some(i) = self.views.iter().position(|v| v.badge == badge && v.tree == tree && v.scope == scope) {
            return Ok(i as u64);
        }
        self.views.push(View { badge, tree, scope });
        Ok(self.views.len() as u64 - 1)
    }

    /// May the view's badge reach `path` (and change it, `write`)? A declared share: only
    /// inside its folders (EACCES), writes only when granted rw (EROFS). Legacy: reads
    /// anywhere, writes under LEGACY_WRITABLE.
    fn allowed(&self, id: u64, path: &str, write: bool) -> R<()> {
        let v = self.views.get(id as usize).ok_or(EBADF)?;
        match &v.scope {
            Some((folders, rw)) => {
                if !folders.iter().any(|f| under(path, f)) {
                    return Err(EACCES);
                }
                if write && !rw {
                    return Err(EROFS);
                }
                Ok(())
            }
            None if write && !LEGACY_WRITABLE.iter().any(|d| under(path, d)) => Err(EROFS),
            None => Ok(()),
        }
    }

    /// procd's grant: `badge` may use the declared share `name` (replacing an earlier one).
    fn grant(&mut self, badge: u64, rw: bool, text: &str) -> R<()> {
        let mut f = text.split('\0');
        let (name, target, folders, credential, mounts, node) = (f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or(""));
        // (This service is started before the node has its name: procd says it here.)
        if !node.is_empty() && node.len() <= 32 && node.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') {
            self.node = String::from(node);
        }
        if name.is_empty() || !target.contains('/') {
            return Err(EINVAL);
        }
        let folders: Vec<String> = folders.split(',').filter(|d| !d.is_empty()).map(|d| clean(d)).collect::<R<_>>()?;
        if folders.is_empty() || folders.iter().any(|d| d.is_empty()) {
            return Err(EINVAL);
        }
        let mut labelled = Vec::new();
        for m in mounts.split(';').filter(|m| !m.is_empty()) {
            let (label, path) = m.split_once('=').ok_or(EINVAL)?;
            let path = clean(path)?;
            if label.is_empty() || !folders.iter().any(|d| under(&path, d)) {
                return Err(EINVAL);
            }
            labelled.push((String::from(label), path));
        }
        self.grants.retain(|g| !(g.badge == badge && g.name == name));
        // Views already made for the old grant keep it until the program reconnects.
        self.grants.push(Grant { badge, name: String::from(name), target: String::from(target), folders, rw, credential: String::from(credential), mounts: labelled });
        Ok(())
    }

    /// A native program's mount by label: its record's view and the path in it.
    fn mount(&mut self, label: &str, badge: u64) -> R<(u64, String)> {
        let (name, path) = self
            .grants
            .iter()
            .filter(|g| g.badge == badge)
            .find_map(|g| g.mounts.iter().find(|(l, _)| l == label).map(|(_, p)| (g.name.clone(), p.clone())))
            .ok_or(ENOENT)?;
        let id = self.connect(&alloc::format!("@{name}"), badge)?;
        Ok((id, path))
    }

    fn connect_tree(&mut self, spec: &str) -> R<usize> {
        self.connect_tree_as(spec, None)
    }

    /// The tree a view names, when it is `badge`'s.
    fn view(&self, id: u64, badge: u64) -> R<usize> {
        match self.views.get(id as usize) {
            Some(v) if v.badge == badge => Ok(v.tree),
            _ => Err(EBADF),
        }
    }

    /// An open handle, when it is `badge`'s.
    fn owns(&self, handle: u64, badge: u64) -> R<()> {
        if handle & zfs::HANDLE != 0 {
            return match self.zopens.get((handle & !zfs::HANDLE).wrapping_sub(1) as usize).and_then(|o| o.as_ref()) {
                Some(o) if o.badge == badge => Ok(()),
                _ => Err(EBADF),
            };
        }
        match handle.checked_sub(1).and_then(|i| self.opens.get(i as usize)).and_then(|o| o.as_ref()) {
            Some(o) if o.badge == badge => Ok(()),
            _ => Err(EBADF),
        }
    }

    /// `named`: a declared share's credential line (by its first field) before the
    /// `server/share` one.
    fn connect_tree_as(&mut self, spec: &str, named: Option<&str>) -> R<usize> {
        let spec = spec.trim_matches('/');
        let (creds, rest) = match spec.rsplit_once('@') {
            Some((auth, rest)) => {
                let (user, password) = auth.split_once(':').unwrap_or((auth, ""));
                let (domain, user) = user.split_once('\\').map(|(d, u)| (d, u)).unwrap_or(("", user));
                (Credentials { user: String::from(user), domain: String::from(domain), password: String::from(password), workstation: String::from("prismos") }, rest)
            }
            None => (Credentials::default(), spec),
        };
        let (server, share_name) = rest.split_once('/').ok_or(EINVAL)?;
        let share_name = share_name.trim_matches('/');
        if share_name.is_empty() || share_name.contains('/') {
            return Err(EINVAL);
        }
        // No user in the mount: the host's credential for this share, if it gave one.
        let host_part = server.split(':').next().unwrap_or(server);
        let by_name = named.and_then(|k| self.credentials.iter().find(|(s, n, _)| n.is_empty() && s == k));
        let by_target = || self.credentials.iter().find(|(s, n, _)| (s == server || s == host_part) && n.eq_ignore_ascii_case(share_name));
        let creds = match by_name.or_else(by_target) {
            Some((_, _, c)) if creds.user.is_empty() => c.clone(),
            _ => creds,
        };
        if let Some(i) = self.trees.iter().position(|t| t.server == server && t.share == share_name && t.creds.user == creds.user) {
            return Ok(i);
        }
        let (host, port) = match server.split_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().map_err(|_| EINVAL)?),
            None => (server, share::PORT),
        };
        let ip = parse_ipv4(host).ok_or(EINVAL)?;
        self.trees.push(Tree { ip, port, server: String::from(server), share: String::from(share_name), creds, conn: None, generation: 0, fs: None, down: (0, 0), refusal_logged: false });
        let i = self.trees.len() - 1;
        self.conn(i)?;
        Ok(i)
    }

    /// Open by path; returns what the server said about the file.
    fn create(&mut self, tree: usize, path: &str, desired: u32, attrs: u32, disposition: u32, options: u32) -> R<prism_smb::Opened> {
        self.with(tree, |c| {
            let req = c.session.create_request(path, desired, attrs, access::SHARE_ALL, disposition, options);
            c.smb(req, |s, r| s.on_create(r))
        })
    }

    fn close(&mut self, tree: usize, id: FileId) -> R<()> {
        self.with(tree, |c| {
            let req = c.session.close_request(id);
            c.smb(req, |s, r| s.on_close(r))
        })
    }

    /// CREATE and CLOSE in one round trip (a related compound): stat, mkdir and unlink.
    fn create_close(&mut self, tree: usize, path: &str, desired: u32, attrs: u32, disposition: u32, options: u32) -> R<prism_smb::Opened> {
        if self.conn(tree)?.session.credits() < 2 {
            let o = self.create(tree, path, desired, attrs, disposition, options)?;
            self.close(tree, o.id)?;
            return Ok(o);
        }
        self.with(tree, |c| {
            let req = c.session.create_close_request(path, desired, attrs, access::SHARE_ALL, disposition, options);
            c.smb(req, |s, r| s.on_create_close(r))
        })
    }

    fn stat(&mut self, tree: usize, path: &str) -> R<[u64; 4]> {
        // A parent listed in the last second answers without a round trip (as `ls -l`
        // and a recordings scan do: list, then stat each entry), absent names included.
        if !path.is_empty() {
            let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
            if let Some(l) = self.listings.get(&(tree, String::from(parent)))
                && sys::uptime_ms().saturating_sub(l.at_ms) <= LISTING_FRESH_MS
            {
                return match l.entries.iter().find(|e| e.name == name) {
                    Some(e) => Ok([e.is_directory() as u64, e.end_of_file, prism_smb::filetime_to_unix(e.last_write_time).0.max(0) as u64, e.attributes as u64]),
                    None => Err(ENOENT),
                };
            }
        }
        let o = self.create_close(tree, path, access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE, 0, access::OPEN, 0)?;
        Ok(describe(&o))
    }

    fn open(&mut self, tree: usize, flags: u64, path: &str, badge: u64) -> R<[u64; 3]> {
        let write = flags & (share::OPEN_WRITE | share::OPEN_CREATE | share::OPEN_TRUNC) != 0;
        let (desired, disposition, options, attrs) = if flags & share::OPEN_DIRECTORY != 0 {
            (access::LIST, access::OPEN, access::OPT_DIRECTORY_FILE, 0)
        } else {
            let desired = access::READ | if write { access::WRITE } else { 0 };
            let disposition = match (flags & share::OPEN_CREATE != 0, flags & share::OPEN_EXCL != 0, flags & share::OPEN_TRUNC != 0) {
                (true, true, _) => access::CREATE,
                (true, false, true) => access::OVERWRITE_IF,
                (true, false, false) => access::OPEN_IF,
                (false, _, true) => access::OVERWRITE,
                (false, _, false) => access::OPEN,
            };
            (desired, disposition, 0, access::ATTR_NORMAL)
        };
        let o = self.create(tree, path, desired, attrs, disposition, options)?;
        if write {
            self.forget_listing(tree, path);
        }
        let generation = self.trees[tree].generation;
        let slot = self.opens.iter().position(|o| o.is_none()).unwrap_or_else(|| {
            self.opens.push(None);
            self.opens.len() - 1
        });
        self.opens[slot] = Some(Open {
            badge, tree, generation, id: o.id, path: String::from(path), dir: o.is_directory(), attrs: describe(&o),
            ahead_off: 0, ahead: Vec::new(), eof: None, last_end: 0, window: AHEAD_MIN / 2,
        });
        Ok([slot as u64 + 1, o.end_of_file, o.is_directory() as u64])
    }

    fn open_of(&self, handle: u64) -> R<(usize, FileId, bool)> {
        let o = handle.checked_sub(1).and_then(|i| self.opens.get(i as usize)).and_then(|o| o.as_ref()).ok_or(EBADF)?;
        if self.trees[o.tree].conn.is_none() || self.trees[o.tree].generation != o.generation {
            return Err(EIO);
        }
        Ok((o.tree, o.id, o.dir))
    }

    fn close_handle(&mut self, handle: u64) -> R<()> {
        let i = handle.checked_sub(1).ok_or(EBADF)? as usize;
        let o = self.opens.get_mut(i).and_then(Option::take).ok_or(EBADF)?;
        if self.trees[o.tree].generation == o.generation && self.trees[o.tree].conn.is_some() {
            self.close(o.tree, o.id)?;
        }
        Ok(())
    }

    fn open_mut(&mut self, handle: u64) -> &mut Open {
        self.opens[handle as usize - 1].as_mut().unwrap()
    }

    /// After this client changed `path`: what its opens remember of the file is stale.
    fn changed(&mut self, tree: usize, path: &str, size: Option<u64>) {
        let now = sys::wall_ms() / 1000;
        for o in self.opens.iter_mut().flatten().filter(|o| o.tree == tree && o.path == path) {
            o.ahead.clear();
            o.eof = None;
            o.attrs[2] = now;
            if let Some(size) = size {
                o.attrs[1] = size;
            }
        }
        self.forget_listing(tree, path);
    }

    /// One SMB READ of up to `want` bytes at `offset`.
    /// One READ of up to `want` bytes: the bytes, and how many were asked for. A read is
    /// charged a credit per 64 KiB, so with few credits held less is asked for than
    /// wanted (the server grants more with each reply); asking for more than the credits
    /// cover is refused before it is sent (VM 137's copy of the skydrive share,
    /// 2026-11-21: large files failed with EINVAL part way). The caller compares what
    /// came with what was asked: only fewer bytes than asked is the end of the file.
    fn read_once(&mut self, tree: usize, id: FileId, offset: u64, want: usize) -> R<(Vec<u8>, usize)> {
        self.with(tree, |c| {
            let asked = want.min((c.session.credits().max(1) as usize).saturating_mul(65536));
            let req = c.session.read_request(id, offset, asked as u32);
            c.smb(req, |s, r| s.on_read(r)).map(|data| (data, asked))
        })
    }

    /// Up to `len` bytes at `offset` into `out`. Reads of READ_CHUNK go straight to the
    /// server; smaller sequential reads are served from a read-ahead buffer filled by
    /// one READ of a window that doubles from AHEAD_MIN to READ_CHUNK, so a program
    /// reading 4 or 64 KiB at a time costs a round trip per window instead of per call.
    /// Random reads fetch only what they ask for.
    fn read(&mut self, handle: u64, offset: u64, len: usize, out: &mut [u8]) -> R<usize> {
        let (tree, id, dir) = self.open_of(handle)?;
        if dir {
            return Err(EISDIR);
        }
        let mut done = 0;
        while done < len {
            let pos = offset + done as u64;
            let o = self.open_mut(handle);
            if o.eof.is_some_and(|eof| pos >= eof) {
                break;
            }
            if pos >= o.ahead_off && pos < o.ahead_off + o.ahead.len() as u64 {
                let at = (pos - o.ahead_off) as usize;
                let n = (len - done).min(o.ahead.len() - at);
                out[done..done + n].copy_from_slice(&o.ahead[at..at + n]);
                done += n;
                continue;
            }
            let want = len - done;
            if want >= READ_CHUNK {
                let (data, asked) = self.read_once(tree, id, pos, READ_CHUNK)?;
                out[done..done + data.len()].copy_from_slice(&data);
                done += data.len();
                if data.len() < asked {
                    self.open_mut(handle).eof = Some(pos + data.len() as u64);
                    break;
                }
                continue;
            }
            let window = if pos == o.last_end { (o.window * 2).clamp(AHEAD_MIN, READ_CHUNK).max(want) } else { want };
            o.window = window;
            let (data, asked) = self.read_once(tree, id, pos, window)?;
            let o = self.open_mut(handle);
            if data.len() < asked {
                o.eof = Some(pos + data.len() as u64);
            }
            if data.is_empty() {
                break;
            }
            o.ahead_off = pos;
            o.ahead = data;
        }
        self.open_mut(handle).last_end = offset + done as u64;
        Ok(done)
    }

    fn write(&mut self, handle: u64, offset: u64, data: &[u8]) -> R<usize> {
        let (tree, id, dir) = self.open_of(handle)?;
        if dir {
            return Err(EISDIR);
        }
        let mut done = 0;
        while done < data.len() {
            // As large as the server takes and the credits held cover (a credit per 64 KiB).
            let max = self.trees[tree].conn.as_ref().map(|c| (c.session.negotiated.max_write as usize).min((c.session.credits().max(1) as usize).saturating_mul(65536))).unwrap_or(65536).clamp(65536, READ_CHUNK);
            let chunk = &data[done..(done + max).min(data.len())];
            let n = self.with(tree, |c| {
                let req = c.session.write_request(id, offset + done as u64, chunk);
                c.smb(req, |s, r| s.on_write(r))
            })? as usize;
            if n == 0 {
                return Err(EIO);
            }
            done += n;
        }
        let o = self.open_mut(handle);
        let (path, size) = (o.path.clone(), o.attrs[1].max(offset + done as u64));
        self.changed(tree, &path, Some(size));
        Ok(done)
    }

    fn listing(&mut self, tree: usize, path: &str) -> R<&Listing> {
        let key = (tree, String::from(path));
        let now = sys::uptime_ms();
        if self.listings.get(&key).is_none_or(|l| now.saturating_sub(l.at_ms) > LISTING_FRESH_MS) {
            let o = self.create(tree, path, access::LIST, 0, access::OPEN, access::OPT_DIRECTORY_FILE)?;
            let mut entries = Vec::new();
            let mut restart = true;
            let r = loop {
                let page = self.with(tree, |c| {
                    let req = c.session.query_directory_request(o.id, restart);
                    c.smb(req, |s, r| s.on_query_directory(r))
                });
                restart = false;
                match page {
                    Ok(Some(mut page)) => entries.append(&mut page),
                    Ok(None) => break Ok(()),
                    Err(e) => break Err(e),
                }
            };
            let _ = self.close(tree, o.id);
            r?;
            entries.retain(|e| e.name != "." && e.name != "..");
            self.listings.insert(key.clone(), Listing { at_ms: now, entries });
        }
        Ok(self.listings.get(&key).unwrap())
    }

    fn forget_listing(&mut self, tree: usize, path: &str) {
        let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        self.listings.remove(&(tree, String::from(parent)));
        self.listings.remove(&(tree, String::from(path)));
    }

    fn mkdir(&mut self, tree: usize, path: &str) -> R<()> {
        self.create_close(tree, path, access::LIST, access::ATTR_DIRECTORY, access::CREATE, access::OPT_DIRECTORY_FILE)?;
        self.forget_listing(tree, path);
        Ok(())
    }

    fn unlink(&mut self, tree: usize, path: &str, dir: bool) -> R<()> {
        let options = access::OPT_DELETE_ON_CLOSE | if dir { access::OPT_DIRECTORY_FILE } else { access::OPT_NON_DIRECTORY_FILE };
        let r = self.create_close(tree, path, access::DELETE | access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE, 0, access::OPEN, options).map(|_| ());
        self.forget_listing(tree, path);
        r
    }

    fn rename(&mut self, tree: usize, from: &str, to: &str) -> R<()> {
        let o = self.create(tree, from, access::DELETE | access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE, 0, access::OPEN, 0)?;
        let r = self.with(tree, |c| {
            let req = c.session.rename_request(o.id, to, true);
            c.smb(req, |s, r| s.on_set_info(r))
        });
        let _ = self.close(tree, o.id);
        self.forget_listing(tree, from);
        self.forget_listing(tree, to);
        r
    }

    fn truncate(&mut self, handle: u64, size: u64) -> R<()> {
        let (tree, id, dir) = self.open_of(handle)?;
        if dir {
            return Err(EISDIR);
        }
        self.with(tree, |c| {
            let req = c.session.truncate_request(id, size);
            c.smb(req, |s, r| s.on_set_info(r))
        })?;
        let path = self.open_mut(handle).path.clone();
        self.changed(tree, &path, Some(size));
        Ok(())
    }

    fn flush(&mut self, handle: u64) -> R<()> {
        let (tree, id, _) = self.open_of(handle)?;
        self.with(tree, |c| {
            let req = c.session.flush_request(id);
            c.smb(req, |s, r| s.on_flush(r))
        })
    }

    /// The volume's size and free space, through an open of `path` (a directory or file
    /// of the share) or through an open handle, cached per tree for STATFS_FRESH_MS.
    fn statfs(&mut self, tree: usize, handle: u64, path: &str) -> R<[u64; 3]> {
        let open = if handle != 0 { Some(self.open_of(handle)?) } else { None };
        let tree = open.map(|o| o.0).unwrap_or(tree);
        let now = sys::uptime_ms();
        if let Some((at, v)) = self.trees.get(tree).ok_or(EBADF)?.fs
            && now.saturating_sub(at) <= STATFS_FRESH_MS
        {
            return Ok(v);
        }
        let id = match open {
            Some((_, id, _)) => id,
            None => self.create(tree, path, access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE, 0, access::OPEN, 0)?.id,
        };
        let r = self.with(tree, |c| {
            let req = c.session.fs_full_size_request(id);
            c.smb(req, |s, r| s.on_fs_full_size(r))
        });
        if open.is_none() {
            let _ = self.close(tree, id);
        }
        let fs = r?;
        let v = [fs.total_bytes(), fs.available_bytes(), fs.free_bytes()];
        self.trees[tree].fs = Some((now, v));
        Ok(v)
    }

    /// What the open said about the file, as this client's writes left it: no round trip.
    /// (A change by another client shows at the next open, as with a cached `stat`.)
    fn fstat(&mut self, handle: u64) -> R<[u64; 4]> {
        let i = handle.checked_sub(1).ok_or(EBADF)? as usize;
        self.opens.get(i).and_then(|o| o.as_ref()).map(|o| o.attrs).ok_or(EBADF)
    }
}

/// STAT's words: is directory, size, modified (Unix seconds), attributes.
fn describe(o: &prism_smb::Opened) -> [u64; 4] {
    [o.is_directory() as u64, o.end_of_file, prism_smb::filetime_to_unix(o.last_write_time).0.max(0) as u64, o.attributes as u64]
}

// --- the service loop ---------------------------------------------------------------------------

fn text(msg: &ipc::Reply, at: usize) -> R<String> {
    let mut buf = [0u8; prism_abi::IPC_DATA_BYTES];
    let n = msg.bytes_at(at, &mut buf);
    core::str::from_utf8(&buf[..n]).map(String::from).map_err(|_| EINVAL)
}

/// Map a caller's frame for `len` bytes at `offset` inside it.
/// `rights`: what this call does with it (READ to send its bytes, RW to fill it); the kernel
/// refuses a capability without them, and the caller gets EIO.
fn map_caller_frame(frame: CapSlot, offset: usize, len: usize, rights: Rights) -> R<(u64, u64)> {
    let (_, pages) = mem::frame_info(frame).map_err(|_| EINVAL)?;
    if offset.checked_add(len).is_none_or(|end| end > (pages * 4096) as usize) {
        return Err(EINVAL);
    }
    let va = mem::map_frame(frame, pages, rights).map_err(|_| EIO)?;
    Ok((va, pages))
}

/// A request's answer. The capabilities it brought are deleted whatever the outcome
/// (an early error return used to leave them in the table).
fn handle(svc: &mut Service, msg: &ipc::Reply) -> R<ipc::Message<'static>> {
    let caps = msg.caps().to_vec();
    let r = serve(svc, msg, &caps);
    for c in caps {
        let _ = cap::delete(c);
    }
    r
}

fn serve(svc: &mut Service, msg: &ipc::Reply, caps: &[CapSlot]) -> R<ipc::Message<'static>> {
    let w = |i: usize| msg.word(i);
    let badge = msg.badge();
    // Every tree id and handle a request names must be the caller's own.
    match msg.label() {
        share::STAT | share::OPEN | share::READDIR | share::UNLINK | share::MKDIR | share::RENAME => {
            svc.view(w(0), badge)?;
        }
        share::STATFS if w(0) != 0 || w(1) == 0 => {
            svc.view(w(0), badge)?;
        }
        share::STATFS | share::CLOSE | share::READ | share::READ_FRAME | share::WRITE | share::WRITE_FRAME | share::TRUNCATE | share::FSTAT | share::FLUSH => {
            svc.owns(if msg.label() == share::STATFS { w(1) } else { w(0) }, badge)?;
        }
        _ => {}
    }
    let tree = |svc: &Service| svc.view(w(0), badge);
    // Where a declared share's badge may go, and change (paths are checked cleaned).
    match msg.label() {
        share::STAT => svc.allowed(w(0), &clean(&text(msg, 1)?)?, false)?,
        share::READDIR => svc.allowed(w(0), &clean(&text(msg, 2)?)?, false)?,
        share::OPEN => {
            let write = w(1) & (share::OPEN_WRITE | share::OPEN_CREATE | share::OPEN_TRUNC) != 0;
            svc.allowed(w(0), &clean(&text(msg, 2)?)?, write)?
        }
        share::UNLINK => svc.allowed(w(0), &clean(&text(msg, 2)?)?, true)?,
        share::MKDIR => svc.allowed(w(0), &clean(&text(msg, 1)?)?, true)?,
        share::RENAME => {
            let both = text(msg, 1)?;
            let (from, to) = both.split_once('\0').ok_or(EINVAL)?;
            svc.allowed(w(0), &clean(from)?, true)?;
            svc.allowed(w(0), &clean(to)?, true)?
        }
        share::STATFS if w(1) == 0 => svc.allowed(w(0), &clean(&text(msg, 2)?)?, false)?,
        _ => {}
    }
    // A ZFS dataset's view or handle: read-only, answered by zfs.rs.
    let view_tree = |id: u64| svc.views.get(id as usize).map(|v| v.tree).filter(|t| t & zfs::TREE != 0).map(|t| t & !zfs::TREE);
    match msg.label() {
        share::STAT | share::OPEN | share::READDIR | share::UNLINK | share::MKDIR | share::RENAME => {
            if let Some(mount) = view_tree(w(0)) {
                return zfs_by_path(svc, mount, msg, badge);
            }
        }
        share::STATFS if w(1) == 0 && view_tree(w(0)).is_some() || w(1) & zfs::HANDLE != 0 => {
            let mount = match view_tree(w(0)).filter(|_| w(1) == 0) {
                Some(mount) => mount,
                None => svc.zopens.get((w(1) & !zfs::HANDLE) as usize - 1).and_then(|o| o.as_ref()).map(|o| o.mount).ok_or(EBADF)?,
            };
            let v = svc.zfs.get(mount).ok_or(EBADF)?.space;
            return Ok(ipc::Message::new(0).word(v[0]).word(v[1]).word(v[2]));
        }
        share::CLOSE | share::READ | share::READ_FRAME | share::WRITE | share::WRITE_FRAME | share::TRUNCATE | share::FSTAT | share::FLUSH if w(0) & zfs::HANDLE != 0 => {
            return zfs_by_handle(svc, msg, caps);
        }
        _ => {}
    }
    let r = match msg.label() {
        share::CONNECT => {
            let spec = text(msg, 0)?;
            svc.connect(&spec, badge).map(|t| ipc::Message::new(0).word(t))
        }
        share::STAT => {
            let path = clean(&text(msg, 1)?)?;
            svc.stat(tree(svc)?, &path).map(|d| ipc::Message::new(0).word(d[0]).word(d[1]).word(d[2]).word(d[3]))
        }
        share::OPEN => {
            let path = clean(&text(msg, 2)?)?;
            svc.open(tree(svc)?, w(1), &path, badge).map(|d| ipc::Message::new(0).word(d[0]).word(d[1]).word(d[2]))
        }
        share::CLOSE => svc.close_handle(w(0)).map(|_| ipc::Message::new(0)),
        share::READ => {
            let len = (w(2) as usize).min(share::MAX_BYTES);
            let mut buf = alloc::vec![0u8; len];
            svc.read(w(0), w(1), len, &mut buf).map(|n| ipc::Message::new(0).bytes(&buf[..n]))
        }
        share::READ_FRAME => {
            let frame = caps.first().copied().ok_or(EINVAL)?;
            let (va, pages) = map_caller_frame(frame, w(3) as usize, w(2) as usize, Rights::RW)?;
            // SAFETY: the range was checked against the frame and is mapped read-write at va.
            let out = unsafe { core::slice::from_raw_parts_mut((va as usize + w(3) as usize) as *mut u8, w(2) as usize) };
            let r = svc.read(w(0), w(1), w(2) as usize, out);
            let _ = mem::unmap_from(0, va, pages);
            r.map(|n| ipc::Message::new(0).word(n as u64))
        }
        share::WRITE => {
            let mut buf = [0u8; prism_abi::IPC_DATA_BYTES];
            let n = msg.bytes_at(2, &mut buf);
            svc.write(w(0), w(1), &buf[..n]).map(|n| ipc::Message::new(0).word(n as u64))
        }
        share::WRITE_FRAME => {
            let frame = caps.first().copied().ok_or(EINVAL)?;
            let (va, pages) = map_caller_frame(frame, w(3) as usize, w(2) as usize, Rights::READ)?;
            // SAFETY: as for READ_FRAME.
            let data = unsafe { core::slice::from_raw_parts((va as usize + w(3) as usize) as *const u8, w(2) as usize) };
            let r = svc.write(w(0), w(1), data);
            let _ = mem::unmap_from(0, va, pages);
            r.map(|n| ipc::Message::new(0).word(n as u64))
        }
        share::READDIR => {
            let path = clean(&text(msg, 2)?)?;
            let start = w(1) as usize;
            let t = tree(svc)?;
            let listing = svc.listing(t, &path)?;
            let mut out = String::new();
            let mut i = start;
            while i < listing.entries.len() {
                let e = &listing.entries[i];
                let line = alloc::format!("{} {} {} {}\n", if e.is_directory() { 'd' } else { 'f' }, e.end_of_file, prism_smb::filetime_to_unix(e.last_write_time).0.max(0), e.name);
                if out.len() + line.len() > share::MAX_BYTES {
                    break;
                }
                out.push_str(&line);
                i += 1;
            }
            let next = if i < listing.entries.len() { i as u64 } else { 0 };
            Ok(ipc::Message::new(0).word(next).bytes(out.as_bytes()))
        }
        share::TRUNCATE => svc.truncate(w(0), w(1)).map(|_| ipc::Message::new(0)),
        share::UNLINK => {
            let path = clean(&text(msg, 2)?)?;
            svc.unlink(tree(svc)?, &path, w(1) != 0).map(|_| ipc::Message::new(0))
        }
        share::MKDIR => {
            let path = clean(&text(msg, 1)?)?;
            svc.mkdir(tree(svc)?, &path).map(|_| ipc::Message::new(0))
        }
        share::RENAME => {
            let both = text(msg, 1)?;
            let (from, to) = both.split_once('\0').ok_or(EINVAL)?;
            let (from, to) = (clean(from)?, clean(to)?);
            svc.rename(tree(svc)?, &from, &to).map(|_| ipc::Message::new(0))
        }
        share::FSTAT => svc.fstat(w(0)).map(|d| ipc::Message::new(0).word(d[0]).word(d[1]).word(d[2]).word(d[3])),
        share::FLUSH => svc.flush(w(0)).map(|_| ipc::Message::new(0)),
        share::STATFS => {
            let path = clean(&text(msg, 2)?)?;
            let t = if w(1) != 0 { 0 } else { tree(svc)? };
            svc.statfs(t, w(1), &path).map(|v| ipc::Message::new(0).word(v[0]).word(v[1]).word(v[2]))
        }
        share::MOUNT => {
            let label = text(msg, 0)?;
            svc.mount(&label, badge).map(|(t, path)| ipc::Message::new(0).word(t).bytes(path.as_bytes()))
        }
        share::TICK if badge == 0 => {
            for m in svc.zfs.iter_mut() {
                m.tick();
            }
            Ok(ipc::Message::new(0))
        }
        share::TAKEOVER if badge == 0 => {
            let host = text(msg, 3)?;
            if host.is_empty() || msg.len() < 4 {
                return Ok(ipc::Message::new(1).bytes(b"a takeover names the pool's GUID, its transaction group and the host in its labels"));
            }
            let seen = zfs::Seen { guid: w(0), txg: w(1), host, until_ms: sys::uptime_ms() + TAKEOVER_KEPT_MS };
            if w(2) == share::TAKEOVER_AT_MOUNT {
                svc.takeover.retain(|s| s.guid != seen.guid);
                if svc.takeover.len() < 16 {
                    svc.takeover.push(seen);
                }
                return Ok(ipc::Message::new(0).bytes(b"kept for the pool's next mount"));
            }
            Ok(match svc.take_over(&seen) {
                Ok(said) => ipc::Message::new(0).bytes(said.as_bytes()),
                Err(why) => {
                    dprintln!("sharefsd: zfs: {why}");
                    ipc::Message::new(1).bytes(why.as_bytes())
                }
            })
        }
        share::POOLS if badge == 0 => {
            // (And how this machine has each mounted: `-`, `read-only` or `writable`.)
            let mut lines = String::new();
            for line in zfs::pools(&svc.node).lines() {
                let guid = line.split('\t').nth(1).and_then(|g| u64::from_str_radix(g.trim_start_matches("0x"), 16).ok());
                let mut mine = svc.zfs.iter().filter(|m| Some(m.guid) == guid);
                let here = if mine.clone().any(|m| m.writable()) { "writable" } else if mine.next().is_some() { "read-only" } else { "-" };
                lines.push_str(&alloc::format!("{line}\t{here}\n"));
            }
            while lines.len() > share::MAX_BYTES {
                lines.truncate(lines.trim_end().rfind('\n').map_or(0, |at| at + 1));
            }
            Ok(ipc::Message::new(0).bytes(lines.as_bytes()))
        }
        share::QUIESCE if badge == 0 => {
            let mut handed = 0;
            for m in svc.zfs.iter_mut() {
                handed += m.release().unwrap_or(false) as u64;
            }
            Ok(ipc::Message::new(0).word(handed))
        }
        share::GRANT if badge == 0 => svc.grant(w(0), w(1) != 0, &text(msg, 2)?).map(|_| ipc::Message::new(0)),
        share::CREDENTIALS if !svc.credentials_set && badge == 0 => {
            svc.credentials = parse_credentials(&text(msg, 0)?);
            svc.credentials_set = true;
            dprintln!("sharefsd: {} share credentials from the host", svc.credentials.len());
            Ok(ipc::Message::new(0))
        }
        _ => Err(EINVAL),
    };
    r
}

/// A path request on a ZFS mount (the caller's view and its folders were checked).
fn zfs_by_path(svc: &mut Service, mount: usize, msg: &ipc::Reply, badge: u64) -> R<ipc::Message<'static>> {
    let w = |i: usize| msg.word(i);
    let m = &mut svc.zfs[mount];
    if m.released {
        return Err(EIO);
    }
    match msg.label() {
        share::STAT => {
            let object = m.lookup(&clean(&text(msg, 1)?)?)?;
            m.stat(object).map(|d| ipc::Message::new(0).word(d[0]).word(d[1]).word(d[2]).word(d[3]))
        }
        share::OPEN => {
            // (The request's words are read before anything asks the block service: its
            // answers arrive in the same message buffer, and the words are gone after.)
            let flags = w(1);
            let writing = flags & (share::OPEN_WRITE | share::OPEN_CREATE | share::OPEN_TRUNC) != 0;
            if writing && !m.writable() {
                return Err(EROFS);
            }
            let path = clean(&text(msg, 2)?)?;
            let object = match writing {
                true => m.open_write(&path, flags & share::OPEN_CREATE != 0, flags & share::OPEN_EXCL != 0, flags & share::OPEN_TRUNC != 0)?,
                false => m.lookup(&path)?,
            };
            let attrs = m.stat(object)?;
            if writing && attrs[0] != 0 {
                return Err(EISDIR);
            }
            if flags & share::OPEN_DIRECTORY != 0 && attrs[0] == 0 {
                return Err(ENOTDIR);
            }
            let slot = svc.zopens.iter().position(|o| o.is_none()).unwrap_or_else(|| {
                svc.zopens.push(None);
                svc.zopens.len() - 1
            });
            svc.zopens[slot] = Some(zfs::ZOpen { badge, mount, object, attrs, wrote: flags & share::OPEN_TRUNC != 0, write: writing });
            Ok(ipc::Message::new(0).word(zfs::HANDLE | (slot as u64 + 1)).word(attrs[1]).word(attrs[0]))
        }
        share::READDIR => {
            let start = w(1) as usize;
            let entries = m.list(&clean(&text(msg, 2)?)?)?;
            let (mut out, mut i) = (String::new(), start);
            while i < entries.len() {
                let (name, d) = &entries[i];
                let line = alloc::format!("{} {} {} {}\n", if d[0] != 0 { 'd' } else { 'f' }, d[1], d[2], name);
                if out.len() + line.len() > share::MAX_BYTES {
                    break;
                }
                out.push_str(&line);
                i += 1;
            }
            Ok(ipc::Message::new(0).word(if i < entries.len() { i as u64 } else { 0 }).bytes(out.as_bytes()))
        }
        _ if !m.writable() => Err(EROFS),
        share::UNLINK => m.unlink(&clean(&text(msg, 2)?)?, w(1) != 0).map(|_| ipc::Message::new(0)),
        share::MKDIR => m.mkdir(&clean(&text(msg, 1)?)?).map(|_| ipc::Message::new(0)),
        share::RENAME => {
            let both = text(msg, 1)?;
            let (from, to) = both.split_once('\0').ok_or(EINVAL)?;
            m.rename(&clean(from)?, &clean(to)?).map(|_| ipc::Message::new(0))
        }
        _ => Err(EROFS),
    }
}

/// A handle request on a ZFS mount (the handle was checked to be the caller's).
fn zfs_by_handle(svc: &mut Service, msg: &ipc::Reply, caps: &[CapSlot]) -> R<ipc::Message<'static>> {
    let w = |i: usize| msg.word(i);
    let slot = (w(0) & !zfs::HANDLE) as usize - 1;
    let (mount, object, attrs, write) = svc.zopens[slot].as_ref().map(|o| (o.mount, o.object, o.attrs, o.write)).ok_or(EBADF)?;
    if svc.zfs[mount].released {
        svc.zopens[slot] = None;
        return Err(EIO);
    }
    match msg.label() {
        share::CLOSE => {
            // (What was written through it is committed with the mount's next commit:
            // within seconds, or at once by a FLUSH before the close.)
            svc.zopens[slot] = None;
            Ok(ipc::Message::new(0))
        }
        share::FSTAT if svc.zfs[mount].writable() => svc.zfs[mount].stat(object).map(|d| ipc::Message::new(0).word(d[0]).word(d[1]).word(d[2]).word(d[3])),
        share::FSTAT => Ok(ipc::Message::new(0).word(attrs[0]).word(attrs[1]).word(attrs[2]).word(attrs[3])),
        share::FLUSH => svc.zfs[mount].commit().map(|_| ipc::Message::new(0)),
        share::WRITE | share::WRITE_FRAME | share::TRUNCATE if !svc.zfs[mount].writable() => Err(EROFS),
        // A handle opened for reading writes nothing, whatever the mount allows (H3).
        share::WRITE | share::WRITE_FRAME | share::TRUNCATE if !write => Err(EBADF),
        share::WRITE => {
            let mut buf = [0u8; prism_abi::IPC_DATA_BYTES];
            let n = msg.bytes_at(2, &mut buf);
            let r = svc.zfs[mount].write(object, w(1), &buf[..n]);
            if let Some(o) = svc.zopens[slot].as_mut() {
                o.wrote = true;
            }
            r.map(|n| ipc::Message::new(0).word(n as u64))
        }
        share::WRITE_FRAME => {
            let frame = caps.first().copied().ok_or(EINVAL)?;
            let (va, pages) = map_caller_frame(frame, w(3) as usize, w(2) as usize, Rights::READ)?;
            // SAFETY: the range was checked against the frame and is mapped at va.
            let data = unsafe { core::slice::from_raw_parts((va as usize + w(3) as usize) as *const u8, w(2) as usize) };
            let r = svc.zfs[mount].write(object, w(1), data);
            let _ = mem::unmap_from(0, va, pages);
            if let Some(o) = svc.zopens[slot].as_mut() {
                o.wrote = true;
            }
            r.map(|n| ipc::Message::new(0).word(n as u64))
        }
        share::TRUNCATE => {
            if let Some(o) = svc.zopens[slot].as_mut() {
                o.wrote = true;
            }
            svc.zfs[mount].truncate(object, w(1)).map(|_| ipc::Message::new(0))
        }
        share::READ => {
            let mut buf = alloc::vec![0u8; (w(2) as usize).min(share::MAX_BYTES)];
            svc.zfs[mount].read(object, w(1), &mut buf).map(|n| ipc::Message::new(0).bytes(&buf[..n]))
        }
        share::READ_FRAME => {
            let frame = caps.first().copied().ok_or(EINVAL)?;
            let (va, pages) = map_caller_frame(frame, w(3) as usize, w(2) as usize, Rights::RW)?;
            // SAFETY: the range was checked against the frame and is mapped read-write at va.
            let out = unsafe { core::slice::from_raw_parts_mut((va as usize + w(3) as usize) as *mut u8, w(2) as usize) };
            let r = svc.zfs[mount].read(object, w(1), out);
            let _ = mem::unmap_from(0, va, pages);
            r.map(|n| ipc::Message::new(0).word(n as u64))
        }
        _ => Err(EROFS),
    }
}

/// Once a second, a word to the service's own loop (`share::TICK`): changes to ZFS pools
/// are committed by age even when no request follows them.
extern "C" fn tick_thread(_arg: u64) -> ! {
    let ntf = ipc::notification_create().expect("tick notification");
    loop {
        let _ = ipc::timer_set(ntf, 1000, 1);
        let _ = ipc::wait(ntf);
        let _ = ipc::Message::new(share::TICK).call(SHARE_EP);
    }
}

fn main(_arg: u64) {
    prism_rt::thread::spawn(tick_thread, 0).expect("tick thread");
    // Off unless init says the host turned them on.
    let legacy = prism_abi::ProgramInfo::current().args().split_whitespace().any(|a| a == "shares-legacy=1");
    let mut svc = Service { trees: Vec::new(), views: Vec::new(), grants: Vec::new(), legacy, opens: Vec::new(), listings: BTreeMap::new(), credentials: Vec::new(), credentials_set: false, zfs: Vec::new(), zopens: Vec::new(), node: String::new(), takeover: Vec::new() };
    dprintln!("sharefsd: up (SMB2/3 client; declared shares{})", if legacy { alloc::format!(", and legacy share:// mounts writing only under {}/", LEGACY_WRITABLE.join("/, ")) } else { String::from(" only: legacy share:// mounts refused") });
    // N14: the network init gives sharefsd connects out only (the node's address, no listening):
    // said once at start, from what netd answers.
    match ipc::Message::new(net::TCP_LISTEN).word(0).word(1).call(NET) {
        Ok(r) if r.label() == 0 => {
            let _ = ipc::Message::new(net::TCP_CLOSE).word(r.word(0)).call(NET);
            dprintln!("sharefsd: its network can listen (N14: it should connect out only)");
        }
        Ok(r) => dprintln!("sharefsd: its network connects out only (listen refused, label {}) OK", r.label()),
        Err(e) => dprintln!("sharefsd: its network: {e:?}"),
    }
    let mut stats = Stats::new();
    let mut msg = ipc::recv(SHARE_EP).expect("recv");
    loop {
        REQUEST_DEADLINE.store(sys::uptime_ms() + TIMEOUT_MS, core::sync::atomic::Ordering::Relaxed);
        let (label, bytes) = (msg.label(), match msg.label() {
            share::READ | share::READ_FRAME | share::WRITE | share::WRITE_FRAME => msg.word(2),
            _ => 0,
        });
        let t = sys::uptime_us();
        let reply = match handle(&mut svc, &msg) {
            Ok(m) => m,
            Err(e) => ipc::Message::new(1).word(e),
        };
        stats.add(label, bytes, sys::uptime_us() - t);
        msg = match reply.reply_recv(SHARE_EP) {
            Ok(m) => m,
            Err(_) => ipc::recv(SHARE_EP).expect("recv"),
        };
    }
}
