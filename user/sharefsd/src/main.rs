//! `sharefsd`: remote shares for Linux programs. A manifest mounts
//! `share://<server>/<share>[/<path>]`; linuxd asks this service to connect to the share
//! (SMB2/3 over `netd` TCP, as an anonymous or guest session) and to open, read, list and,
//! inside the one scratch directory, write files (`prism_abi::share`).
//!
//! One connection per (server, share), made on first use and remade after a transport
//! error (open handles on it are then gone: their next use fails with EIO). Directory
//! listings are cached for a second so a walk does not round-trip per entry.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, net, share, slots};
use prism_rt::{cap, dprintln, ipc, mem, sys};
use prism_smb::{Credentials, DirEntry, Error as Smb, FileId, Session, access, status};

prism_rt::entry!(main);

const SHARE_EP: CapSlot = slots::ARG0;
const NET: CapSlot = slots::ARG1;
const BIT_TCP: u64 = 1;
const BIT_TIMEOUT: u64 = 2;
const TIMEOUT_MS: u64 = 20_000;
/// The receive frame: one SMB READ reply of READ_CHUNK plus headers.
const READ_CHUNK: usize = 1 << 20;
const RECV_FRAME_PAGES: u64 = (READ_CHUNK as u64 >> 12) + 4;
const LISTING_FRESH_MS: u64 = 1000;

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

type R<T> = core::result::Result<T, u64>;

// --- transport over netd -----------------------------------------------------------------------

struct Conn {
    h: u64,
    ntf: CapSlot,
    frame: CapSlot,
    frame_va: u64,
    session: Session,
}

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = ipc::Message::new(net::TCP_CLOSE).word(self.h).call(NET);
        let _ = mem::unmap_from(0, self.frame_va, RECV_FRAME_PAGES);
        let _ = cap::delete(self.frame);
        let _ = cap::delete(self.ntf);
    }
}

fn net_call(m: ipc::Message) -> R<ipc::Reply> {
    m.call(NET).map_err(|_| EIO)
}

impl Conn {
    fn connect(ip: u32) -> R<Conn> {
        let r = net_call(ipc::Message::new(net::TCP_CONNECT).word(ip as u64).word(share::PORT as u64))?;
        if r.label() != 0 {
            return Err(EHOSTUNREACH);
        }
        let h = r.word(0);
        let ntf = ipc::notification_create().map_err(|_| EIO)?;
        let for_netd = cap::copy(0, ntf, 0, Rights::SEND).map_err(|_| EIO)?;
        let r = net_call(ipc::Message::new(net::TCP_SUBSCRIBE).word(h).word(BIT_TCP).cap(for_netd))?;
        if r.label() != 0 {
            let _ = net_call(ipc::Message::new(net::TCP_CLOSE).word(h));
            return Err(EIO);
        }
        let (frame, frame_va) = mem::alloc_mapped(RECV_FRAME_PAGES).map_err(|_| EIO)?;
        // The client GUID only has to differ between connections of this node.
        let mut guid = [0u8; 16];
        guid[..8].copy_from_slice(&sys::uptime_us().to_le_bytes());
        guid[8..].copy_from_slice(&(ip as u64 ^ 0x5052_4953_4D4F_5331).to_le_bytes());
        Ok(Conn { h, ntf, frame, frame_va, session: Session::new(guid) })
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
        let deadline = sys::uptime_ms() + TIMEOUT_MS;
        let mut sent = 0;
        while sent < data.len() {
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
        let deadline = sys::uptime_ms() + TIMEOUT_MS;
        let start = out.len();
        while out.len() < start + need {
            let want = (start + need - out.len()).min(RECV_FRAME_PAGES as usize * 4096);
            let for_netd = cap::copy(0, self.frame, 0, Rights::RW | Rights::MAP).map_err(|_| EIO)?;
            let r = net_call(ipc::Message::new(net::TCP_RECV_FRAME).word(self.h).word(want as u64).word(0).cap(for_netd))?;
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
        self.send_all(request)?;
        self.recv_message()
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
        let request = request.map_err(errno_of)?;
        let mut reply = self.exchange(&request)?;
        loop {
            match on(&mut self.session, &reply) {
                Err(Smb::Status(status::PENDING)) => reply = self.recv_message()?,
                Err(e) => {
                    if let Smb::Status(s) = e {
                        if !matches!(s, status::NO_SUCH_FILE | status::OBJECT_NAME_NOT_FOUND | status::OBJECT_PATH_NOT_FOUND | status::NO_MORE_FILES | status::END_OF_FILE) {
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
        let (kind, _) = self.smb(req, |s, r| s.on_tree_connect(r)).inspect_err(|e| {
            dprintln!("sharefsd: \\\\{server}\\{share_name}: the server refuses {} (errno {e}); the share may be limited to named users (`valid users`)",
                if creds.user.is_empty() { String::from("an anonymous session") } else { alloc::format!("user {}", creds.user) });
        })?;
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
            _ => EIO,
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
    server: String,
    share: String,
    creds: Credentials,
    conn: Option<Conn>,
    /// The connection the open handles below belong to (bumped on every reconnect).
    generation: u64,
}

struct Open {
    tree: usize,
    generation: u64,
    id: FileId,
    path: String,
    dir: bool,
}

struct Listing {
    at_ms: u64,
    entries: Vec<DirEntry>,
}

struct Service {
    trees: Vec<Tree>,
    opens: Vec<Option<Open>>,
    listings: BTreeMap<(usize, String), Listing>,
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

/// Only the scratch directory and what is under it may change.
fn writable(path: &str) -> bool {
    path == share::SCRATCH || path.starts_with(share::SCRATCH) && path.as_bytes().get(share::SCRATCH.len()) == Some(&b'/')
}

impl Service {
    /// The connection of `tree`, made (or remade) as needed.
    fn conn(&mut self, tree: usize) -> R<&mut Conn> {
        let t = self.trees.get_mut(tree).ok_or(EBADF)?;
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
                let mut c = Conn::connect(t.ip).inspect_err(|e| dprintln!("sharefsd: {}: cannot connect to port {}: errno {e}", t.server, share::PORT))?;
                match c.setup(&t.server, &t.share, creds) {
                    Ok(()) => {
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
        }
        r
    }

    /// `[user[:password]@]server/share`.
    fn connect(&mut self, spec: &str) -> R<u64> {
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
        if let Some(i) = self.trees.iter().position(|t| t.server == server && t.share == share_name && t.creds.user == creds.user) {
            return Ok(i as u64);
        }
        let ip = parse_ipv4(server).ok_or(EINVAL)?;
        self.trees.push(Tree { ip, server: String::from(server), share: String::from(share_name), creds, conn: None, generation: 0 });
        let i = self.trees.len() - 1;
        self.conn(i)?;
        Ok(i as u64)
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

    fn stat(&mut self, tree: usize, path: &str) -> R<[u64; 4]> {
        let o = self.create(tree, path, access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE, 0, access::OPEN, 0)?;
        let _ = self.close(tree, o.id);
        Ok(describe(&o))
    }

    fn open(&mut self, tree: usize, flags: u64, path: &str) -> R<[u64; 3]> {
        let write = flags & (share::OPEN_WRITE | share::OPEN_CREATE | share::OPEN_TRUNC) != 0;
        if write && !writable(path) {
            return Err(EROFS);
        }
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
        let generation = self.trees[tree].generation;
        let slot = self.opens.iter().position(|o| o.is_none()).unwrap_or_else(|| {
            self.opens.push(None);
            self.opens.len() - 1
        });
        self.opens[slot] = Some(Open { tree, generation, id: o.id, path: String::from(path), dir: o.is_directory() });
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

    /// Up to `len` bytes at `offset` into `out` (SMB reads of READ_CHUNK at most).
    fn read(&mut self, handle: u64, offset: u64, len: usize, out: &mut [u8]) -> R<usize> {
        let (tree, id, dir) = self.open_of(handle)?;
        if dir {
            return Err(EISDIR);
        }
        let mut done = 0;
        while done < len {
            let want = (len - done).min(READ_CHUNK);
            let data = self.with(tree, |c| {
                let req = c.session.read_request(id, offset + done as u64, want as u32);
                c.smb(req, |s, r| s.on_read(r))
            })?;
            if data.is_empty() {
                break;
            }
            out[done..done + data.len()].copy_from_slice(&data);
            done += data.len();
            if data.len() < want {
                break;
            }
        }
        Ok(done)
    }

    fn write(&mut self, handle: u64, offset: u64, data: &[u8]) -> R<usize> {
        let (tree, id, dir) = self.open_of(handle)?;
        if dir {
            return Err(EISDIR);
        }
        let mut done = 0;
        while done < data.len() {
            let max = self.trees[tree].conn.as_ref().map(|c| c.session.negotiated.max_write as usize).unwrap_or(65536).clamp(65536, READ_CHUNK);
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
        if !writable(path) {
            return Err(EROFS);
        }
        let o = self.create(tree, path, access::LIST, access::ATTR_DIRECTORY, access::CREATE, access::OPT_DIRECTORY_FILE)?;
        let _ = self.close(tree, o.id);
        self.forget_listing(tree, path);
        Ok(())
    }

    fn unlink(&mut self, tree: usize, path: &str, dir: bool) -> R<()> {
        if !writable(path) {
            return Err(EROFS);
        }
        let options = access::OPT_DELETE_ON_CLOSE | if dir { access::OPT_DIRECTORY_FILE } else { access::OPT_NON_DIRECTORY_FILE };
        let o = self.create(tree, path, access::DELETE | access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE, 0, access::OPEN, options)?;
        let r = self.close(tree, o.id);
        self.forget_listing(tree, path);
        r
    }

    fn rename(&mut self, tree: usize, from: &str, to: &str) -> R<()> {
        if !writable(from) || !writable(to) {
            return Err(EROFS);
        }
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
        })
    }

    fn flush(&mut self, handle: u64) -> R<()> {
        let (tree, id, _) = self.open_of(handle)?;
        self.with(tree, |c| {
            let req = c.session.flush_request(id);
            c.smb(req, |s, r| s.on_flush(r))
        })
    }

    fn fstat(&mut self, handle: u64) -> R<[u64; 4]> {
        let i = handle.checked_sub(1).ok_or(EBADF)? as usize;
        let (tree, path) = self.opens.get(i).and_then(|o| o.as_ref()).map(|o| (o.tree, o.path.clone())).ok_or(EBADF)?;
        self.stat(tree, &path)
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
fn map_caller_frame(frame: CapSlot, offset: usize, len: usize) -> R<(u64, u64)> {
    let (_, pages) = mem::frame_info(frame).map_err(|_| EINVAL)?;
    if offset.checked_add(len).is_none_or(|end| end > (pages * 4096) as usize) {
        return Err(EINVAL);
    }
    let va = mem::map_frame(frame, pages, Rights::RW).map_err(|_| EIO)?;
    Ok((va, pages))
}

fn handle(svc: &mut Service, msg: &ipc::Reply) -> R<ipc::Message<'static>> {
    let w = |i: usize| msg.word(i);
    let caps = msg.caps().to_vec();
    let r = match msg.label() {
        share::CONNECT => {
            let spec = text(msg, 0)?;
            svc.connect(&spec).map(|t| ipc::Message::new(0).word(t))
        }
        share::STAT => {
            let path = clean(&text(msg, 1)?)?;
            svc.stat(w(0) as usize, &path).map(|d| ipc::Message::new(0).word(d[0]).word(d[1]).word(d[2]).word(d[3]))
        }
        share::OPEN => {
            let path = clean(&text(msg, 2)?)?;
            svc.open(w(0) as usize, w(1), &path).map(|d| ipc::Message::new(0).word(d[0]).word(d[1]).word(d[2]))
        }
        share::CLOSE => svc.close_handle(w(0)).map(|_| ipc::Message::new(0)),
        share::READ => {
            let len = (w(2) as usize).min(share::MAX_BYTES);
            let mut buf = alloc::vec![0u8; len];
            svc.read(w(0), w(1), len, &mut buf).map(|n| ipc::Message::new(0).bytes(&buf[..n]))
        }
        share::READ_FRAME => {
            let frame = caps.first().copied().ok_or(EINVAL)?;
            let (va, pages) = map_caller_frame(frame, w(3) as usize, w(2) as usize)?;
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
            let (va, pages) = map_caller_frame(frame, w(3) as usize, w(2) as usize)?;
            // SAFETY: as for READ_FRAME.
            let data = unsafe { core::slice::from_raw_parts((va as usize + w(3) as usize) as *const u8, w(2) as usize) };
            let r = svc.write(w(0), w(1), data);
            let _ = mem::unmap_from(0, va, pages);
            r.map(|n| ipc::Message::new(0).word(n as u64))
        }
        share::READDIR => {
            let path = clean(&text(msg, 2)?)?;
            let start = w(1) as usize;
            let listing = svc.listing(w(0) as usize, &path)?;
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
            svc.unlink(w(0) as usize, &path, w(1) != 0).map(|_| ipc::Message::new(0))
        }
        share::MKDIR => {
            let path = clean(&text(msg, 1)?)?;
            svc.mkdir(w(0) as usize, &path).map(|_| ipc::Message::new(0))
        }
        share::RENAME => {
            let both = text(msg, 1)?;
            let (from, to) = both.split_once('\0').ok_or(EINVAL)?;
            let (from, to) = (clean(from)?, clean(to)?);
            svc.rename(w(0) as usize, &from, &to).map(|_| ipc::Message::new(0))
        }
        share::FSTAT => svc.fstat(w(0)).map(|d| ipc::Message::new(0).word(d[0]).word(d[1]).word(d[2]).word(d[3])),
        share::FLUSH => svc.flush(w(0)).map(|_| ipc::Message::new(0)),
        _ => Err(EINVAL),
    };
    for c in caps {
        let _ = cap::delete(c);
    }
    r
}

fn main(_arg: u64) {
    let mut svc = Service { trees: Vec::new(), opens: Vec::new(), listings: BTreeMap::new() };
    dprintln!("sharefsd: up (SMB2/3 client; writes only under {}/)", share::SCRATCH);
    let mut msg = ipc::recv(SHARE_EP).expect("recv");
    loop {
        let reply = match handle(&mut svc, &msg) {
            Ok(m) => m,
            Err(e) => ipc::Message::new(1).word(e),
        };
        msg = match reply.reply_recv(SHARE_EP) {
            Ok(m) => m,
            Err(_) => ipc::recv(SHARE_EP).expect("recv"),
        };
    }
}
