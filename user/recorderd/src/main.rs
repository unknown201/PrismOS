//! `recorderd`: records cameras without FFmpeg (docs/proposals/2026-11-14-native-recorder.md).
//!
//! For every camera in `<config>/prism-recorder.conf` (written by the Frigate launcher:
//! `# written <unix seconds>`, then `name rtsp://user:password@host/path` per line) a
//! thread holds the RTSP session of the main stream and writes each finished segment to
//! `<media>/spool/<name>@<start>.mp4` on the store, where Frigate's recording maintainer
//! takes it over with a rename. The file is read again every few seconds: cameras follow
//! it, and without the file (the launcher removes it when Frigate records with FFmpeg)
//! nothing is recorded. The spool is bounded here (`trim_spool`). A file written before this start is another start's: the launcher
//! writes it anew each time, and the workload's components start together.
//!
//! It runs as a component of the Frigate workload, so with that workload's service
//! principal: its networks (the LAN at ARG1, the camera VLAN at NETWORK2) and its store tags.
//! Arguments: `config=<store path> media=<store path> tag=<tag>`; `cam=<name>,<url>` (any
//! number) names cameras directly instead of the file, and `keep=<n>` sets how many of a
//! camera's segments the spool keeps, and `share-spool` sends segments to the share spool
//! the manifest names (otherwise the file switches that), for the check fixtures.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use prism_abi::{CapSlot, ProgramInfo, Rights, net, share, slots};
use prism_rec::mp4;
use prism_rec::segment::{Segment, TICKS_PER_SECOND};
use prism_rec::session::Session;
use prism_rt::{cap, dprintln, ipc, mem, sys, thread};
use prism_store::Store;

prism_rt::entry!(main);

const STORE: CapSlot = slots::ARG6;
/// Notification bits of a camera thread: its timer, its connection.
const BIT_TIMER: u64 = 1;
const BIT_NET: u64 = 2;
/// A connection's thread, having taken data, lets this long pass before it takes more:
/// what arrives meanwhile waits in netd's buffer and comes in one read. Woken by every
/// arrival, the ten streams of VM 136's five cameras cost about 3 wake-ups, 6 IPC calls
/// and their cross-CPU signals per packet. The window below holds far more than
/// 10 ms of any of them.
const GATHER_MS: u64 = 10;
const BIT_GATHER: u64 = 4;
/// Receive window asked of netd per camera connection (KiB; netd's default is 128).
const RECV_WINDOW_KIB: u64 = 256;
/// Wake-ups and reads of the camera threads (with data, empty), for the minute's line.
static READS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
/// One bulk receive takes at most this much (netd's receive buffer is 128 KiB).
const RECV_BYTES: usize = 128 << 10;
/// A stream that sends nothing for this long is made again.
const STALL_MS: u64 = 10_000;

#[derive(Clone, PartialEq, Eq)]
struct Camera {
    name: String,
    url: String,
    /// Some: this is the camera's detect stream. It is not recorded; its pictures are
    /// decoded on the card and left for Frigate (`Decoder`).
    detect: Option<Detect>,
}

/// What Frigate wants of a detect stream: pictures of this size, this many a second.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Detect {
    width: u32,
    height: u32,
    fps: u32,
}

/// detectd, when the workload's manifest asks for `gpu-detect` (badged with the workload's
/// principal by procd).
const DETECT: CapSlot = slots::ARG7;
/// The check fixture's argument `fake-pictures`: where the card cannot decode (QEMU), a
/// detect stream's pictures are made up (each byte the picture's number), so the way from
/// here to a Linux program can be checked without a GPU.
static FAKE_PICTURES: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Pictures left for Frigate, and pictures the card refused, for the minute's line.
static DECODED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// A camera's detect stream on the card's decoder (docs/frigate-gpu.md, "the recorder
/// feeds the decoder"): every picture is decoded (later ones refer to it); the ones Frigate
/// wants, `fps` a second scaled to its detect size, are left with detectd under the
/// camera's name, where Frigate's reader fetches them (`linux::gpu_detect::PICTURE_GET`).
struct Decoder {
    /// 0: made up (FAKE_PICTURES).
    session: u64,
    /// The stream's parser: the camera's bytes are parsed here, and gpud gets the records
    /// it makes (audit F8; gpud parses nothing).
    stream: prism_h264::client::Stream,
    frame: CapSlot,
    va: u64,
    pages: u64,
    picture_at: usize,
    spec: Detect,
    /// When the next picture is due (uptime, microseconds).
    due: u64,
    count: u64,
    refused: u64,
    left: u64,
}

fn detect_call(m: ipc::Message) -> Result<ipc::Reply, String> {
    let r = m.call(DETECT).map_err(|e| format!("detectd: {e:?}"))?;
    if r.label() != 0 {
        let mut text = [0u8; prism_abi::detect::MAX_BYTES];
        let n = r.bytes_at(0, &mut text);
        return Err(format!("{} (errno {})", core::str::from_utf8(&text[..n]).unwrap_or("?"), r.label()));
    }
    Ok(r)
}

impl Decoder {
    fn open(spec: Detect) -> Result<Decoder, String> {
        let session = match detect_call(ipc::Message::new(prism_abi::detect::DECODE_OPEN)) {
            Ok(r) if r.word(0) != 0 => r.word(0),
            Ok(_) => return Err(String::from("the decoder gave no session")),
            Err(_) if FAKE_PICTURES.load(Ordering::Relaxed) => 0,
            Err(e) => return Err(e),
        };
        Ok(Decoder { session, stream: prism_h264::client::Stream::new(), frame: 0, va: 0, pages: 0, picture_at: 0, spec, due: 0, count: 0, refused: 0, left: 0 })
    }

    fn picture_len(&self) -> usize {
        self.spec.width as usize * self.spec.height as usize * 3 / 2
    }

    /// One picture of the stream, as the camera sent it. Err: the card refused it (the
    /// session then waits for the stream's next key picture).
    fn picture(&mut self, name: &str, unit: &[u8]) -> Result<(), String> {
        if unit.is_empty() || unit.len() > prism_abi::linux::gpu_detect::DECODE_MAX_UNIT {
            return Err(format!("a picture of {} bytes", unit.len()));
        }
        let picture_len = self.picture_len();
        // The unit made the record gpud decodes. None: no picture in it, or before the
        // stream's first key picture; nothing is sent.
        let record = if self.session == 0 {
            None
        } else {
            match self.stream.unit(unit) {
                Ok(Some(record)) => Some(record),
                Ok(None) => return Ok(()),
                Err(e) => {
                    self.stream.failed();
                    self.refused += 1;
                    return Err(e);
                }
            }
        };
        let len = record.as_ref().map_or(unit.len(), |r| r.len());
        if self.pages == 0 || len > self.picture_at {
            // Room for records twice this one's size (key pictures are the large ones).
            let picture_at = (len * 2).clamp(512 << 10, prism_abi::linux::gpu_detect::DECODE_MAX_UNIT * 2).div_ceil(4096) * 4096;
            let pages = ((picture_at + picture_len) as u64).div_ceil(4096);
            let (frame, va) = mem::alloc_mapped(pages).map_err(|e| format!("frame: {e:?}"))?;
            self.release();
            (self.frame, self.va, self.pages, self.picture_at) = (frame, va, pages, picture_at);
        }
        let now = sys::uptime_us();
        let wanted = now >= self.due;
        // SAFETY: `pages` pages are mapped read-write at `va` until `release`; the unit and
        // the picture after it fit (sized just above).
        let bytes = unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, self.pages as usize * 4096) };
        self.count += 1;
        let written = if let Some(record) = record {
            record.write(&mut bytes[..self.picture_at]).ok_or("a record larger than its frame")?;
            let r = detect_call(
                ipc::Message::new(prism_abi::detect::DECODE)
                    .word(self.session)
                    .word(len as u64)
                    .word(self.picture_at as u64)
                    .word(self.spec.width as u64)
                    .word(self.spec.height as u64)
                    .word(wanted as u64)
                    .cap(self.frame),
            )
            .inspect_err(|_| {
                // What follows cannot refer to this picture: wait for the next key picture.
                self.stream.failed();
                self.refused += 1;
            })?;
            r.word(0) != 0 && wanted && (r.word(4), r.word(5)) == (self.spec.width as u64, self.spec.height as u64)
        } else {
            bytes[self.picture_at..self.picture_at + picture_len].fill(self.count as u8);
            wanted
        };
        if written {
            detect_call(
                ipc::Message::new(prism_abi::detect::PICTURE_PUT)
                    .word(0)
                    .word(self.picture_at as u64)
                    .word(self.spec.width as u64)
                    .word(self.spec.height as u64)
                    .bytes(name.as_bytes())
                    .cap(self.frame),
            )?;
            self.left += 1;
            DECODED[0].fetch_add(1, Ordering::Relaxed);
            // The next one is due a period after this one was; a stream that fell behind
            // does not make up for it with a burst.
            let period = 1_000_000 / self.spec.fps.max(1) as u64;
            self.due = (self.due + period).max(now.saturating_sub(period));
        }
        Ok(())
    }

    fn release(&mut self) {
        if self.pages != 0 {
            let _ = mem::unmap_from(0, self.va, self.pages);
            let _ = cap::delete(self.frame);
            self.pages = 0;
        }
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        if self.session != 0 {
            let _ = ipc::Message::new(prism_abi::detect::DECODE_CLOSE).word(self.session).call(DETECT);
        }
        self.release();
    }
}

struct Setup {
    media: String,
    tag: String,
    /// The workload's networks: (endpoint, address, prefix length), the first one first.
    networks: Vec<(CapSlot, u32, u32)>,
}


/// sharefsd, when the workload's manifest asks for `share`.
const SHAREFS: CapSlot = slots::ARG4;

/// Finished segments go to the share spool, straight into the folder Frigate keeps its
/// recordings in (so taking one over is a rename on the share), when the launcher says
/// Frigate takes them from there (a `spool ...` line in the configuration file). Without
/// it they go to the store spool, and Frigate copied each one to the share (read back from
/// the store, written over SMB by Python through linuxd: most of the node's CPU with five
/// cameras, 2026-11-16).
///
/// Where on which share is never the file's to say: the component's manifest names it
/// (`mounts = ["spool=share:<record>/<path>"]`, in a share the component declares rw),
/// procd checks it against the record and the policy, and sharefsd hands it over by its
/// label (share::MOUNT `spool`). The launcher's line only switches it on.
static SHARE_SPOOL: spin::Mutex<bool> = spin::Mutex::new(false);
/// sharefsd's tree for the spool and the spool's folder in it, once asked; and whether the
/// folder was made.
#[derive(Clone)]
struct ShareSpool {
    tree: u64,
    dir: String,
}
static SHARE_TREE: spin::Mutex<Option<(ShareSpool, bool)>> = spin::Mutex::new(None);

fn share_call(m: ipc::Message) -> Result<ipc::Reply, String> {
    let r = m.call(SHAREFS).map_err(|e| format!("sharefsd: {e:?}"))?;
    if r.label() != 0 {
        return Err(format!("share: errno {}", r.word(0)));
    }
    Ok(r)
}

/// The spool's tree and folder, asked of sharefsd (and the folder made) the first time.
/// No `spool` mount in the manifest: an error for every segment, said once a minute.
fn share_tree() -> Result<ShareSpool, String> {
    let mut t = SHARE_TREE.lock();
    if let Some((spool, made)) = t.as_mut() {
        if !*made {
            let _ = share_call(ipc::Message::new(share::MKDIR).word(spool.tree).bytes(spool.dir.as_bytes()));
            *made = true;
        }
        return Ok(spool.clone());
    }
    let r = share_call(ipc::Message::new(share::MOUNT).bytes(b"spool"))
        .map_err(|e| format!("the share spool: {e} (the manifest names none: mounts = [\"spool=share:<record>/<path>\"], in a share this component declares rw)"))?;
    let mut buf = [0u8; prism_abi::IPC_DATA_BYTES];
    let n = r.bytes_at(1, &mut buf);
    let spool = ShareSpool { tree: r.word(0), dir: String::from_utf8_lossy(&buf[..n]).into_owned() };
    dprintln!("recorderd: the share spool is {} in the manifest's share", spool.dir);
    let _ = share_call(ipc::Message::new(share::MKDIR).word(spool.tree).bytes(spool.dir.as_bytes()));
    *t = Some((spool.clone(), true));
    Ok(spool)
}

/// A finished segment into the share spool: written as `<name>.part`, then renamed, so
/// Frigate never sees half of one.
fn share_put(name: &str, bytes: &[u8]) -> Result<(), String> {
    let spool = share_tree()?;
    let tree = spool.tree;
    let part = format!("{}/{name}.part", spool.dir);
    // The frame first: when there is no memory for it nothing has been opened yet. (It was
    // made after the open, and a failure there left the handle open and an empty `.part`
    // behind: VM 136, 2026-11-22, with the workload's memory budget used up, 16,384 of
    // them, until sharefsd had no handle left and Frigate choked on the folder.)
    const CHUNK: usize = 1 << 20;
    let pages = (bytes.len().min(CHUNK) as u64).div_ceil(4096).max(1);
    let (frame, va) = mem::alloc_mapped(pages).map_err(|e| format!("frame: {e:?}"))?;
    let release = || {
        let _ = mem::unmap_from(0, va, pages);
        let _ = cap::delete(frame);
    };
    let open = || share_call(ipc::Message::new(share::OPEN).word(tree as u64).word(share::OPEN_WRITE | share::OPEN_CREATE | share::OPEN_TRUNC).bytes(part.as_bytes()));
    let r = match open() {
        Ok(r) => r,
        // The spool folder went: Frigate removes empty folders under its recordings
        // (VM 136, 2026-11-16: every segment failed with ENOENT until a restart). Made again.
        Err(e) if e.ends_with("errno 2") => {
            let _ = share_call(ipc::Message::new(share::MKDIR).word(tree).bytes(spool.dir.as_bytes()));
            match open() {
                Ok(r) => r,
                Err(e) => {
                    release();
                    return Err(e);
                }
            }
        }
        Err(e) => {
            release();
            return Err(e);
        }
    };
    let handle = r.word(0);
    let mut at = 0;
    let written = (|| {
        while at < bytes.len() {
            let n = (bytes.len() - at).min(CHUNK);
            // SAFETY: `pages` pages are mapped read-write at va until the unmap below.
            unsafe { core::ptr::copy_nonoverlapping(bytes[at..].as_ptr(), va as *mut u8, n) };
            let k = share_call(ipc::Message::new(share::WRITE_FRAME).word(handle).word(at as u64).word(n as u64).word(0).cap(frame))?.word(0) as usize;
            if k == 0 {
                return Err(String::from("the share took nothing"));
            }
            at += k;
        }
        Ok(())
    })();
    release();
    let closed = share_call(ipc::Message::new(share::CLOSE).word(handle));
    let done = written.and(closed.map(|_| ())).and_then(|()| {
        let both = format!("{part}\0{}/{name}.mp4", spool.dir);
        share_call(ipc::Message::new(share::RENAME).word(tree as u64).bytes(both.as_bytes())).map(|_| ())
    });
    if done.is_err() {
        // Half a segment is nothing: not left in the folder Frigate lists.
        let _ = share_call(ipc::Message::new(share::UNLINK).word(tree).word(0).bytes(part.as_bytes()));
    }
    done
}

/// The share spool's segments over `keep` per camera, oldest first, deleted (nobody took
/// them: Frigate is not running).
fn trim_share_spool(keep: usize) -> usize {
    let Ok(spool) = share_tree() else { return 0 };
    let tree = spool.tree;
    let mut names = Vec::new();
    let mut from = 0u64;
    loop {
        let Ok(r) = share_call(ipc::Message::new(share::READDIR).word(tree).word(from).bytes(spool.dir.as_bytes())) else { return 0 };
        let mut buf = [0u8; prism_abi::IPC_DATA_BYTES];
        let n = r.bytes_at(1, &mut buf);
        for line in core::str::from_utf8(&buf[..n]).unwrap_or("").lines() {
            let mut f = line.splitn(4, ' ');
            if let (Some("f"), Some(_), Some(_), Some(name)) = (f.next(), f.next(), f.next(), f.next())
                && name.ends_with(".mp4")
                && name.contains('@')
            {
                names.push(name.to_string());
            }
        }
        from = r.word(0);
        if from == 0 {
            break;
        }
    }
    names.sort_by(|a, b| b.cmp(a));
    let (mut deleted, mut camera, mut seen) = (0, String::new(), 0);
    for name in &names {
        let cam = name.split('@').next().unwrap_or("");
        if cam != camera {
            camera = cam.to_string();
            seen = 0;
        }
        seen += 1;
        if seen > keep && share_call(ipc::Message::new(share::UNLINK).word(tree).word(0).bytes(format!("{}/{name}", spool.dir).as_bytes())).is_ok() {
            deleted += 1;
        }
    }
    deleted
}

/// Whether the configuration file switches the share spool on (a `spool ...` line; what
/// it names is not used: see SHARE_SPOOL).
fn share_spool_of(text: &str) -> bool {
    text.lines().any(|l| l.trim().starts_with("spool "))
}

static SETUP: spin::Once<Setup> = spin::Once::new();
/// The cameras to record, by thread: a thread whose camera here is no longer the one it
/// records ends that session and takes the new one (None: nothing to record).
static CAMERAS: spin::Mutex<Vec<Option<Camera>>> = spin::Mutex::new(Vec::new());

fn camera_of(index: usize) -> Option<Camera> {
    CAMERAS.lock().get(index).cloned().flatten()
}
/// Segments and bytes stored, connections made (the minute's line).
static STORED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

fn sleep(ntf: CapSlot, ms: u64) {
    let _ = ipc::timer_set(ntf, ms, BIT_TIMER);
    let _ = ipc::wait(ntf);
}

fn ipv4(s: &str) -> Option<u32> {
    let mut ip = 0u32;
    let mut n = 0;
    for p in s.split('.') {
        ip = ip << 8 | p.parse::<u8>().ok()? as u32;
        n += 1;
    }
    (n == 4).then_some(ip)
}

fn dotted(ip: u32) -> String {
    format!("{}.{}.{}.{}", ip >> 24, ip >> 16 & 255, ip >> 8 & 255, ip & 255)
}

/// An endpoint's address and prefix length, once its interface has one.
fn network_info(ep: CapSlot) -> Option<(u32, u32)> {
    let r = ipc::Message::new(net::INFO).call(ep).ok()?;
    (r.label() == 0 && r.word(1) != 0).then(|| (r.word(1) as u32, r.word(2) as u32))
}

/// The network a connection to `ip` leaves through: the one whose subnet holds it, else
/// the first (which has the default route).
fn network_for(ip: u32) -> CapSlot {
    let setup = SETUP.get().unwrap();
    let mask = |prefix: u32| if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32)) };
    setup.networks.iter().find(|(_, own, prefix)| ip & mask(*prefix) == own & mask(*prefix)).or(setup.networks.first()).map(|n| n.0).unwrap_or(slots::ARG1)
}

/// A name's address, asked on the first network (the LAN's DNS knows the cameras).
fn resolve(host: &str, ntf: CapSlot) -> Result<u32, String> {
    if let Some(ip) = ipv4(host) {
        return Ok(ip);
    }
    let ep = SETUP.get().unwrap().networks.first().map(|n| n.0).unwrap_or(slots::ARG1);
    let r = ipc::Message::new(net::DNS_QUERY).bytes(host.as_bytes()).call(ep).map_err(|e| format!("netd: {e:?}"))?;
    if r.label() != 0 {
        return Err(format!("cannot look {host} up (no DNS server on the network?)"));
    }
    let id = r.word(0);
    let deadline = sys::uptime_ms() + 10_000;
    loop {
        let r = ipc::Message::new(net::DNS_RESULT).word(id).call(ep).map_err(|e| format!("netd: {e:?}"))?;
        match r.label() {
            0 if r.word(0) > 0 => return Ok(r.word(1) as u32),
            0 | 1 => return Err(format!("{host}: no such name")),
            _ if sys::uptime_ms() > deadline => return Err(format!("{host}: the DNS server did not answer")),
            _ => sleep(ntf, 50),
        }
    }
}

/// One TCP connection through netd, with a frame for bulk receives.
struct Tcp {
    ep: CapSlot,
    h: u64,
    frame: CapSlot,
    va: u64,
}

impl Tcp {
    /// Connect and wait until the connection is up (10 s).
    fn open(ep: CapSlot, ip: u32, port: u16, ntf: CapSlot, frame: (CapSlot, u64)) -> Result<Tcp, String> {
        let r = ipc::Message::new(net::TCP_CONNECT).word(ip as u64).word(port as u64).word(0).word(RECV_WINDOW_KIB).call(ep).map_err(|e| format!("netd: {e:?}"))?;
        if r.label() != 0 {
            return Err(format!("cannot connect to {}:{port}", dotted(ip)));
        }
        let t = Tcp { ep, h: r.word(0), frame: frame.0, va: frame.1 };
        if let Ok(c) = cap::copy(0, ntf, 0, Rights::SEND) {
            let _ = ipc::Message::new(net::TCP_SUBSCRIBE).word(t.h).word(BIT_NET).cap(c).call(ep);
        }
        let deadline = sys::uptime_ms() + 10_000;
        loop {
            match ipc::Message::new(net::TCP_INFO).word(t.h).call(ep) {
                Ok(r) if r.label() == 0 && r.word(0) & net::READY_SEND != 0 => return Ok(t),
                Ok(r) if r.label() == 0 && r.word(0) & net::READY_ERROR == 0 && sys::uptime_ms() < deadline => sleep(ntf, 20),
                _ => return Err(format!("{}:{port} does not answer", dotted(ip))),
            }
        }
    }

    fn send(&self, mut data: &[u8], ntf: CapSlot) -> Result<(), String> {
        let deadline = sys::uptime_ms() + 5_000;
        while !data.is_empty() {
            let r = ipc::Message::new(net::TCP_SEND).word(self.h).bytes(&data[..data.len().min(net::MAX_BYTES - 16)]).call(self.ep).map_err(|e| format!("netd: {e:?}"))?;
            if r.label() != 0 {
                return Err(String::from("the connection broke while sending"));
            }
            let n = r.word(0) as usize;
            if n == 0 {
                if sys::uptime_ms() > deadline {
                    return Err(String::from("the camera takes no data"));
                }
                sleep(ntf, 20);
            }
            data = &data[n..];
        }
        Ok(())
    }

    /// Everything netd holds for the connection, in one call: the bytes (empty: nothing
    /// yet), whether the camera closed and whether more is waiting already.
    fn recv(&self) -> Result<(&[u8], bool, bool), String> {
        let r = ipc::Message::new(net::TCP_RECV_FRAME).word(self.h).word(RECV_BYTES as u64).word(0).word(1).cap(self.frame).call(self.ep).map_err(|e| format!("netd: {e:?}"))?;
        if r.label() != 0 {
            return Err(String::from("the connection broke"));
        }
        let n = (r.word(1) as usize).min(RECV_BYTES);
        // SAFETY: the frame is RECV_BYTES long and mapped at `va` for this thread's life;
        // netd wrote its first n bytes before it replied.
        let data = unsafe { core::slice::from_raw_parts(self.va as *const u8, n) };
        READS[if n == 0 { 2 } else { 1 }].fetch_add(1, Ordering::Relaxed);
        let more = (r.word(0) >> 8) & net::READY_RECV != 0;
        Ok((data, n == 0 && r.word(0) & 0xff == net::TCP_FINISHED, more))
    }
}

impl Drop for Tcp {
    fn drop(&mut self) {
        let _ = ipc::Message::new(net::TCP_CLOSE).word(self.h).call(self.ep);
    }
}

/// `YYYYmmddHHMMSS+0000` (Frigate's cache name format) for a Unix time in seconds.
fn stamp(unix: u64) -> String {
    let (days, rest) = (unix / 86_400, unix % 86_400);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}{:02}{:02}{:02}+0000", rest / 3600, rest % 3600 / 60, rest % 60)
}

/// Write a finished segment to the spool: under a `.part` name first, then renamed, so a
/// file named `.mp4` is whole.
fn store_segment(camera: &Camera, segment: &Segment) -> Result<usize, String> {
    let setup = SETUP.get().unwrap();
    let bytes = mp4::write(segment).map_err(|e| format!("{e:?}"))?;
    // The segment's first frame arrived its length ago (to the nearest second).
    let length_ms = segment.ticks() * 1000 / TICKS_PER_SECOND as u64;
    let start = (sys::wall_ms().saturating_sub(length_ms) + 500) / 1000;
    let spool = *SHARE_SPOOL.lock();
    if spool {
        share_put(&format!("{}@{}", camera.name, stamp(start)), &bytes)?;
        STORED[0].fetch_add(1, Ordering::Relaxed);
        STORED[1].fetch_add(bytes.len() as u64, Ordering::Relaxed);
        return Ok(bytes.len());
    }
    let name = format!("{}/spool/{}@{}", setup.media, camera.name, stamp(start));
    let store = Store(STORE);
    let part = format!("{name}.part");
    // Tagged `linux` as Frigate's own files are: Frigate takes the segment over (a rename
    // into its recordings, or a copy to a share and an unlink), and linuxd deletes a node
    // that lost its last name only when it is a Linux program's. Without the tag every
    // segment moved to a share stayed in the store, nameless, until the quota was full
    // (nine minutes of five cameras, 2026-11-15).
    store.put(&[setup.tag.as_str(), "linux"], Some(&part), true, &bytes).map_err(|e| format!("store: {e}"))?;
    store.alias_move(&part, &format!("{name}.mp4"), true).map_err(|e| format!("store: {e}"))?;
    STORED[0].fetch_add(1, Ordering::Relaxed);
    STORED[1].fetch_add(bytes.len() as u64, Ordering::Relaxed);
    Ok(bytes.len())
}

/// One connection's life: from the first request until it fails or stalls.
fn record(index: usize, camera: &Camera, ntf: CapSlot, frame: (CapSlot, u64)) -> Result<(), String> {
    let mut session = Session::new(&camera.url).ok_or("not an rtsp:// URL")?;
    let mut said_resync = 0u64;
    // A detect stream: the decoder first (without it there is nothing to connect for).
    let mut decoder = match camera.detect {
        Some(spec) => Some(Decoder::open(spec).map_err(|e| format!("no video decoder: {e}"))?),
        None => None,
    };
    if decoder.is_some() {
        session.record = false;
        session.pictures = Some(Vec::new());
    }
    let ip = resolve(session.host(), ntf)?;
    let tcp = Tcp::open(network_for(ip), ip, session.port(), ntf, frame)?;
    STORED[2].fetch_add(1, Ordering::Relaxed);
    let mut out = Vec::new();
    session.start(&mut out);
    tcp.send(&out, ntf)?;
    let (mut last_data, mut last_alive) = (sys::uptime_ms(), sys::uptime_ms());
    let mut timer_pending = false;
    let mut said_playing = false;
    let mut segments = Vec::new();
    loop {
        // Take all there is; then sleep until netd says more came, a second at most.
        READS[0].fetch_add(1, Ordering::Relaxed);
        let mut took = false;
        loop {
            let (data, finished, more) = tcp.recv()?;
            if finished {
                if let Some(s) = session.finish() {
                    let _ = store_segment(camera, &s);
                }
                return Err(String::from("the camera closed the connection"));
            }
            if data.is_empty() {
                break;
            }
            took = true;
            last_data = sys::uptime_ms();
            out.clear();
            let resyncs = session.resyncs;
            if let Err(e) = session.received(data, &mut out, &mut segments) {
                return Err(e.0);
            }
            // The stream lost its framing and found it again: said at most once a minute.
            if session.resyncs != resyncs {
                let now = sys::uptime_ms();
                if now.saturating_sub(said_resync) >= 60_000 {
                    said_resync = now;
                    dprintln!("recorderd: {}: the stream lost its framing and found it again ({} times this session, {} bytes skipped)", camera.name, session.resyncs, session.skipped);
                }
            }
            if !out.is_empty() {
                tcp.send(&out, ntf)?;
            }
            for s in segments.drain(..) {
                if let Err(e) = store_segment(camera, &s) {
                    dprintln!("recorderd: {}: a segment was not stored: {e}", camera.name);
                }
            }
            if let Some(d) = &mut decoder {
                let pictures = core::mem::take(session.pictures.get_or_insert_with(Vec::new));
                for (_, unit) in &pictures {
                    if let Err(e) = d.picture(&camera.name, unit) {
                        DECODED[1].fetch_add(1, Ordering::Relaxed);
                        // A stream the card cannot take is refused at every picture:
                        // Frigate's reader then decodes it with FFmpeg, as before.
                        if d.left == 0 && d.refused >= 30 {
                            return Err(format!("the decoder refuses this stream ({e})"));
                        }
                        if d.refused.is_power_of_two() {
                            dprintln!("recorderd: {} (detect): a picture was not decoded ({e}); {} so far", camera.name, d.refused);
                        }
                    }
                }
            }
            // netd said nothing more is waiting: no empty read to find that out (what
            // comes later signals the notification, and the wait below returns at once).
            if !more {
                break;
            }
        }
        if session.playing() && !said_playing {
            said_playing = true;
            let codec = session.video().map(|v| v.codec);
            match &decoder {
                Some(d) if codec != Some(prism_rec::Codec::H264) => {
                    let _ = d;
                    return Err(format!("its detect stream is {codec:?}, which the card's decoder here does not take"));
                }
                Some(d) => dprintln!(
                    "recorderd: {} (detect): decoding {codec:?} from {} on the GPU{}, {}x{} at {} a second for Frigate",
                    camera.name, dotted(ip), if d.session == 0 { " (made-up pictures: no decoder here)" } else { "" }, d.spec.width, d.spec.height, d.spec.fps
                ),
                None => dprintln!("recorderd: {}: recording {codec:?} from {}", camera.name, dotted(ip)),
            }
        }
        if camera_of(index).as_ref() != Some(camera) {
            // No longer this thread's camera: what is recorded so far is kept.
            if let Some(s) = session.finish() {
                let _ = store_segment(camera, &s);
            }
            out.clear();
            session.teardown(&mut out);
            let _ = tcp.send(&out, ntf);
            return Ok(());
        }
        let now = sys::uptime_ms();
        if now.saturating_sub(last_data) > STALL_MS {
            if let Some(s) = session.finish() {
                let _ = store_segment(camera, &s);
            }
            return Err(format!("nothing arrived for {} s", STALL_MS / 1000));
        }
        if session.playing() && now.saturating_sub(last_alive) >= session.keep_alive_every() as u64 * 1000 {
            last_alive = now;
            out.clear();
            session.keep_alive(&mut out);
            tcp.send(&out, ntf)?;
        }
        if !timer_pending {
            let _ = ipc::timer_set(ntf, 1000, BIT_TIMER);
            timer_pending = true;
        }
        // Data came: gather for GATHER_MS before the next read, whatever netd signals
        // meanwhile (the second's timer is kept count of here as well).
        // Nothing signalled while gathering: no read to find nothing, the wait below.
        let mut seen = 0;
        if took && GATHER_MS != 0 && ipc::timer_set(ntf, GATHER_MS, BIT_GATHER).is_ok() {
            loop {
                let bits = ipc::wait(ntf).unwrap_or(BIT_GATHER | BIT_NET);
                seen |= bits;
                if bits & BIT_TIMER != 0 {
                    timer_pending = false;
                }
                if bits & BIT_GATHER != 0 {
                    break;
                }
            }
            if seen & BIT_NET != 0 {
                continue;
            }
        }
        if ipc::wait(ntf).unwrap_or(0) & BIT_TIMER != 0 {
            timer_pending = false;
        }
    }
}

extern "C" fn camera_thread(index: u64) -> ! {
    let index = index as usize;
    let ntf = ipc::notification_create().expect("notification");
    let frame = mem::alloc_mapped((RECV_BYTES / 4096) as u64).expect("receive frame");
    let mut backoff = 1_000;
    loop {
        let Some(camera) = camera_of(index) else {
            sleep(ntf, 2_000);
            backoff = 1_000;
            continue;
        };
        let started = sys::uptime_ms();
        match record(index, &camera, ntf, frame) {
            Ok(()) => {
                dprintln!("recorderd: {}: no longer recorded as configured before", camera.name);
                backoff = 1_000;
                continue;
            }
            Err(e) => dprintln!("recorderd: {}{}: {e}; again in {} s", camera.name, if camera.detect.is_some() { " (detect)" } else { "" }, backoff / 1000),
        }
        // A session that held for a minute starts over at once the next time.
        if sys::uptime_ms().saturating_sub(started) > 60_000 {
            backoff = 1_000;
        }
        // Wait in steps, so a changed configuration is taken up soon.
        let until = sys::uptime_ms() + backoff;
        while sys::uptime_ms() < until && camera_of(index).as_ref() == Some(&camera) {
            sleep(ntf, 1_000);
        }
        backoff = (backoff * 2).min(30_000);
    }
}

/// A camera's segments the spool keeps at most (five minutes): Frigate takes each within
/// seconds, and its own cleanup knows only what it took.
const SPOOL_KEEP: usize = 30;

/// Bound the spool: of each camera's files there (names sort by time) the newest
/// `SPOOL_KEEP` stay, older ones are deleted. Without this a Frigate that stopped taking
/// segments would let them fill the workload's quota. Returns how many were deleted.
fn trim_spool(store: &Store, media: &str, keep: usize) -> usize {
    let Ok(mut entries) = store.list(&format!("{media}/spool")) else { return 0 };
    entries.retain(|e| !e.folder && e.name.contains('@'));
    entries.sort_by(|a, b| b.name.cmp(&a.name));
    let (mut deleted, mut camera, mut seen) = (0, String::new(), 0);
    for e in &entries {
        let name = e.name.split('@').next().unwrap_or("");
        if name != camera {
            camera = name.to_string();
            seen = 0;
        }
        seen += 1;
        if seen > keep && store.delete(e.id).is_ok() {
            deleted += 1;
        }
    }
    deleted
}

/// The cameras of the launcher's file. None: no file, or one written before `since`
/// (unix seconds): another start's.
fn cameras_of(text: &str, since: u64) -> Option<Vec<Camera>> {
    let written: u64 = text.lines().find_map(|l| l.trim().strip_prefix("# written "))?.trim().parse().ok()?;
    if written < since {
        return None;
    }
    Some(
        text.lines()
            .filter_map(|l| l.trim().split_once(char::is_whitespace))
            .filter(|(name, _)| !name.starts_with('#') && *name != "spool")
            .filter_map(|(name, rest)| match name {
                // `detect <camera> <width> <height> <fps> <url>`: the camera's detect stream.
                "detect" => {
                    let mut f = rest.split_whitespace();
                    let (name, width, height, fps, url) = (f.next()?, f.next()?.parse().ok()?, f.next()?.parse().ok()?, f.next()?.parse().ok()?, f.next()?);
                    let fits = width > 0 && height > 0 && width % 2 == 0 && height % 2 == 0 && (width as usize * height as usize * 3 / 2) <= prism_abi::detect::PICTURE_MAX_BYTES;
                    fits.then(|| Camera { name: name.to_string(), url: url.to_string(), detect: Some(Detect { width, height, fps }) })
                }
                _ => Some(Camera { name: name.to_string(), url: rest.trim().to_string(), detect: None }),
            })
            .collect(),
    )
}

fn main(_arg: u64) {
    let info = ProgramInfo::current();
    let arg = |key: &str| info.args().split_whitespace().find_map(|a| a.strip_prefix(key).map(|v| v.to_string()));
    let (Some(media), Some(tag)) = (arg("media="), arg("tag=")) else {
        dprintln!("recorderd: arguments: media=<store path> tag=<tag> and config=<store path> or cam=<name>,<url>...");
        return;
    };
    let ntf = ipc::notification_create().expect("notification");
    let keep = arg("keep=").and_then(|k| k.parse().ok()).unwrap_or(SPOOL_KEEP);
    let store = Store(STORE);
    // Cameras named in the arguments (the check fixture), else the file the Frigate
    // launcher writes when it starts.
    let fixed: Vec<Camera> = info
        .args()
        .split_whitespace()
        .filter_map(|a| a.strip_prefix("cam=")?.split_once(','))
        .map(|(name, url)| Camera { name: name.to_string(), url: url.to_string(), detect: None })
        .chain(
            // `detect=<name>,<width>x<height>,<fps>,<url>` (the check fixture).
            info.args().split_whitespace().filter_map(|a| {
                let mut f = a.strip_prefix("detect=")?.splitn(4, ',');
                let (name, size, fps, url) = (f.next()?, f.next()?, f.next()?.parse().ok()?, f.next()?);
                let (width, height) = size.split_once('x')?;
                Some(Camera { name: name.to_string(), url: url.to_string(), detect: Some(Detect { width: width.parse().ok()?, height: height.parse().ok()?, fps }) })
            }),
        )
        .collect();
    if info.args().split_whitespace().any(|a| a == "fake-pictures") {
        FAKE_PICTURES.store(true, Ordering::Relaxed);
    }
    let config = arg("config=").map(|c| format!("{c}/prism-recorder.conf"));
    if info.args().split_whitespace().any(|a| a == "share-spool") {
        *SHARE_SPOOL.lock() = true;
    }
    if fixed.is_empty() && config.is_none() {
        dprintln!("recorderd: neither config= nor cam= given");
        return;
    }
    // The launcher starts when this does (give or take the clocks' rounding).
    let since = (sys::wall_ms() / 1000).saturating_sub(5);
    // The workload's networks, once their interfaces have addresses (DHCP): 30 s at most.
    let mut networks = Vec::new();
    let deadline = sys::uptime_ms() + 30_000;
    for ep in [slots::ARG1, slots::NETWORK2] {
        loop {
            match network_info(ep) {
                Some((ip, prefix)) => {
                    networks.push((ep, ip, prefix));
                    break;
                }
                None if sys::uptime_ms() < deadline && ep == slots::ARG1 => sleep(ntf, 500),
                None => break,
            }
        }
    }
    let _ = store.mkdir(&format!("{media}/spool"));
    // Segments from before they were tagged `linux`: nameless, never to be read again.
    if let Ok(ids) = store.find(&tag) {
        let mut dropped = 0;
        for id in ids {
            if let Ok(stat) = store.stat(id)
                && stat.aliases.is_empty()
                && !stat.has("linux")
                && store.delete(id).is_ok()
            {
                dropped += 1;
            }
        }
        if dropped != 0 {
            dprintln!("recorderd: {dropped} segment(s) without a name deleted from the store");
        }
    }
    dprintln!("recorderd: network(s) {}", networks.iter().map(|n| format!("{}/{}", dotted(n.1), n.2)).collect::<Vec<_>>().join(" "));
    SETUP.call_once(|| Setup { media, tag, networks });
    let mut threads = 0;
    let mut current: Option<Vec<Camera>> = None;
    // The minute's line: what was stored.
    let mut last = [0u64; 3];
    let mut next_line = sys::uptime_ms() + 60_000;
    loop {
        // What to record now. A read that failed changes nothing.
        let wanted = match &config {
            _ if !fixed.is_empty() => Some(fixed.clone()),
            Some(path) => match store.read_path(path) {
                Ok(Some(bytes)) => {
                    let text = String::from_utf8_lossy(&bytes);
                    let cameras = cameras_of(&text, since);
                    // The spool the launcher named (none: the store spool), with this start's file.
                    let spool = cameras.is_some() && share_spool_of(&text);
                    let mut current_spool = SHARE_SPOOL.lock();
                    if *current_spool != spool {
                        if spool {
                            dprintln!("recorderd: segments go to the share spool (the manifest's `spool` mount)");
                        } else {
                            dprintln!("recorderd: segments go to the store spool");
                        }
                        *current_spool = spool;
                    }
                    Some(cameras.unwrap_or_default())
                }
                Ok(None) => Some(Vec::new()),
                Err(_) => None,
            },
            None => None,
        };
        if let Some(wanted) = wanted
            && current.as_ref() != Some(&wanted)
        {
            let named = |detect: bool| wanted.iter().filter(|c| c.detect.is_some() == detect).map(|c| c.name.as_str()).collect::<Vec<_>>().join(" ");
            dprintln!("recorderd: {} camera(s) to record: {}", wanted.iter().filter(|c| c.detect.is_none()).count(), named(false));
            if wanted.iter().any(|c| c.detect.is_some()) {
                dprintln!("recorderd: {} detect stream(s) to decode for Frigate: {}", wanted.iter().filter(|c| c.detect.is_some()).count(), named(true));
            }
            {
                let mut cameras = CAMERAS.lock();
                let slots = wanted.len().max(cameras.len());
                *cameras = (0..slots).map(|i| wanted.get(i).cloned()).collect();
            }
            while threads < wanted.len() {
                if thread::spawn(camera_thread, threads as u64).is_err() {
                    dprintln!("recorderd: no thread for camera {threads}");
                    break;
                }
                threads += 1;
            }
            current = Some(wanted);
        }
        sleep(ntf, 5_000);
        if sys::uptime_ms() >= next_line {
            next_line += 60_000;
            let spool = *SHARE_SPOOL.lock();
            let trimmed = if spool { trim_share_spool(keep) } else { trim_spool(&store, &SETUP.get().unwrap().media, keep) };
            if trimmed != 0 {
                dprintln!("recorderd: {trimmed} segment(s) nobody took deleted from the spool (it keeps {keep} per camera)");
            }
            let now = [STORED[0].load(Ordering::Relaxed), STORED[1].load(Ordering::Relaxed), STORED[2].load(Ordering::Relaxed)];
            if current.as_ref().is_some_and(|c| !c.is_empty()) || now[0] != last[0] {
                dprintln!("recorderd: in 60 s: {} segment(s), {} KiB stored, {} connection(s) made", now[0] - last[0], (now[1] - last[1]) >> 10, now[2] - last[2]);
            }
            last = now;
            let reads = [READS[0].swap(0, Ordering::Relaxed), READS[1].swap(0, Ordering::Relaxed), READS[2].swap(0, Ordering::Relaxed)];
            if reads[0] != 0 {
                dprintln!("recorderd: in 60 s: camera threads woke {} times and read {} times with data, {} empty", reads[0], reads[1], reads[2]);
            }
            let decoded = [DECODED[0].swap(0, Ordering::Relaxed), DECODED[1].swap(0, Ordering::Relaxed)];
            if decoded != [0, 0] {
                dprintln!("recorderd: in 60 s: {} picture(s) left for Frigate, {} not decoded", decoded[0], decoded[1]);
            }
        }
    }
}
