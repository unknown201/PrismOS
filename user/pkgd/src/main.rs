//! `pkgd`: the package manager (spec Section 5.6). Stage 3a.
//!
//! Fetches `index.txt` and package archives from the repository over HTTP (TCP through
//! `netd`), verifies each archive's BLAKE3 digest against the index before unpacking,
//! and records every package and every file in it as nodes of the node's store (`casd`,
//! `store.rs`), where `procd`, `gpud` and `webd` find what is installed by tag. The boot
//! image's files are seeded into the store the same way at boot.
//!
//! Index format: `name version kind file size blake3hex [optional]`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, net, pkg, slots};
use prism_rt::{cap, dprintln, ipc, mem, sys, thread};
use spin::Mutex;

prism_rt::entry!(main);

const NET: CapSlot = slots::ARG1;
const BLK: CapSlot = slots::ARG2;
const SVC: CapSlot = slots::ARG3;
const FABRIC: CapSlot = slots::ARG4;
/// authd: installs, updates and removals are an admin's.
const AUTHD: CapSlot = slots::ARG6;

/// Kernel file on the ESP: a FAT16 volume written by xtask with `kernel-x86_64` padded to
/// a fixed slot size, so an update overwrites the file's clusters in place (`prism-esp`).
mod esp {
    use alloc::string::String;

    use prism_abi::blk;
    use prism_rt::ipc;

    use super::BLK;

    /// The ESP through blkd (pkgd's capability reaches only that partition).
    struct Esp;

    impl prism_esp::Sectors for Esp {
        fn read(&mut self, lba: u64) -> Result<[u8; 512], String> {
            let r = ipc::Message::new(blk::READ).word(lba).word(blk::PART_ESP).call(BLK).map_err(|e| alloc::format!("blkd: {e:?}"))?;
            if r.label() != 0 {
                return Err(alloc::format!("esp read lba {lba} failed"));
            }
            let mut s = [0u8; 512];
            if r.bytes_at(0, &mut s) != 512 {
                return Err(String::from("short esp read"));
            }
            Ok(s)
        }

        fn write(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), String> {
            let r = ipc::Message::new(blk::WRITE).word(lba).word(blk::PART_ESP).bytes(data).call(BLK).map_err(|e| alloc::format!("blkd: {e:?}"))?;
            if r.label() != 0 {
                return Err(alloc::format!("esp write lba {lba} failed"));
            }
            Ok(())
        }
    }

    /// Overwrite the kernel file's clusters with `data` and one zeroed sector; the rest of
    /// the slot keeps stale bytes, which the bootloader never reads (it follows the ELF
    /// headers). Fails when the file is smaller than `data`: the slot size is fixed by xtask.
    /// (slot bytes, sectors written).
    pub fn write_kernel(data: &[u8]) -> Result<(u32, usize), String> {
        let fat = prism_esp::Fat::open(&mut Esp)?;
        fat.write(&mut Esp, "kernel-x86_64", data, false).map_err(|e| if e.contains("do not fit") { alloc::format!("new kernel: {e}") } else { e })
    }

    /// The start of a boot partition held in memory (the boot image's installer template).
    struct Template<'a>(&'a [u8]);

    impl prism_esp::Sectors for Template<'_> {
        fn read(&mut self, lba: u64) -> Result<[u8; 512], String> {
            let at = usize::try_from(lba).ok().and_then(|l| l.checked_mul(512)).ok_or("sector out of range")?;
            // (Past the template's end is an error, never zeros: a kernel cut short
            // must not be written.)
            let b = self.0.get(at..at + 512).ok_or("the installer template ends before the kernel does")?;
            let mut s = [0u8; 512];
            s.copy_from_slice(b);
            Ok(s)
        }

        fn write(&mut self, _lba: u64, _data: &[u8; 512]) -> Result<(), String> {
            Err(String::from("the template is read only"))
        }
    }

    /// The kernel the boot image came with: the kernel file in its installer template
    /// (`install/esp-head`, the head of the boot partition an installation writes).
    pub fn template_kernel(head: &[u8]) -> Result<alloc::vec::Vec<u8>, String> {
        let mut t = Template(head);
        let fat = prism_esp::Fat::open(&mut t)?;
        fat.read(&mut t, "kernel-x86_64")
    }
}
mod updates;
const BIT_TCP: u64 = 1 << 0;
const BIT_TIMEOUT: u64 = 1 << 1;
const FETCH_TIMEOUT_MS: u64 = 15_000;
const MAX_BODY: usize = 16 << 20;

#[derive(Clone)]
struct IndexEntry {
    name: String,
    version: String,
    kind: String,
    file: String,
    size: u64,
    digest: String,
    /// Available for explicit install; never pulled in by a machine-wide update.
    optional: bool,
}

struct Installed {
    name: String,
    version: String,
    kind: String,
    digest: String,
    /// How many files it has (the files themselves are in the store, or nowhere).
    files: usize,
}

struct State {
    repo: Option<(u32, u16)>,
    index: Vec<IndexEntry>,
    installed: Vec<Installed>,
    ntf: CapSlot,
    /// The store answered at boot (installs persist).
    stored: bool,
    /// The build id of the ramdisk (`build.txt`): its programs count as installed at
    /// version `0.1.0-<build>`.
    ramdisk_build: String,
}

static STATE: Mutex<State> = Mutex::new(State {
    repo: None,
    index: Vec::new(),
    installed: Vec::new(),
    ramdisk_build: String::new(),
    ntf: 0,
    stored: false,
});

/// Packages as nodes of the store (`store.rs`).
mod store;
/// A package streamed into the store (`stream.rs`).
mod stream;
/// Package groups and install manifests (`install.rs`).
mod install;

/// The host's install manifest as init handed it over (`pkg::HOST_INSTALL`): None until it
/// did; Some(empty) when the host gave none.
static HOST_MANIFEST: Mutex<Option<Vec<u8>>> = Mutex::new(None);
/// Signalled when init has handed it over.
static HOST_NTF: Mutex<CapSlot> = Mutex::new(0);

/// Unpack an archive into (file name, bytes) pairs, skipping package.toml.
fn unpack(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let archive = prism_tar::Archive::new(data);
    let mut files = Vec::new();
    for entry in archive.entries() {
        let fname = entry.name.trim_start_matches("./");
        if fname == "package.toml" || fname.is_empty() {
            continue;
        }
        files.push((String::from(fname), entry.data.to_vec()));
    }
    files
}

// --- HTTP over netd TCP -------------------------------------------------------------------------

fn tcp_call(label: u64, m: ipc::Message) -> Result<ipc::Reply, String> {
    let _ = label;
    m.call(NET).map_err(|e| alloc::format!("netd: {e:?}"))
}

/// GET `path` from the repository; returns the body (an index, or a package small enough
/// to hold: at most `MAX_BODY`).
fn http_get(ip: u32, port: u16, host: &str, path: &str) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    http_stream(ip, port, host, path, MAX_BODY as u64, &mut |piece| {
        body.extend_from_slice(piece);
        Ok(())
    })?;
    Ok(body)
}

/// GET `path` from the repository and hand the body to `sink` piece by piece, as it
/// arrives: nothing of it is kept here. At most `limit` bytes are taken (more is
/// "response too large"); with a Content-Length the body must be exactly that long.
/// Returns the body's length. The time limit is on silence, not on the whole transfer.
fn http_stream(ip: u32, port: u16, host: &str, path: &str, limit: u64, sink: &mut dyn FnMut(&[u8]) -> Result<(), String>) -> Result<u64, String> {
    // One notification per fetch: a timer armed by an earlier attempt then signals a dead
    // object instead of the next fetch.
    let ntf = ipc::notification_create().map_err(|e| alloc::format!("{e:?}"))?;
    let r = http_stream_inner(ip, port, host, path, ntf, limit, sink);
    let _ = cap::delete(ntf);
    r
}

/// The most an HTTP response's status line and headers may take.
const MAX_HEAD: usize = 16 << 10;

fn http_stream_inner(ip: u32, port: u16, host: &str, path: &str, ntf: CapSlot, limit: u64, sink: &mut dyn FnMut(&[u8]) -> Result<(), String>) -> Result<u64, String> {
    let r = tcp_call(net::TCP_CONNECT, ipc::Message::new(net::TCP_CONNECT).word(ip as u64).word(port as u64))?;
    if r.label() != 0 {
        return Err(match r.label() {
            2 => String::from("no network address yet"),
            _ => String::from("connect failed"),
        });
    }
    let h = r.word(0);
    let result = (|| {
        let for_netd = cap::copy(0, ntf, 0, Rights::SEND).map_err(|e| alloc::format!("{e:?}"))?;
        let r = tcp_call(net::TCP_SUBSCRIBE, ipc::Message::new(net::TCP_SUBSCRIBE).word(h).word(BIT_TCP).cap(for_netd))?;
        if r.label() != 0 {
            return Err(String::from("subscribe failed"));
        }
        let request = alloc::format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: prismos-pkgd/0.1\r\nConnection: close\r\n\r\n");
        let mut deadline = sys::uptime_ms() + FETCH_TIMEOUT_MS;
        let _ = ipc::timer_set(ntf, FETCH_TIMEOUT_MS, BIT_TIMEOUT);
        let mut sent = 0;
        let req = request.as_bytes();
        let t_start = sys::uptime_ms();
        let mut waits = 0u32;
        while sent < req.len() {
            let r = tcp_call(net::TCP_SEND, ipc::Message::new(net::TCP_SEND).word(h).bytes(&req[sent..]))?;
            if r.label() != 0 {
                return Err(String::from("send failed"));
            }
            let n = r.word(0) as usize;
            if n == 0 {
                let bits = ipc::wait(ntf).unwrap_or(0);
                waits += 1;
                if bits & BIT_TIMEOUT != 0 || sys::uptime_ms() > deadline {
                    let st = tcp_call(net::TCP_RECV, ipc::Message::new(net::TCP_RECV).word(h)).map(|r| r.word(0)).unwrap_or(99);
                    dprintln!("pkgd: send timeout: bits={bits:#x} after {} ms, {waits} waits, tcp state {st}", sys::uptime_ms() - t_start);
                    return Err(String::from("timeout while sending"));
                }
            }
            sent += n;
        }
        // The status line and headers are kept until their end is seen; the body is not.
        let mut head: Vec<u8> = Vec::new();
        let mut content_length: Option<u64> = None;
        let mut in_body = false;
        let mut got = 0u64;
        let mut buf = [0u8; net::MAX_BYTES];
        loop {
            let r = tcp_call(net::TCP_RECV, ipc::Message::new(net::TCP_RECV).word(h))?;
            if r.label() != 0 {
                return Err(String::from("recv failed"));
            }
            let n = r.bytes_at(1, &mut buf);
            if n > 0 {
                deadline = sys::uptime_ms() + FETCH_TIMEOUT_MS;
                let mut piece = &buf[..n];
                if !in_body {
                    head.extend_from_slice(piece);
                    let Some(end) = find(&head, b"\r\n\r\n") else {
                        if head.len() > MAX_HEAD {
                            return Err(String::from("malformed HTTP response (headers too long)"));
                        }
                        continue;
                    };
                    let text = core::str::from_utf8(&head[..end]).map_err(|_| "non-UTF-8 headers")?;
                    let status: u32 = text.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
                    if status != 200 {
                        return Err(alloc::format!("HTTP {status} for {path}"));
                    }
                    content_length = text
                        .lines()
                        .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-length")).map(|(_, v)| v.trim().parse::<u64>().ok()))
                        .flatten();
                    if content_length.is_some_and(|cl| cl > limit) {
                        return Err(String::from("response too large"));
                    }
                    in_body = true;
                    let rest = head.split_off(end + 4);
                    head = rest;
                    piece = &[];
                }
                // (What came with the headers' last piece is the body's first.)
                let first = core::mem::take(&mut head);
                for part in [first.as_slice(), piece] {
                    // With a Content-Length nothing after it counts.
                    let take = content_length.map_or(part.len() as u64, |cl| (cl - got).min(part.len() as u64)) as usize;
                    if take == 0 {
                        continue;
                    }
                    if got + take as u64 > limit {
                        return Err(String::from("response too large"));
                    }
                    sink(&part[..take])?;
                    got += take as u64;
                }
                continue;
            }
            if r.word(0) == net::TCP_FINISHED {
                break;
            }
            let bits = ipc::wait(ntf).unwrap_or(0);
            if sys::uptime_ms() > deadline {
                return Err(alloc::format!("timeout after {got} bytes"));
            }
            if bits & BIT_TIMEOUT != 0 {
                // The timer of an earlier stretch: data came since, so wait again.
                let _ = ipc::timer_set(ntf, deadline.saturating_sub(sys::uptime_ms()).max(1), BIT_TIMEOUT);
            }
        }
        if !in_body {
            return Err(String::from("malformed HTTP response"));
        }
        if let Some(cl) = content_length
            && got < cl
        {
            return Err(alloc::format!("short body: {got} of {cl} bytes"));
        }
        Ok(got)
    })();
    let _ = tcp_call(net::TCP_CLOSE, ipc::Message::new(net::TCP_CLOSE).word(h));
    result
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn ipv4_str(ip: u32) -> String {
    let b = ip.to_be_bytes();
    alloc::format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

fn parse_ipv4(s: &str) -> Option<u32> {
    let mut out = [0u8; 4];
    let mut n = 0;
    for part in s.trim().split('.') {
        if n == 4 {
            return None;
        }
        out[n] = part.parse().ok()?;
        n += 1;
    }
    (n == 4).then(|| u32::from_be_bytes(out))
}

fn parse_repo(s: &str) -> Option<(u32, u16)> {
    let (ip, port) = match s.trim().split_once(':') {
        Some((ip, p)) => (ip, p.parse().ok()?),
        None => (s.trim(), 80),
    };
    Some((parse_ipv4(ip)?, port))
}

// --- repository ---------------------------------------------------------------------------------

/// `strict=...packages...` among the start arguments (init passes the host's `strict`).
pub(crate) fn strict_packages() -> bool {
    prism_abi::ProgramInfo::current().args().split_whitespace().filter_map(|a| a.strip_prefix("strict=")).any(|v| v.split(',').any(|w| w.trim() == "packages"))
}

fn refresh_index() -> Result<Vec<IndexEntry>, String> {
    let (ip, port) = STATE.lock().repo.ok_or("no repository configured (pkg repo <ip[:port]>)")?;
    let body = http_get(ip, port, &ipv4_str(ip), "/index.txt")?;
    let text = core::str::from_utf8(&body).map_err(|_| "index is not UTF-8")?;
    let mut entries = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || line.starts_with('#') {
            continue;
        }
        // Review 4, M8 and L11: every field becomes a tag or is sliced; a row with a
        // control character in a name, a kind that is none, or a digest that is not one
        // is left out, and said.
        let word = |t: &str| !t.is_empty() && t.chars().all(|c| c.is_ascii_graphic());
        if !f[..4].iter().all(|t| word(t)) || !store::KINDS.contains(&f[2]) || f[5].len() != 64 || !f[5].bytes().all(|b| b.is_ascii_hexdigit()) {
            dprintln!("pkgd: index row {:?} is left out: a name with a character that is not printable ASCII, an unknown kind, or a digest that is not 64 hex digits", line.chars().filter(|c| !c.is_control()).take(80).collect::<String>());
            continue;
        }
        entries.push(IndexEntry {
            name: f[0].into(),
            version: f[1].into(),
            kind: f[2].into(),
            file: f[3].into(),
            size: f[4].parse().unwrap_or(0),
            digest: f[5].into(),
            optional: match f.get(6) {
                Some(&"optional") => true,
                None => false,
                Some(other) => {
                    // An index this package manager does not understand: say so rather
                    // than treating the row as an ordinary package.
                    dprintln!("pkgd: index row {} has an unknown field {other:?}; treated as not optional", f[0]);
                    false
                }
            },
        });
    }
    STATE.lock().index = entries.clone();
    Ok(entries)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&alloc::format!("{b:02x}"));
    }
    s
}

/// A kernel, or a program the boot image carries, is not put back to an older build by a
/// repository: by mistake (a repository nobody published to for months; found when a
/// test installed a kernel far older than the image it ran on) or by someone who answers
/// in the repository's place with a genuine old package whose holes are known. `e` is
/// about to be installed; `said` is the admin's own word for it (`pkg install <name>
/// --older`). Refused once `strict` names `packages`; until then pkgd says what it would
/// have refused. `pkg rollback` does not come here: it is the admin's word already.
fn not_older(e: &IndexEntry, said: bool) -> Result<(), String> {
    let boot_program = matches!(e.kind.as_str(), "program" | "service" | "command") && ramdisk_has(&e.name);
    if e.kind != "kernel" && !boot_program {
        return Ok(());
    }
    let (image, installed) = {
        let st = STATE.lock();
        (alloc::format!("0.1.0-{}", st.ramdisk_build), st.installed.iter().find(|i| i.name == e.name).map(|i| i.version.clone()).unwrap_or_default())
    };
    let Some(why) = updates::older(&e.version, &[&image, &installed]) else { return Ok(()) };
    let what = if e.kind == "kernel" { "kernel" } else { "program of the boot image" };
    let has = if updates::built(&installed) > updates::built(&image) { &installed } else { &image };
    if said {
        dprintln!("pkgd: {} {} is {why} (this machine's {what}: {has}): installed on the admin's word (--older)", e.name, e.version);
        Ok(())
    } else if strict_packages() {
        Err(alloc::format!("{} {} is {why} (this machine's {what}: {has}): refused; `pkg install {} --older` installs it all the same", e.name, e.version, e.name))
    } else {
        dprintln!("pkgd: {} {} is {why} (this machine's {what}: {has}): allowed; it would be refused with strict = packages (`pkg install {} --older` says so explicitly)", e.name, e.version, e.name);
        Ok(())
    }
}

/// Write a kernel to the boot partition and tell init, which seals ahead for it on a
/// machine whose TPM slot names the kernel (review 4, M5 C). (slot bytes, sectors).
fn place_kernel(kernel: &[u8], version: &str) -> Result<(u32, usize), String> {
    let (slot, clusters) = esp::write_kernel(kernel)?;
    if let Ok(r) = ipc::Message::new(prism_abi::svc::BOOT_CHANGED).call(SVC) {
        let mut said = [0u8; 200];
        let n = r.bytes_at(0, &mut said);
        dprintln!("pkgd: init: {}", core::str::from_utf8(&said[..n]).unwrap_or(""));
    }
    dprintln!("pkgd: kernel {version} written to the ESP ({} bytes, {clusters} sectors, slot {slot} bytes); reboot to run it", kernel.len());
    Ok((slot, clusters))
}

fn install(name: &str, older: bool) -> Result<String, String> {
    let entries = refresh_index()?;
    let e = entries.iter().find(|e| e.name == name).ok_or_else(|| alloc::format!("{name}: not in the repository"))?.clone();
    not_older(&e, older)?;
    if streamed(&e) {
        return install_streamed(&e);
    }
    let (data, digest) = fetch(&e)?;
    apply(&e, data, &digest)
}

/// Whether a package goes from the repository into the store as it arrives (`stream.rs`),
/// whatever its size. A kernel (written to the ESP) and a service (handed to init to be
/// started in place) are needed whole in memory and keep the `MAX_BODY` limit; so does
/// everything on a node without a store.
fn streamed(e: &IndexEntry) -> bool {
    e.kind != "kernel" && e.kind != "service" && STATE.lock().stored
}

/// Pages of this program's memory budget in use.
fn pages_used() -> u64 {
    mem::pool_info().map(|(left, all)| all.saturating_sub(left)).unwrap_or(0)
}

/// Download a package into the store piece by piece and install it when its digest
/// matches the index (`stream.rs`).
fn install_streamed(e: &IndexEntry) -> Result<String, String> {
    let (ip, port) = STATE.lock().repo.ok_or("no repository")?;
    let name = e.name.as_str();
    // Installed already with this content: nothing to fetch.
    let tag = alloc::format!("package:{name}");
    let st = store::store();
    if let Ok(Some(cur)) = st.installed(&tag)
        && st.stat(cur).ok().and_then(|s| s.digest).is_some_and(|d| hex(&d) == e.digest)
    {
        dprintln!("pkgd: installed {} {} ({} bytes, {}.., already installed in the store)", e.name, e.version, e.size, &e.digest[..12]);
        return Ok(alloc::format!("{} {} {}", e.name, e.version, e.digest));
    }
    let (before, started) = (pages_used(), sys::uptime_ms());
    let mut most = before;
    let mut pieces = 0u64;
    let mut install = stream::Install::start(name, &e.version, &e.kind, e.size)?;
    http_stream(ip, port, &ipv4_str(ip), &alloc::format!("/{}", e.file), e.size, &mut |piece| {
        pieces += 1;
        if pieces % 4096 == 0 {
            most = most.max(pages_used());
        }
        install.feed(piece)
    })?;
    most = most.max(pages_used());
    let held = install.held;
    let (files, bytes) = install.finish(&e.digest)?;
    // An update: what only the version before had is no longer installed.
    match store::retire_others(name, &e.version) {
        Ok(0) => {}
        Ok(n) => dprintln!("pkgd: {name}: {n} file(s) of other versions are no longer installed"),
        Err(err) => dprintln!("pkgd: {name}: files of other versions could not be retired: {err}"),
    }
    let mut s = STATE.lock();
    s.installed.retain(|i| i.name != name);
    s.installed.push(Installed { name: e.name.clone(), version: e.version.clone(), kind: e.kind.clone(), digest: e.digest.clone(), files });
    drop(s);
    dprintln!("pkgd: installed {} {} ({bytes} bytes, {}.., stored)", e.name, e.version, &e.digest[..12]);
    dprintln!(
        "pkgd: {name}: streamed in {} ms, {files} file(s); pkgd's memory {} KiB before, {} KiB at most, {} KiB after; at most {} KiB of the package held at once",
        sys::uptime_ms() - started,
        before * 4,
        most * 4,
        pages_used() * 4,
        held >> 10
    );
    Ok(alloc::format!("{} {} {}", e.name, e.version, e.digest))
}

/// Download and verify a package: (archive, digest).
fn fetch(e: &IndexEntry) -> Result<(Vec<u8>, String), String> {
    let (ip, port) = STATE.lock().repo.ok_or("no repository")?;
    let data = http_get(ip, port, &ipv4_str(ip), &alloc::format!("/{}", e.file))?;
    if data.len() as u64 != e.size {
        return Err(alloc::format!("{}: size {} does not match the index ({})", e.name, data.len(), e.size));
    }
    let digest = hex(blake3::hash(&data).as_bytes());
    if digest != e.digest {
        return Err(alloc::format!("{}: BLAKE3 mismatch (got {}.., index {}..)", e.name, &digest[..12], &e.digest[..12]));
    }
    Ok((data, digest))
}

/// Put a verified package to work: into the store and the installed list, a kernel onto
/// the ESP, a service restarted in place by init.
fn apply(e: &IndexEntry, data: Vec<u8>, digest: &str) -> Result<String, String> {
    let name = e.name.as_str();
    let files = unpack(&data);
    if files.is_empty() {
        return Err(alloc::format!("{name}: archive has no files"));
    }
    // Kernel packages go to the ESP, not the process store.
    if e.kind == "kernel" {
        let kernel = files.iter().find(|(f, _)| f == "kernel-x86_64").map(|(_, d)| d.clone()).ok_or("kernel package has no kernel-x86_64")?;
        place_kernel(&kernel, &e.version)?;
        if let Err(err) = store::put_package(&e.name, &e.version, &e.kind, digest, &data) {
            dprintln!("pkgd: kernel package not stored: {err}");
        }
        let mut st = STATE.lock();
        st.installed.retain(|i| i.name != name);
        st.installed.push(Installed { name: e.name.clone(), version: e.version.clone(), kind: e.kind.clone(), digest: String::from(digest), files: 0 });
        return Ok(alloc::format!("{} {} {} (written to the ESP; `svc reboot` to boot it)", e.name, e.version, digest));
    }
    // The archive and each of its files are nodes, the files at their place in the tree
    // and found by their identity tag (`program:gpu installed`).
    let persisted = if !STATE.lock().stored {
        "RAM only (no store)"
    } else {
        match store::put_package(name, &e.version, &e.kind, digest, &data) {
            Ok(dup) => {
                for (fname, bytes) in &files {
                    if let Err(err) = store::put_file(name, &e.version, &e.kind, fname, bytes) {
                        dprintln!("pkgd: {fname}: not stored: {err}");
                    }
                }
                if dup { "already installed in the store" } else { "stored" }
            }
            Err(err) => {
                dprintln!("pkgd: {}: not persisted: {err}", e.name);
                "RAM only"
            }
        }
    };
    let mut st = STATE.lock();
    st.installed.retain(|i| i.name != name);
    st.installed.push(Installed {
        name: e.name.clone(),
        version: e.version.clone(),
        kind: e.kind.clone(),
        digest: String::from(digest),
        files: files.len(),
    });
    dprintln!("pkgd: installed {} {} ({} bytes, {}.., {persisted})", e.name, e.version, data.len(), &digest[..12]);
    drop(st);
    // A service package replaces the running instance through the supervisor.
    if e.kind == "service" {
        let binary = unpack(&data).into_iter().find(|(f, _)| *f == e.name).map(|(_, d)| d).ok_or("service package has no binary")?;
        return restart_service(&e.name, &binary).map(|t| alloc::format!("{} {} {} ({t})", e.name, e.version, digest));
    }
    Ok(alloc::format!("{} {} {}", e.name, e.version, digest))
}

/// Asks init to replace a running service with `binary` (on trial).
fn restart_service(name: &str, binary: &[u8]) -> Result<String, String> {
    let pages = (binary.len() as u64).div_ceil(4096).max(1);
    let (frame, va) = mem::alloc_mapped(pages).map_err(|err| alloc::format!("{err:?}"))?;
    // SAFETY: pages writable pages mapped at va.
    unsafe { core::ptr::copy_nonoverlapping(binary.as_ptr(), va as *mut u8, binary.len()) };
    let _ = mem::unmap_from(0, va, pages);
    if name == "pkgd" {
        // Our own update: the client must get its reply before init replaces us, so a
        // helper thread asks for the restart a moment later.
        *SELF_RESTART.lock() = Some((frame, binary.len()));
        thread::spawn(self_restart_thread, 0).map_err(|err| alloc::format!("restart thread: {err:?}"))?;
        return Ok(String::from("pkgd restarts itself in a moment"));
    }
    let r = ipc::Message::new(prism_abi::svc::RESTART).word(binary.len() as u64).bytes(name.as_bytes()).cap(frame).call(SVC);
    let _ = cap::delete(frame);
    let mut b = [0u8; 200];
    match r {
        Ok(r) => {
            let n = r.bytes_at(0, &mut b);
            let t = String::from(core::str::from_utf8(&b[..n]).unwrap_or(""));
            if r.label() == 0 { Ok(t) } else { Err(alloc::format!("installed but restart failed: {t}")) }
        }
        Err(err) => Ok(alloc::format!("restart requested: {err:?}")),
    }
}

/// Whether the boot image has a file.
fn ramdisk_has(name: &str) -> bool {
    let Ok((_, frames)) = mem::frame_info(slots::RAMDISK) else { return false };
    let Ok(va) = mem::map_frame(slots::RAMDISK, frames, Rights::READ) else { return false };
    // SAFETY: frames pages mapped read-only.
    let rd = unsafe { core::slice::from_raw_parts(va as *const u8, (frames * 4096) as usize) };
    let found = prism_tar::Archive::new(rd).find(name).is_some();
    let _ = mem::unmap_from(0, va, frames);
    found
}

/// A file of the boot image.
fn ramdisk_file(name: &str) -> Option<Vec<u8>> {
    let (_, frames) = mem::frame_info(slots::RAMDISK).ok()?;
    let va = mem::map_frame(slots::RAMDISK, frames, Rights::READ).ok()?;
    // SAFETY: frames pages mapped read-only.
    let rd = unsafe { core::slice::from_raw_parts(va as *const u8, (frames * 4096) as usize) };
    let data = prism_tar::Archive::new(rd).find(name).map(|e| e.data.to_vec());
    let _ = mem::unmap_from(0, va, frames);
    data
}

/// `pkg rollback <name>`: the previous version from the store, or the boot image's copy.
fn rollback(name: &str) -> Result<String, String> {
    let was_service = STATE.lock().installed.iter().any(|i| i.name == name && i.kind == "service");
    let was_kernel = STATE.lock().installed.iter().any(|i| i.name == name && i.kind == "kernel");
    let prev = store::rollback_package(name)?;
    let mut st = STATE.lock();
    st.installed.retain(|i| i.name != name);
    let Some((version, kind, digest, files, binary)) = prev else {
        drop(st);
        // A kernel is on the boot partition, not in the store: the boot image's own goes
        // back there (from its installer template), or the list and the disk disagree.
        if was_kernel {
            let kernel = ramdisk_file("install/esp-head").ok_or_else(|| String::from("this boot image carries no copy of its kernel"))
                .and_then(|head| esp::template_kernel(&head));
            return match kernel.and_then(|k| place_kernel(&k, "of the boot image")) {
                Ok(_) => Ok(alloc::format!("{name}: no previous version kept; removed, and the boot image's kernel is written to the ESP (`svc reboot` to boot it)")),
                Err(e) => Err(alloc::format!("{name}: no previous version kept and the package is removed, but the boot partition still holds its kernel: {e}")),
            };
        }
        let mut out = alloc::format!("{name}: no previous version kept; removed, the boot image's copy is installed");
        if was_service && let Some(b) = ramdisk_file(name) {
            out.push_str(&alloc::format!(" ({})", restart_service(name, &b)?));
        }
        return Ok(out);
    };
    st.installed.push(Installed { name: String::from(name), version: version.clone(), kind: kind.clone(), digest, files });
    drop(st);
    // A kernel is on the boot partition: the one installed again is written there, the
    // way an install writes it (init is told, and seals ahead where a TPM slot names
    // the kernel). Before this the list said one kernel and the next start ran another.
    if kind == "kernel" {
        let kernel = store::store().installed_bytes(&alloc::format!("package:{name}")).map_err(|e| e.to_string())
            .and_then(|a| a.ok_or_else(|| String::from("its archive is not in the store")))
            .and_then(|a| unpack(&a).into_iter().find(|(f, _)| f == "kernel-x86_64").map(|(_, d)| d).ok_or_else(|| String::from("its archive has no kernel-x86_64")));
        return match kernel.and_then(|k| place_kernel(&k, &version)) {
            Ok(_) => Ok(alloc::format!("{name}: version {version} installed again (written to the ESP; `svc reboot` to boot it)")),
            Err(e) => Err(alloc::format!("{name}: version {version} is the installed one again, but its kernel is not on the boot partition: {e}")),
        };
    }
    let mut out = alloc::format!("{name}: version {version} installed again");
    if kind == "service"
        && let Some(b) = binary
    {
        out.push_str(&alloc::format!(" ({})", restart_service(name, &b)?));
    }
    Ok(out)
}

fn list_text() -> Result<String, String> {
    let entries = refresh_index()?;
    let st = STATE.lock();
    let mut out = String::new();
    for e in &entries {
        let inst = st.installed.iter().find(|i| i.name == e.name);
        let (installed, updatable) = match inst {
            Some(i) => (1, (i.digest != e.digest) as u8),
            None => (0, 0),
        };
        out.push_str(&alloc::format!("{} {} {} {} {} {}\n", e.name, e.version, e.kind, e.size, installed, updatable));
    }
    Ok(out)
}

/// The frame holding our own replacement binary, handed to init after the reply went out.
static SELF_RESTART: Mutex<Option<(CapSlot, usize)>> = Mutex::new(None);

extern "C" fn self_restart_thread(_: u64) -> ! {
    let t0 = sys::uptime_ms();
    while sys::uptime_ms() < t0 + 500 {
        sys::yield_now();
    }
    if let Some((frame, len)) = SELF_RESTART.lock().take() {
        let _ = ipc::Message::new(prism_abi::svc::RESTART).word(len as u64).bytes(b"pkgd").cap(frame).call(SVC);
    }
    loop {
        sys::yield_now();
    }
}

/// Bring installed and non-optional boot packages to their repository versions:
/// whose digest changed, and the ramdisk's own programs, services, manifests and kernel,
/// which count as installed at the ramdisk's build (`build.txt`). After `cargo xtask
/// publish`, `pkg update @all` is how the nodes move on without a flash.
fn update_all() -> Result<String, String> {
    let entries = refresh_index()?;
    let (installed, build): (Vec<(String, String)>, String) = {
        let st = STATE.lock();
        (st.installed.iter().map(|i| (i.name.clone(), i.digest.clone())).collect(), st.ramdisk_build.clone())
    };
    let total = entries.len();
    let stale: Vec<IndexEntry> = entries
        .into_iter()
        .filter(|e| updates::needed(e.optional, installed.iter().find(|(n, _)| *n == e.name).map(|(_, d)| d.as_str()), &e.digest, &e.version, &build))
        .collect();
    let current = total - stale.len();
    // Fetch everything first, while the network is untouched: restarting netd (a service
    // package like any other) drops the lease for a moment.
    let mut fetched = Vec::new();
    let mut failed = Vec::new();
    let mut updated = Vec::new();
    for e in stale {
        if let Err(err) = not_older(&e, false) {
            failed.push(err);
            continue;
        }
        // A package that goes straight into the store restarts nothing: it is installed here.
        if streamed(&e) {
            match install_streamed(&e) {
                Ok(_) => updated.push(e.name.clone()),
                Err(err) => failed.push(alloc::format!("{}: {err}", e.name)),
            }
            continue;
        }
        match fetch(&e) {
            Ok((data, digest)) => fetched.push((e, data, digest)),
            Err(err) => failed.push(alloc::format!("{}: {err}", e.name)),
        }
    }
    // Then apply: programs and manifests, then services, pkgd itself last.
    fetched.sort_by_key(|(e, _, _)| (e.kind == "service", e.name == "pkgd"));
    let mut kernel = false;
    for (e, data, digest) in fetched {
        match apply(&e, data, &digest) {
            Ok(_) => {
                kernel |= e.kind == "kernel";
                updated.push(e.name.clone());
            }
            Err(err) => failed.push(alloc::format!("{}: {err}", e.name)),
        }
    }
    let mut out = alloc::format!(
        "{} updated, {} failed, {current} already at the repository version (ramdisk build {})\n",
        updated.len(),
        failed.len(),
        if build.is_empty() { "unknown" } else { &build }
    );
    if !updated.is_empty() {
        out.push_str(&alloc::format!("updated: {}\n", updated.join(" ")));
    }
    for f in failed {
        out.push_str(&alloc::format!("failed {f}\n"));
    }
    if kernel {
        out.push_str("kernel written to the ESP; `svc reboot` boots it\n");
    }
    Ok(out)
}

extern "C" fn apply_thread(_: u64) -> ! {
    let ntf = *HOST_NTF.lock();
    // init sends it right after starting pkgd; the timer only guards against an init that
    // never does.
    let _ = ipc::timer_set(ntf, 60_000, 2);
    while HOST_MANIFEST.lock().is_none() {
        if ipc::wait(ntf).unwrap_or(0) & 2 != 0 && HOST_MANIFEST.lock().is_none() {
            dprintln!("pkgd: init did not say whether the host has an install manifest");
            break;
        }
    }
    let host = HOST_MANIFEST.lock().clone();
    install::apply_at_boot(host);
    sys::thread_exit()
}

// --- server ----------------------------------------------------------------------------------------

fn main(_arg: u64) {
    let ntf = ipc::notification_create().expect("pkgd notification");
    STATE.lock().ntf = ntf;
    // N14: the network init gives pkgd connects out only (the node's address, no listening):
    // said once at start, from what netd answers.
    match ipc::Message::new(net::TCP_LISTEN).word(0).word(1).call(NET) {
        Ok(r) if r.label() == 0 => {
            let _ = ipc::Message::new(net::TCP_CLOSE).word(r.word(0)).call(NET);
            dprintln!("pkgd: its network can listen (N14: it should connect out only)");
        }
        Ok(r) => dprintln!("pkgd: its network connects out only (listen refused, label {}) OK", r.label()),
        Err(e) => dprintln!("pkgd: its network: {e:?}"),
    }

    // Repository address from pkg.conf in the ramdisk, if xtask put one there.
    if let Ok((_, frames)) = mem::frame_info(slots::RAMDISK)
        && let Ok(va) = mem::map_frame(slots::RAMDISK, frames, Rights::READ)
    {
        // SAFETY: frames pages mapped read-only.
        let rd = unsafe { core::slice::from_raw_parts(va as *const u8, (frames * 4096) as usize) };
        if let Some(b) = prism_tar::Archive::new(rd).find("build.txt") {
            STATE.lock().ramdisk_build = String::from(core::str::from_utf8(b.data).unwrap_or("").trim());
        }
        if let Some(conf) = prism_tar::Archive::new(rd).find("pkg.conf") {
            for line in core::str::from_utf8(conf.data).unwrap_or("").lines() {
                if let Some(v) = line.strip_prefix("repo=") {
                    STATE.lock().repo = parse_repo(v);
                }
            }
        }
        let _ = mem::unmap_from(0, va, frames);
    }
    match STATE.lock().repo {
        Some((ip, port)) => dprintln!("pkgd: repository {}:{port}", ipv4_str(ip)),
        None => dprintln!("pkgd: no repository configured"),
    }
    // Reachable as `pkgd@<node>` for cluster-wide updates.
    // DERIVE: fabricd delivers each request from another node with its caller's badge.
    if let Ok(send_side) = cap::copy(0, slots::ARG0, 0, Rights::SEND | Rights::DERIVE) {
        let _ = ipc::Message::new(prism_abi::fabric::REGISTER).bytes(b"pkgd").cap(send_side).call(FABRIC);
    }
    // Persistent store: load what survived the last boot.
    // (First what an install left that a restart interrupted: finished or deleted.)
    stream::recover();
    match store::restore() {
        Ok(records) => {
            let mut s = STATE.lock();
            s.stored = true;
            for r in records {
                dprintln!("pkgd: restored {} {} ({} files) from the store", r.name, r.version, r.files);
                s.installed.push(Installed { name: r.name, version: r.version, kind: r.kind, digest: r.digest, files: r.files });
            }
            let build = s.ramdisk_build.clone();
            drop(s);
            // The boot image's own files are nodes too (tagged `ramdisk`): the store is the
            // node's whole picture, not just what was installed later.
            if let Ok((_, frames)) = mem::frame_info(slots::RAMDISK)
                && let Ok(va) = mem::map_frame(slots::RAMDISK, frames, Rights::READ)
            {
                // SAFETY: frames pages mapped read-only.
                let rd = unsafe { core::slice::from_raw_parts(va as *const u8, (frames * 4096) as usize) };
                match store::seed_ramdisk(&prism_tar::Archive::new(rd), &build) {
                    Ok((0, _)) => {}
                    Ok((n, bytes)) => dprintln!("pkgd: {n} ramdisk file(s) ({} KiB) added to the store", bytes >> 10),
                    Err(e) => dprintln!("pkgd: ramdisk not added to the store: {e}"),
                }
                let _ = mem::unmap_from(0, va, frames);
            }
            // Copies nothing uses any more (previous ramdisk builds, old versions) go.
            match store::gc() {
                Ok((0, _)) => {}
                Ok((n, bytes)) => dprintln!("pkgd: {n} superseded node(s) ({} KiB) dropped", bytes >> 10),
                Err(e) => dprintln!("pkgd: gc: {e}"),
            }
            dprintln!("pkgd: store: {}, {} package(s) installed", store::summary(), STATE.lock().installed.len());
        }
        Err(e) => dprintln!("pkgd: no persistent store ({e}); installs are RAM only"),
    }
    // The install manifest is applied by a thread of its own: it waits for init's word on
    // the host's manifest (which comes through serve) and for procd and authd.
    *HOST_NTF.lock() = ipc::notification_create().expect("pkgd host notification");
    if let Err(e) = thread::spawn(apply_thread, 0) {
        dprintln!("pkgd: install manifest not applied: thread: {e:?}");
    }
    serve(slots::ARG0);
}

fn serve(ep: CapSlot) -> ! {
    let mut scratch = [0u8; 512];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        // What changes the machine's software is the console's (minimal-base proposal
        // Section 4): authd's fixed `configure` check, not a role.
        let caller = msg.badge();
        let label = msg.label();
        if label == pkg::HOST_INSTALL && caller != 0 {
            msg = ipc::Message::new(1).bytes(b"not allowed: init's").reply_recv(ep).expect("reply_recv");
            continue;
        }
        if matches!(label, pkg::INSTALL | pkg::ROLLBACK | pkg::UPDATE | pkg::REMOVE | pkg::SET_REPO | pkg::APPLY) && caller != 0 {
            let n = msg.bytes_at(0, &mut scratch);
            let what = alloc::format!("pkg {} {}", ["", "list", "install", "update", "remove", "repo", "", "", "", "", "rollback", "apply"].get(label as usize).copied().unwrap_or("?"), core::str::from_utf8(&scratch[..n]).unwrap_or("").trim());
            // Asking authd reuses this thread's IPC buffer, which holds the request: kept.
            if let Err(e) = ipc::keep_message(|| prism_rt::auth::require(AUTHD, caller, "configure", what.trim())) {
                msg = ipc::Message::new(1).bytes(alloc::format!("not allowed: {e}").as_bytes()).reply_recv(ep).expect("reply_recv");
                continue;
            }
        }
        let reply = match msg.label() {
            pkg::LIST => match list_text() {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            pkg::INSTALL => {
                let n = msg.bytes_at(0, &mut scratch);
                let text = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim();
                // `<name> --older`: the admin's word for a kernel or a boot-image program
                // older than what the machine has (`not_older`).
                let (name, older) = match text.strip_suffix("--older") {
                    Some(rest) if rest.ends_with(char::is_whitespace) => (rest.trim().to_string(), true),
                    _ => (text.to_string(), false),
                };
                // A package group (linux, gpu, busybox, ...) before a repository package.
                let r = if install::is_group(&name) { install::install_group(&name) } else { install(&name, older) };
                match r {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            pkg::ROLLBACK => {
                let n = msg.bytes_at(0, &mut scratch);
                let name = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim().to_string();
                match rollback(&name) {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            pkg::UPDATE => match update_all() {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            pkg::REMOVE => {
                let n = msg.bytes_at(0, &mut scratch);
                let name = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim();
                let removed = store::remove_package(name).unwrap_or_else(|e| {
                    dprintln!("pkgd: remove {name}: {e}");
                    false
                });
                let mut st = STATE.lock();
                let before = st.installed.len();
                st.installed.retain(|i| i.name != name);
                if st.installed.len() < before || removed { ipc::Message::new(0) } else { ipc::Message::new(1).bytes(b"not installed") }
            }
            pkg::SET_REPO => {
                let n = msg.bytes_at(0, &mut scratch);
                match parse_repo(core::str::from_utf8(&scratch[..n]).unwrap_or("")) {
                    Some(r) => {
                        STATE.lock().repo = Some(r);
                        ipc::Message::new(0)
                    }
                    None => ipc::Message::new(1).bytes(b"expected ip[:port]"),
                }
            }
            pkg::GROUPS => {
                // Computed before the reply is built: it asks the store, through this
                // thread's IPC buffer.
                let text = install::groups_text();
                ipc::Message::new(0).bytes(text.as_bytes())
            }
            pkg::APPLY => {
                let n = msg.bytes_at(0, &mut scratch);
                let path = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim().to_string();
                match install::apply_path(&path) {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            pkg::HOST_INSTALL => {
                let len = msg.word(0) as usize;
                let text = match msg.caps().first() {
                    Some(&frame) if len > 0 => {
                        let pages = (len as u64).div_ceil(4096);
                        let text = mem::map_frame(frame, pages, Rights::READ)
                            .map(|va| {
                                // SAFETY: pages read-only pages mapped at va holding len bytes.
                                let t = unsafe { core::slice::from_raw_parts(va as *const u8, len) }.to_vec();
                                let _ = mem::unmap_from(0, va, pages);
                                t
                            })
                            .unwrap_or_default();
                        let _ = cap::delete(frame);
                        text
                    }
                    _ => Vec::new(),
                };
                if !text.is_empty() {
                    dprintln!("pkgd: install manifest from the host ({} bytes)", text.len());
                }
                *HOST_MANIFEST.lock() = Some(text);
                let _ = ipc::signal(*HOST_NTF.lock(), 1);
                ipc::Message::new(0)
            }
            pkg::KERNEL_INFO => {
                let v = STATE.lock().installed.iter().find(|i| i.kind == "kernel").map(|i| i.version.clone());
                ipc::Message::new(0).bytes(match v { Some(v) => alloc::format!("kernel {v}"), None => String::from("kernel unknown (ramdisk build)") }.as_bytes())
            }
            pkg::INFO => {
                let st = STATE.lock();
                let mut out = match st.repo {
                    Some((ip, port)) => alloc::format!("repository {}:{port}\n", ipv4_str(ip)),
                    None => String::from("repository: none\n"),
                };
                let stored = st.stored;
                let installed: Vec<String> = st.installed.iter().map(|i| alloc::format!("{} {} {} {}.. ({} files)\n", i.name, i.version, i.kind, &i.digest[..12], i.files)).collect();
                drop(st);
                out.push_str(&if stored { alloc::format!("store: casd (CasFS), {}\n", store::summary()) } else { String::from("store: none (installs are RAM only)\n") });
                for line in installed {
                    out.push_str(&line);
                }
                ipc::Message::new(0).bytes(out.as_bytes())
            }
            other => {
                dprintln!("pkgd: unknown request {other}");
                ipc::Message::new(u64::MAX)
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
