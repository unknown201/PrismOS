//! `pkgd`: the package manager (spec Section 5.6). Stage 3a.
//!
//! Fetches `index.txt` and package archives from the repository over HTTP (TCP through
//! `netd`), verifies each archive's BLAKE3 digest against the index before unpacking,
//! keeps the installed set in memory, and hands files (program binaries, manifests) to
//! `procd` as frames. The store is RAM-only until `blkd` lands in stage 3c.
//!
//! Index format (one package per line): `name version kind file size blake3hex`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, net, pkg, slots};
use prism_rt::{cap, dprintln, ipc, mem, sys};
use spin::Mutex;

prism_rt::entry!(main);

const NET: CapSlot = slots::ARG1;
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
}

struct Installed {
    name: String,
    version: String,
    kind: String,
    digest: String,
    files: Vec<(String, Vec<u8>)>,
}

struct State {
    repo: Option<(u32, u16)>,
    index: Vec<IndexEntry>,
    installed: Vec<Installed>,
    ntf: CapSlot,
}

static STATE: Mutex<State> = Mutex::new(State {
    repo: None,
    index: Vec::new(),
    installed: Vec::new(),
    ntf: 0,
});

// --- HTTP over netd TCP -------------------------------------------------------------------------

fn tcp_call(label: u64, m: ipc::Message) -> Result<ipc::Reply, String> {
    let _ = label;
    m.call(NET).map_err(|e| alloc::format!("netd: {e:?}"))
}

/// GET `path` from the repository; returns the body.
fn http_get(ip: u32, port: u16, host: &str, path: &str) -> Result<Vec<u8>, String> {
    // One notification per fetch: a timer armed by an earlier attempt then signals a dead
    // object instead of the next fetch.
    let ntf = ipc::notification_create().map_err(|e| alloc::format!("{e:?}"))?;
    let r = http_get_inner(ip, port, host, path, ntf);
    let _ = cap::delete(ntf);
    r
}

fn http_get_inner(ip: u32, port: u16, host: &str, path: &str, ntf: CapSlot) -> Result<Vec<u8>, String> {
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
        let deadline = sys::uptime_ms() + FETCH_TIMEOUT_MS;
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
        let mut body: Vec<u8> = Vec::new();
        let mut buf = [0u8; net::MAX_BYTES];
        loop {
            let r = tcp_call(net::TCP_RECV, ipc::Message::new(net::TCP_RECV).word(h))?;
            if r.label() != 0 {
                return Err(String::from("recv failed"));
            }
            let n = r.bytes_at(1, &mut buf);
            if n > 0 {
                if body.len() + n > MAX_BODY {
                    return Err(String::from("response too large"));
                }
                body.extend_from_slice(&buf[..n]);
                continue;
            }
            if r.word(0) == net::TCP_FINISHED {
                break;
            }
            let bits = ipc::wait(ntf).unwrap_or(0);
            if bits & BIT_TIMEOUT != 0 || sys::uptime_ms() > deadline {
                return Err(alloc::format!("timeout after {} bytes", body.len()));
            }
        }
        // Parse the status line and headers.
        let hdr_end = find(&body, b"\r\n\r\n").ok_or("malformed HTTP response")?;
        let head = core::str::from_utf8(&body[..hdr_end]).map_err(|_| "non-UTF-8 headers")?;
        let status: u32 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        if status != 200 {
            return Err(alloc::format!("HTTP {status} for {path}"));
        }
        let content_length = head
            .lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-length")).map(|(_, v)| v.trim().parse::<usize>().ok()))
            .flatten();
        let mut data = body.split_off(hdr_end + 4);
        if let Some(cl) = content_length {
            if data.len() < cl {
                return Err(alloc::format!("short body: {} of {cl} bytes", data.len()));
            }
            data.truncate(cl);
        }
        Ok(data)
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
        entries.push(IndexEntry {
            name: f[0].into(),
            version: f[1].into(),
            kind: f[2].into(),
            file: f[3].into(),
            size: f[4].parse().unwrap_or(0),
            digest: f[5].into(),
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

fn install(name: &str) -> Result<String, String> {
    let entries = refresh_index()?;
    let e = entries.iter().find(|e| e.name == name).ok_or_else(|| alloc::format!("{name}: not in the repository"))?.clone();
    let (ip, port) = STATE.lock().repo.ok_or("no repository")?;
    let data = http_get(ip, port, &ipv4_str(ip), &alloc::format!("/{}", e.file))?;
    if data.len() as u64 != e.size {
        return Err(alloc::format!("{name}: size {} does not match the index ({})", data.len(), e.size));
    }
    let digest = hex(blake3::hash(&data).as_bytes());
    if digest != e.digest {
        return Err(alloc::format!("{name}: BLAKE3 mismatch (got {}.., index {}..)", &digest[..12], &e.digest[..12]));
    }
    let archive = prism_tar::Archive::new(&data);
    let mut files = Vec::new();
    for entry in archive.entries() {
        let fname = entry.name.trim_start_matches("./");
        if fname == "package.toml" || fname.is_empty() {
            continue;
        }
        files.push((String::from(fname), entry.data.to_vec()));
    }
    if files.is_empty() {
        return Err(alloc::format!("{name}: archive has no files"));
    }
    let mut st = STATE.lock();
    st.installed.retain(|i| i.name != name);
    st.installed.push(Installed {
        name: e.name.clone(),
        version: e.version.clone(),
        kind: e.kind.clone(),
        digest: digest.clone(),
        files,
    });
    dprintln!("pkgd: installed {} {} ({} bytes, {}..)", e.name, e.version, data.len(), &digest[..12]);
    Ok(alloc::format!("{} {} {}", e.name, e.version, digest))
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

fn update_all() -> Result<String, String> {
    let entries = refresh_index()?;
    let names: Vec<(String, bool)> = {
        let st = STATE.lock();
        st.installed
            .iter()
            .map(|i| (i.name.clone(), entries.iter().any(|e| e.name == i.name && e.digest != i.digest)))
            .collect()
    };
    let mut out = String::new();
    for (name, stale) in names {
        if stale {
            match install(&name) {
                Ok(r) => out.push_str(&alloc::format!("updated {r}\n")),
                Err(e) => out.push_str(&alloc::format!("failed {name}: {e}\n")),
            }
        } else {
            out.push_str(&alloc::format!("{name}: up to date\n"));
        }
    }
    if out.is_empty() {
        out.push_str("nothing installed\n");
    }
    Ok(out)
}

// --- server ----------------------------------------------------------------------------------------

fn main(_arg: u64) {
    let ntf = ipc::notification_create().expect("pkgd notification");
    STATE.lock().ntf = ntf;

    // Repository address from pkg.conf in the ramdisk, if xtask put one there.
    if let Ok((_, frames)) = mem::frame_info(slots::RAMDISK)
        && let Ok(va) = mem::map_frame(slots::RAMDISK, frames, Rights::READ)
    {
        // SAFETY: frames pages mapped read-only.
        let rd = unsafe { core::slice::from_raw_parts(va as *const u8, (frames * 4096) as usize) };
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
    serve(slots::ARG0);
}

fn serve(ep: CapSlot) -> ! {
    let mut scratch = [0u8; 512];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let reply = match msg.label() {
            pkg::LIST => match list_text() {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            pkg::INSTALL => {
                let n = msg.bytes_at(0, &mut scratch);
                let name = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim().to_string();
                match install(&name) {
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
                let mut st = STATE.lock();
                let before = st.installed.len();
                st.installed.retain(|i| i.name != name);
                if st.installed.len() < before { ipc::Message::new(0) } else { ipc::Message::new(1).bytes(b"not installed") }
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
            pkg::FILE => {
                let n = msg.bytes_at(0, &mut scratch);
                let fname = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim();
                let found = {
                    let st = STATE.lock();
                    st.installed
                        .iter()
                        .find_map(|i| i.files.iter().find(|(f, _)| f == fname).map(|(_, d)| (d.clone(), i.version.clone())))
                };
                match found {
                    Some((data, version)) => {
                        let pages = (data.len() as u64).div_ceil(4096).max(1);
                        match mem::alloc_mapped(pages) {
                            Ok((frame, va)) => {
                                // SAFETY: pages writable pages mapped at va.
                                unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), va as *mut u8, data.len()) };
                                let _ = mem::unmap_from(0, va, pages);
                                // The cap is transferred by copy; drop ours after the reply.
                                ipc::Message::new(0).word(data.len() as u64).bytes(version.as_bytes()).cap(frame)
                            }
                            Err(e) => ipc::Message::new(1).bytes(alloc::format!("{e:?}").as_bytes()),
                        }
                    }
                    None => ipc::Message::new(1),
                }
            }
            pkg::INFO => {
                let st = STATE.lock();
                let mut out = match st.repo {
                    Some((ip, port)) => alloc::format!("repository {}:{port}\n", ipv4_str(ip)),
                    None => String::from("repository: none\n"),
                };
                for i in &st.installed {
                    out.push_str(&alloc::format!("{} {} {} {}.. ({} files)\n", i.name, i.version, i.kind, &i.digest[..12], i.files.len()));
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
