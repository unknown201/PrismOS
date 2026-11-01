//! Requests from a browser tab, one text frame each: `id<TAB>op<TAB>args`. Replies are text
//! frames `id<TAB>kind<TAB>payload` (`ok`, `rows` as TSV lines, `started`, `done`, `err`)
//! and, for program output, binary frames `[id as u32 LE][bytes]`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, fabric, fs, pkg, procd, slots};
use prism_rt::{cap, ipc, mem};

use crate::http::OP_TEXT;
use crate::{BIT_EXIT, FABRIC, FSD, PKGD, PROCD, SHARED, SVC, Session};

type Frames = Vec<(u8, Vec<u8>)>;

fn errtext(r: &ipc::Reply) -> String {
    let mut b = [0u8; 400];
    let n = r.bytes_at(0, &mut b);
    let t = String::from_utf8_lossy(&b[..n]).into_owned();
    if t.is_empty() { alloc::format!("error {}", r.label()) } else { t }
}

/// A call whose reply is text at data[0].
fn text_call(m: ipc::Message<'static>, ep: CapSlot) -> Result<String, String> {
    let r = m.call(ep).map_err(|e| alloc::format!("{e:?}"))?;
    if r.label() != 0 {
        return Err(errtext(&r));
    }
    let mut b = [0u8; 936];
    let n = r.bytes_at(0, &mut b);
    Ok(String::from_utf8_lossy(&b[..n]).into_owned())
}

/// Space separated lines to TSV rows.
fn tsv(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        out.push_str(&line.split_whitespace().collect::<Vec<_>>().join("\t"));
        out.push('\n');
    }
    out
}

/// This node's name, asked of fabricd until it has one, then remembered.
pub fn self_node() -> String {
    let cached = SHARED.lock().node.clone();
    if !cached.is_empty() {
        return cached;
    }
    let Ok(r) = ipc::Message::new(fabric::SELF).call(FABRIC) else { return String::new() };
    let mut b = [0u8; 128];
    let n = r.bytes_at(1 + fabric::NODE_WORDS, &mut b);
    let name = String::from_utf8_lossy(b[..n].split(|&c| c == 0).next().unwrap_or(b"")).into_owned();
    if !name.is_empty() {
        SHARED.lock().node = name.clone();
    }
    name
}

/// (name, the other 8 node words, features) per node, this node first.
fn nodes() -> Vec<(String, [u64; 8], String)> {
    let mut out = Vec::new();
    let Ok(r) = ipc::Message::new(fabric::NODES).call(FABRIC) else { return out };
    let n = r.word(0) as usize;
    let mut names = [0u8; 936];
    let len = r.bytes_at(1 + n * fabric::NODE_WORDS, &mut names);
    let mut it = names[..len].split(|&b| b == 0);
    for i in 0..n {
        let name = String::from_utf8_lossy(it.next().unwrap_or(b"?")).into_owned();
        let features = String::from_utf8_lossy(it.next().unwrap_or(b"")).into_owned();
        let mut w = [0u64; 8];
        for (k, x) in w.iter_mut().enumerate() {
            *x = r.word(1 + i * fabric::NODE_WORDS + 1 + k);
        }
        out.push((name, w, features));
    }
    out
}

/// procd of `node`: ours, or a proxy we own.
fn procd_for(node: &str) -> Option<(CapSlot, bool)> {
    if node == self_node() {
        return Some((PROCD, false));
    }
    let q = alloc::format!("procd@{node}");
    let r = ipc::Message::new(fabric::LOOKUP).bytes(q.as_bytes()).call(FABRIC).ok()?;
    if r.label() != 0 {
        return None;
    }
    r.caps().first().map(|&c| (c, true))
}

/// A file of an installed package, from pkgd.
pub fn package_file(name: &str) -> Option<Vec<u8>> {
    let r = ipc::Message::new(pkg::FILE).bytes(name.as_bytes()).call(PKGD).ok()?;
    if r.label() != 0 {
        return None;
    }
    let &frame = r.caps().first()?;
    let len = r.word(0) as usize;
    let pages = (len as u64).div_ceil(4096).max(1);
    let out = mem::map_frame(frame, pages, Rights::READ).ok().map(|va| {
        // SAFETY: pages read-only pages mapped at va holding len bytes.
        let d = unsafe { core::slice::from_raw_parts(va as *const u8, len) }.to_vec();
        let _ = mem::unmap_from(0, va, pages);
        d
    });
    let _ = cap::delete(frame);
    out
}

fn reply(id: &str, kind: &str, payload: &str) -> Frames {
    alloc::vec![(OP_TEXT, alloc::format!("{id}\t{kind}\t{payload}").into_bytes())]
}

pub fn handle(conn: usize, text: &str) -> Frames {
    let mut parts = text.splitn(3, '\t');
    let id = parts.next().unwrap_or("0");
    let op = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");
    let r: Result<(&str, String), String> = match op {
        "run" => run(conn, id.parse().unwrap_or(0), rest).map(|s| ("started", s)),
        "stdin" => stdin(rest).map(|_| ("ok", String::new())),
        "ps" => ps().map(|s| ("rows", s)),
        "nodes" => Ok(("rows", node_rows())),
        "pkgs" => text_call(ipc::Message::new(pkg::LIST), PKGD).map(|t| ("rows", tsv(&t))),
        "services" => text_call(ipc::Message::new(prism_abi::svc::LIST), SVC).map(|t| ("rows", tsv(&t))),
        "cas" => cas_rows().map(|s| ("rows", s)),
        "ls" => ls(rest).map(|s| ("rows", s)),
        "cat" => cat(rest).map(|s| ("ok", s)),
        "fsinfo" => fsinfo().map(|s| ("ok", s)),
        "kill" => kill(rest).map(|_| ("ok", String::new())),
        "pkg" => pkg_op(rest).map(|t| ("ok", t)),
        "mkdir" => text_call(ipc::Message::new(fs::MKDIR).bytes(rest.as_bytes()), FSD).map(|_| ("ok", String::new())),
        "rm" => text_call(ipc::Message::new(fs::UNLINK).word(0).bytes(rest.as_bytes()), FSD).map(|_| ("ok", String::new())),
        "rmdir" => text_call(ipc::Message::new(fs::UNLINK).word(1).bytes(rest.as_bytes()), FSD).map(|_| ("ok", String::new())),
        "write" => write(rest).map(|_| ("ok", String::new())),
        "whoami" => Ok(("ok", self_node())),
        _ => Err(alloc::format!("unknown op {op}")),
    };
    match r {
        Ok((kind, payload)) => reply(id, kind, &payload),
        Err(e) => reply(id, "err", &e),
    }
}

/// Start a program with a console badged `id`; "pid\tnode".
fn run(conn: usize, id: u64, line: &str) -> Result<String, String> {
    let mut words: Vec<&str> = line.split_whitespace().collect();
    let hint = match words.last() {
        Some(w) if w.starts_with('@') && words.len() > 1 => words.pop().map(|w| &w[1..]).unwrap_or(""),
        _ => "",
    };
    let program = *words.first().ok_or("empty command")?;
    let args = words[1..].join(" ");
    let con = cap::mint(0, slots::ARG0, 0, Rights::SEND, id).map_err(|e| alloc::format!("console cap: {e:?}"))?;
    let blob = alloc::format!("{program}\0{args}\0\0{hint}\0");
    let r = ipc::Message::new(procd::RUN).bytes(blob.as_bytes()).cap(con).call(PROCD);
    let _ = cap::delete(con);
    let r = r.map_err(|e| alloc::format!("procd: {e:?}"))?;
    if r.label() != 0 {
        let t = errtext(&r);
        return Err(if t.contains("not installed") { alloc::format!("{program}: unknown command") } else { t });
    }
    let pid = r.word(0);
    let mut b = [0u8; 64];
    let n = r.bytes_at(1, &mut b);
    let node = String::from_utf8_lossy(&b[..n]).into_owned();
    // Exit notification from the procd that owns the process.
    let (pep, owned) = procd_for(&node).unwrap_or((PROCD, false));
    let ntf = SHARED.lock().net_ntf;
    if let Ok(c) = cap::copy(0, ntf, 0, Rights::SEND) {
        let _ = ipc::Message::new(procd::SUBSCRIBE).word(pid).word(BIT_EXIT).cap(c).call(pep);
        let _ = cap::delete(c);
    }
    SHARED.lock().sessions.push(Session {
        id,
        conn,
        pid,
        node: node.clone(),
        procd: if owned { Some(pep) } else { None },
        out: Vec::new(),
        input: Default::default(),
        subs: Vec::new(),
        done: false,
    });
    Ok(alloc::format!("{pid}\t{node}"))
}

/// Is `pid` still running according to its procd? (Finished commands stay listed for a
/// while with their final state.)
fn running(pep: CapSlot, pid: u64) -> bool {
    let Ok(r) = ipc::Message::new(procd::LIST).call(pep) else { return false };
    if r.label() != 0 {
        return false;
    }
    let n = r.word(0) as usize;
    (0..n).any(|i| r.word(1 + 4 * i) == pid && r.word(2 + 4 * i) == procd::STATE_RUNNING)
}

/// Mark sessions whose program is no longer running as done.
pub fn check_exits() {
    let live: Vec<(u64, u64, CapSlot)> = SHARED.lock().sessions.iter().filter(|s| !s.done).map(|s| (s.id, s.pid, s.procd.unwrap_or(PROCD))).collect();
    for (id, pid, pep) in live {
        let gone = !running(pep, pid);
        if gone {
            let mut sh = SHARED.lock();
            if let Some(s) = sh.sessions.iter_mut().find(|s| s.id == id) {
                s.done = true;
            }
        }
    }
}

/// Drop what a finished or abandoned session held.
pub fn release(s: Session) {
    for c in s.subs {
        let _ = cap::delete(c);
    }
    if let Some(p) = s.procd {
        let _ = cap::delete(p);
    }
}

/// "id\ttext": a line of input for a running program.
fn stdin(rest: &str) -> Result<(), String> {
    let (id, text) = rest.split_once('\t').ok_or("expected id and text")?;
    let id: u64 = id.parse().map_err(|_| "bad id")?;
    let mut sh = SHARED.lock();
    let s = sh.sessions.iter_mut().find(|s| s.id == id && !s.done).ok_or("no such program")?;
    s.input.extend(text.bytes());
    s.input.push_back(b'\r');
    let subs = s.subs.clone();
    drop(sh);
    for c in subs {
        let _ = ipc::signal(c, 1);
    }
    Ok(())
}

/// Every node's processes: node, pid, state, threads, cpu_ms, label, reason.
fn ps() -> Result<String, String> {
    let mut out = String::new();
    for (node, _, _) in nodes() {
        let Some((ep, owned)) = procd_for(&node) else { continue };
        if let Ok(r) = ipc::Message::new(procd::LIST).call(ep)
            && r.label() == 0
        {
            let n = r.word(0) as usize;
            let mut b = [0u8; 936];
            let len = r.bytes_at(1 + 4 * n, &mut b);
            let mut names = b[..len].split(|&c| c == 0);
            for i in 0..n {
                let w = |k: usize| r.word(1 + 4 * i + k);
                let state = match w(1) {
                    procd::STATE_RUNNING => "running",
                    procd::STATE_EXITED => "exited",
                    procd::STATE_KILLED => "killed",
                    procd::STATE_MOVED => "moved",
                    _ => "?",
                };
                let label = String::from_utf8_lossy(names.next().unwrap_or(b"?")).into_owned();
                let reason = String::from_utf8_lossy(names.next().unwrap_or(b"")).into_owned();
                out.push_str(&alloc::format!("{node}\t{}\t{state}\t{}\t{}\t{label}\t{reason}\n", w(0), w(2), w(3)));
            }
        }
        if owned {
            let _ = cap::delete(ep);
        }
    }
    Ok(out)
}

fn ipv4(v: u64) -> String {
    alloc::format!("{}.{}.{}.{}", (v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)
}

/// name, ipv4, rtt_us, uptime_ms, free_mib, cpus, cpu_pct, runq, features.
fn node_rows() -> String {
    let mut out = String::new();
    for (name, w, features) in nodes() {
        let rtt = if w[1] == u64::MAX { String::from("-") } else { alloc::format!("{}", w[1]) };
        out.push_str(&alloc::format!("{name}\t{}\t{rtt}\t{}\t{}\t{}\t{}\t{}\t{features}\n", ipv4(w[0]), w[2], w[4], w[5], w[6], w[7]));
    }
    out
}

/// Objects of the store: digest, size, refs.
fn cas_rows() -> Result<String, String> {
    let mut text = String::new();
    loop {
        let r = ipc::Message::new(pkg::CAS).word(text.len() as u64).bytes(b"ls").call(PKGD).map_err(|e| alloc::format!("{e:?}"))?;
        if r.label() != 0 {
            return Err(errtext(&r));
        }
        let total = r.word(0) as usize;
        let mut b = [0u8; 936];
        let n = r.bytes_at(1, &mut b);
        text.push_str(&String::from_utf8_lossy(&b[..n]));
        if n == 0 || text.len() >= total {
            break;
        }
    }
    // alias, size, tags, version, path, digest
    let mut out = String::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() >= 6 {
            out.push_str(&alloc::format!("{}\t{}\t{}\t{}\t{}\t{}\n", f[2], f[1], f[4], f[3], f[5], f[0]));
        }
    }
    Ok(out)
}

/// Directory entries: kind (d/f), size, name.
fn ls(path: &str) -> Result<String, String> {
    let path = if path.is_empty() { "/" } else { path };
    let mut out = String::new();
    let mut start = 0u64;
    loop {
        let r = ipc::Message::new(fs::READDIR).word(start).bytes(path.as_bytes()).call(FSD).map_err(|e| alloc::format!("{e:?}"))?;
        if r.label() != 0 {
            return Err(errtext(&r));
        }
        let (n, total) = (r.word(0), r.word(1));
        let mut b = [0u8; 936];
        let k = r.bytes_at(2, &mut b);
        for e in b[..k].split(|&c| c == 0).filter(|e| !e.is_empty()) {
            let t = String::from_utf8_lossy(e).into_owned();
            let mut it = t.splitn(3, ' ');
            let (kind, size, name) = (it.next().unwrap_or("f"), it.next().unwrap_or("0"), it.next().unwrap_or(""));
            out.push_str(&alloc::format!("{kind}\t{size}\t{name}\n"));
        }
        start += n;
        if n == 0 || start >= total {
            break;
        }
    }
    Ok(out)
}

/// The first 256 KiB of a file as text.
fn cat(path: &str) -> Result<String, String> {
    let r = ipc::Message::new(fs::OPEN).word(0).bytes(path.as_bytes()).call(FSD).map_err(|e| alloc::format!("{e:?}"))?;
    if r.label() != 0 {
        return Err(errtext(&r));
    }
    let (ino, size) = (r.word(0), (r.word(1) as usize).min(256 << 10));
    let mut data = Vec::with_capacity(size);
    let mut buf = [0u8; fs::MAX_BYTES];
    while data.len() < size {
        let r = ipc::Message::new(fs::READ).word(ino).word(data.len() as u64).word(fs::MAX_BYTES as u64).call(FSD).map_err(|e| alloc::format!("{e:?}"))?;
        if r.label() != 0 {
            return Err(errtext(&r));
        }
        let n = r.bytes_at(0, &mut buf);
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    Ok(String::from_utf8_lossy(&data).into_owned())
}

fn fsinfo() -> Result<String, String> {
    let r = ipc::Message::new(fs::INFO).call(FSD).map_err(|e| alloc::format!("{e:?}"))?;
    Ok(alloc::format!("{}\t{}\t{}\t{}\t{}", r.word(0), r.word(1), r.word(2), r.word(3), r.word(4)))
}

/// "node\tpid"
fn kill(rest: &str) -> Result<(), String> {
    let (node, pid) = rest.split_once('\t').ok_or("expected node and pid")?;
    let pid: u64 = pid.trim().parse().map_err(|_| "bad pid")?;
    let (ep, owned) = procd_for(node.trim()).ok_or("node not found")?;
    let r = ipc::Message::new(procd::KILL).word(pid).call(ep).map_err(|e| alloc::format!("{e:?}"));
    if owned {
        let _ = cap::delete(ep);
    }
    let r = r?;
    if r.label() != 0 { Err(String::from("no such process")) } else { Ok(()) }
}

/// "install|update|remove\tname"
fn pkg_op(rest: &str) -> Result<String, String> {
    let (op, name) = rest.split_once('\t').unwrap_or((rest, ""));
    let label = match op {
        "install" => pkg::INSTALL,
        "update" => pkg::UPDATE,
        "remove" => pkg::REMOVE,
        _ => return Err(alloc::format!("unknown package operation {op}")),
    };
    text_call(ipc::Message::new(label).bytes(name.trim().as_bytes()), PKGD)
}

/// "path\ttext": replace a file's contents.
fn write(rest: &str) -> Result<(), String> {
    let (path, text) = rest.split_once('\t').ok_or("expected path and text")?;
    let r = ipc::Message::new(fs::OPEN).word(fs::OPEN_CREATE | fs::OPEN_TRUNC).bytes(path.as_bytes()).call(FSD).map_err(|e| alloc::format!("{e:?}"))?;
    if r.label() != 0 {
        return Err(errtext(&r));
    }
    let ino = r.word(0);
    let mut off = 0u64;
    for chunk in text.as_bytes().chunks(fs::MAX_BYTES) {
        text_call(ipc::Message::new(fs::WRITE).word(ino).word(off).bytes(chunk), FSD)?;
        off += chunk.len() as u64;
    }
    Ok(())
}

// --- access ----------------------------------------------------------------------------------------

const TOKEN_FILE: &str = "/etc/web.token";

/// A small file's contents through ordinary reads, None if it does not exist.
pub fn read_file_small(path: &str) -> Option<Vec<u8>> {
    read_small(path)
}

fn read_small(path: &str) -> Option<Vec<u8>> {
    let r = ipc::Message::new(fs::OPEN).word(0).bytes(path.as_bytes()).call(FSD).ok()?;
    if r.label() != 0 {
        return None;
    }
    let (ino, size) = (r.word(0), (r.word(1) as usize).min(16384));
    let mut data = Vec::with_capacity(size);
    let mut buf = [0u8; fs::MAX_BYTES];
    while data.len() < size {
        let r = ipc::Message::new(fs::READ).word(ino).word(data.len() as u64).word(fs::MAX_BYTES as u64).call(FSD).ok()?;
        let n = r.bytes_at(0, &mut buf);
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    Some(data)
}

/// The BLAKE3 hex of the token the operator set, if any (`web token <secret>`).
fn token_hash() -> Option<String> {
    let data = read_small(TOKEN_FILE)?;
    let s = String::from_utf8_lossy(&data).trim().to_lowercase();
    if s.len() == 64 { Some(s) } else { None }
}

/// Does this token open the interface? Always, when none was set.
pub fn token_matches(token: &str) -> bool {
    match token_hash() {
        None => true,
        Some(h) => !token.is_empty() && crate::http::hex(blake3::hash(token.as_bytes()).as_bytes()) == h,
    }
}

/// Is a request with this `prism` cookie allowed in?
pub fn authorized(cookie: Option<&str>) -> bool {
    match token_hash() {
        None => true,
        Some(h) => cookie.is_some_and(|c| !c.is_empty() && crate::http::hex(blake3::hash(c.as_bytes()).as_bytes()) == h),
    }
}

// --- transfers ---------------------------------------------------------------------------------------

/// Open a file for download: (inode, size, name).
pub fn open_file(path: &str) -> Result<(u64, u64, String), String> {
    if path.is_empty() {
        return Err(String::from("no path"));
    }
    let r = ipc::Message::new(fs::OPEN).word(0).bytes(path.as_bytes()).call(FSD).map_err(|e| alloc::format!("{e:?}"))?;
    if r.label() != 0 {
        return Err(errtext(&r));
    }
    let name = path.rsplit('/').next().unwrap_or(path).to_string();
    Ok((r.word(0), r.word(1), name))
}

/// Open a store object (by ref name or digest prefix) for download: (inode, size, name).
pub fn open_object(id: &str) -> Result<(u64, u64, String), String> {
    let r = ipc::Message::new(pkg::CAS_GET).bytes(id.as_bytes()).call(PKGD).map_err(|e| alloc::format!("{e:?}"))?;
    if r.label() != 0 {
        return Err(errtext(&r));
    }
    let mut b = [0u8; 400];
    let n = r.bytes_at(1, &mut b);
    let mut parts = b[..n].split(|&c| c == 0);
    let digest = String::from_utf8_lossy(parts.next().unwrap_or(b"")).into_owned();
    let path = String::from_utf8_lossy(parts.next().unwrap_or(b"")).into_owned();
    let refs = String::from_utf8_lossy(parts.next().unwrap_or(b"")).into_owned();
    let tree = String::from_utf8_lossy(parts.next().unwrap_or(b"")).into_owned();
    // Named after its place in the tree, else its first alias, else its digest.
    let name = tree
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
        .map(String::from)
        .or_else(|| refs.split_whitespace().next().map(|r| r.split('@').next().unwrap_or(r).rsplit('/').next().unwrap_or(r).to_string()).filter(|n| !n.is_empty()))
        .unwrap_or_else(|| alloc::format!("{}.bin", &digest[..16.min(digest.len())]));
    let (ino, size, _) = open_file(&path)?;
    Ok((ino, size, name))
}

/// Create (or truncate) a file for upload; the inode.
pub fn create_file(path: &str) -> Result<u64, String> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(String::from("expected an absolute path"));
    }
    let r = ipc::Message::new(fs::OPEN).word(fs::OPEN_CREATE | fs::OPEN_TRUNC).bytes(path.as_bytes()).call(FSD).map_err(|e| alloc::format!("{e:?}"))?;
    if r.label() != 0 {
        return Err(errtext(&r));
    }
    Ok(r.word(0))
}

/// Start a streamed object in the store; the transfer id.
pub fn begin_object(name: &str, tags: &str) -> Result<u64, String> {
    if name.is_empty() {
        return Err(String::from("expected a name"));
    }
    let tags = if tags.is_empty() { "file" } else { tags };
    // Uploads land in the tree too: models under /models, anything else under /objects.
    let dir = if tags.split(',').any(|t| t == "model") { "/models" } else { "/objects" };
    let s = alloc::format!("{name} - {tags} {dir}/{name}");
    let r = ipc::Message::new(pkg::CAS_PUT_BEGIN).bytes(s.as_bytes()).call(PKGD).map_err(|e| alloc::format!("{e:?}"))?;
    if r.label() != 0 {
        return Err(errtext(&r));
    }
    Ok(r.word(0))
}
