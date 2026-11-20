//! `store`: the node's store (`casd`, CasFS), its one storage interface. Everything stored is
//! a node with tags and attributes; aliases are paths that organise it for people (and for
//! Linux programs, through `linuxd`). A target is an alias path, `#<node id>` or
//! `@<digest prefix>`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use prism_abi::slots;
use prism_commands::{Console, Out};
use prism_store::{Cluster, Entry, NODE, hex};

prism_rt::entry!(main);

const USAGE: &str = "usage: store ls [path] | find [query] | stat <target> | cat <target>\r\n\
\x20      | put <path> <text> | append <path> <text>   (\\n in the text is a new line, \\t a tab)\r\n\
\x20      | rm <target> | mkdir <path> | rmdir <path>\r\n\
\x20      | tag <target> <tag>... | untag <target> <tag>... | attr <target> [key [value]]\r\n\
\x20      | alias <target> <path> | unalias <path> | mv <from> <to>\r\n\
\x20      | share <target> <who>... | unshare <target> <who>...\r\n\
\x20        (who: public = anyone reads; everyone = every account reads and writes;\r\n\
\x20         a person or group name = they read and write)\r\n\
\x20      | history <target> | restore <target> <seq> | verify [query] | info | clean\r\n\
\x20      | usage [all]   (what you keep on each node, against your quota; all: everyone's)\r\n\
\x20      | snapshot list | snapshot create <name> [query] | snapshot show|drop|restore <name>\r\n\
\x20      | unlock <secret>   (an encrypted pool whose secret the host did not supply)\r\n\
targets: /alias/path, ~/path (your home), #<node id>, @<digest prefix>, or tags naming one node\r\n\
\x20        (`store cat readme`); you see your own nodes, what is shared with you and the system's\r\n\
queries: tags, key:*, -tag\r\n";

/// The machine's store: this node's casd first, every other node's through the fabric.
fn s() -> Cluster {
    Cluster::new(slots::ARG6, slots::ARG2)
}

fn size(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => alloc::format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => alloc::format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => alloc::format!("{} KiB", n >> 10),
        n => alloc::format!("{n} B"),
    }
}

/// The time in pool milliseconds as `YYYY-MM-DD hh:mm` (UTC).
fn when(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86400, secs % 86400);
    // Civil from days (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    alloc::format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, (rem / 60) % 60)
}

fn node(t: &str) -> Result<u64, String> {
    // Not a path, an id or a digest: tags, and they must name exactly one node.
    if !t.starts_with(['/', '~', '#', '@']) {
        let q = t.replace(',', " ");
        let mut found = s().find(&q).map_err(|e| alloc::format!("{t}: {}", e.msg))?;
        // Several versions of the same thing: the installed one(s).
        if found.len() > 1
            && let Ok(installed) = s().find(&alloc::format!("{q} installed"))
            && !installed.is_empty()
        {
            found = installed;
        }
        // The same content on several nodes (each seeds its own copy of the boot image's
        // files) is one thing: the first copy, this node's when it has one.
        if found.len() > 1 {
            let digests: Vec<Option<[u8; 32]>> = found.iter().map(|&id| s().stat(id).ok().and_then(|st| st.digest)).collect();
            if digests[0].is_some() && digests.iter().all(|d| *d == digests[0]) {
                found.truncate(1);
            }
        }
        return match found.as_slice() {
            [one] => Ok(*one),
            [] => Err(alloc::format!("{t}: no node has these tags")),
            many => Err(alloc::format!("{t}: {} nodes have these tags (`store find {t}`)", many.len())),
        };
    }
    s().node(t).map_err(|e| alloc::format!("{t}: {}", e.msg))
}

/// One line per node: id, size, name (alias or #id), tags.
fn node_line(o: &mut Out, id: u64) {
    let Ok(st) = s().stat(id) else { return };
    let label = s().label(id);
    let name = st.aliases.first().cloned().unwrap_or_else(|| label.clone());
    let _ = write!(o, "{:<7} {:>9}  {:<40} {}\r\n", label, size(st.size), name, st.tags.join(" "));
}

fn ls(o: &mut Out, path: &str) -> Result<(), String> {
    let st = s();
    let entries = st.list(path).map_err(|e| alloc::format!("{path}: {}", e.msg))?;
    if entries.is_empty() {
        let _ = write!(o, "(empty)\r\n");
    }
    for e in entries {
        if e.folder {
            let _ = write!(o, "{:>9}  {}/\r\n", "", e.name);
        } else {
            let (tags, owner) = st.stat(e.id).map(|x| (x.tags.join(" "), x.owner_name)).unwrap_or_default();
            let _ = write!(o, "{:>9}  {:<32} {:<7} {:<8} {tags}\r\n", size(e.size), e.name, st.label(e.id), owner);
        }
    }
    Ok(())
}

fn limit(n: u64, unit: fn(u64) -> String) -> String {
    if n == u64::MAX { String::from("no limit") } else { unit(n) }
}

/// What the caller keeps on each node (quotas are per node), or everyone's (admins).
fn usage(o: &mut Out, all: bool) -> Result<(), String> {
    let c = s();
    let (_, me) = c.me();
    let mut stores: Vec<(String, prism_store::Store)> = alloc::vec![(me, c.local)];
    for (_, name, cap) in c.peers() {
        stores.push((name, prism_store::Store(cap)));
    }
    for (node, st) in stores {
        if all {
            let _ = write!(o, "{node}:\r\n");
            match st.usage_all() {
                Ok(rows) => {
                    for (name, b, n, qb, qn) in rows {
                        let _ = write!(o, "  {name:<12} {:>9} of {:<10} {n:>6} of {} nodes\r\n", size(b), limit(qb, size), limit(qn, |x| alloc::format!("{x}")));
                    }
                }
                Err(e) => {
                    let _ = write!(o, "  {}\r\n", e.msg);
                }
            }
        } else {
            match st.usage() {
                Ok([b, qb, n, qn, h]) => {
                    let _ = write!(o, "{node:<12} {:>9} of {:<10} {n:>6} of {} nodes, {h} open\r\n", size(b), limit(qb, size), limit(qn, |x| alloc::format!("{x}")));
                }
                Err(e) => {
                    let _ = write!(o, "{node:<12} {}\r\n", e.msg);
                }
            }
        }
    }
    Ok(())
}

/// The tag that shares with `who` (see `store share`).
fn share_tag(who: &str) -> String {
    match who {
        "public" | "anyone" => String::from(prism_abi::store::PUBLIC),
        "everyone" | "all" => String::from(prism_abi::store::SHARED),
        name => alloc::format!("{}{name}", prism_abi::store::SHARE_PREFIX),
    }
}

/// Who besides its owner (and admins) may use a node, from its tags.
fn access_of(tags: &[String]) -> String {
    let mut out: Vec<String> = Vec::new();
    if prism_abi::store::system_file(tags) {
        out.push(String::from("everyone reads (a system file)"));
    }
    for t in tags {
        if t == prism_abi::store::PUBLIC {
            out.push(String::from("anyone reads (public)"));
        } else if t == prism_abi::store::SHARED {
            out.push(String::from("every account reads and writes (shared)"));
        } else if let Some(n) = t.strip_prefix(prism_abi::store::SHARE_PREFIX) {
            out.push(alloc::format!("{n} reads and writes"));
        }
    }
    if out.is_empty() { String::from("private (its owner and admins; policy rules may add readers)") } else { out.join("; ") }
}

fn stat(o: &mut Out, t: &str) -> Result<(), String> {
    let st = s();
    if let Ok(r) = st.resolve(t)
        && let Entry::Folder(f) = r.entry
    {
        let _ = write!(o, "folder {t} (#{f}), {} entries\r\n", r.size);
        return Ok(());
    }
    let id = node(t)?;
    let x = st.stat(id).map_err(|e| e.msg)?;
    let _ = write!(o, "node     {}\r\nsize     {} ({} bytes)\r\n", st.label(id), size(x.size), x.size);
    let _ = write!(o, "content  {}\r\n", x.digest.map(|d| alloc::format!("blake3:{}", hex(&d))).unwrap_or_else(|| String::from("(digest computed on demand: `store verify`)")));
    let _ = write!(o, "tags     {}\r\n", if x.tags.is_empty() { String::from("(none)") } else { x.tags.join(" ") });
    let _ = write!(o, "aliases  {}\r\n", if x.aliases.is_empty() { String::from("(none: unfiled)") } else { x.aliases.join("  ") });
    let _ = write!(o, "owner    {}   created {}   modified {}\r\n", if x.owner_name.is_empty() { alloc::format!("#{}", x.owner) } else { x.owner_name.clone() }, when(x.created), when(x.modified));
    let _ = write!(o, "access   {}\r\n", access_of(&x.tags));
    let _ = write!(o, "chunks   {} average\r\n", size(x.chunk_avg as u64));
    for (k, v) in st.attrs(id).map_err(|e| e.msg)? {
        let _ = write!(o, "attr     {k} = {}\r\n", String::from_utf8_lossy(&v));
    }
    if x.truncated {
        let _ = write!(o, "(more tags or aliases than fit in one reply)\r\n");
    }
    Ok(())
}

fn cat(o: &mut Out, t: &str) -> Result<(), String> {
    let data = s().read_all(node(t)?).map_err(|e| e.msg)?;
    for line in String::from_utf8_lossy(&data[..data.len().min(256 << 10)]).lines() {
        let _ = write!(o, "{line}\r\n");
    }
    Ok(())
}

/// The last `kib` KiB of a file, from the first whole line (a log's latest entries: a
/// whole log can be more than the console passes on).
fn tail(o: &mut Out, t: &str, kib: usize) -> Result<(), String> {
    let data = s().read_all(node(t)?).map_err(|e| e.msg)?;
    let want = kib.clamp(1, 256) << 10;
    let mut from = data.len().saturating_sub(want);
    if from > 0 {
        from += data[from..].iter().position(|&b| b == b'\n').map_or(0, |i| i + 1);
    }
    for line in String::from_utf8_lossy(&data[from..]).lines() {
        let _ = write!(o, "{line}\r\n");
    }
    Ok(())
}

fn put(o: &mut Out, path: &str, text: &str, append: bool) -> Result<(), String> {
    let st = s();
    // A line typed at a console cannot hold a new line: `\n` and `\t` stand for them.
    let text = &text.replace("\\n", "\n").replace("\\t", "\t");
    if append && let Ok(id) = st.node(path) {
        st.write(NODE | id, u64::MAX, text.as_bytes()).map_err(|e| e.msg)?;
        let _ = write!(o, "appended {} bytes to {path}\r\n", text.len());
        return Ok(());
    }
    let id = st.write_path(path, &[], text.as_bytes()).map_err(|e| e.msg)?;
    let _ = write!(o, "wrote {} bytes to {path} ({})\r\n", text.len(), st.label(id));
    Ok(())
}

/// `store fetch <url> <path> [--blake3 <hex>] [tags...]`: an HTTP file into the store as it
/// streams in (a root file system archive to install: `rootfs:<name> installed`), never held
/// whole here.
///
/// With `--blake3` the content must have that BLAKE3 digest (casd's content digest, the one
/// pkgd and `rootfs_digest` in manifests use): it is written to a node with no path and no
/// tags, and only when the digest matches does it get its path, its tags and a `blake3`
/// attribute; otherwise the node is deleted and nothing is tagged. Without a digest the
/// `installed` tag is refused (spec 5.6: installed code is digest-verified).
fn fetch(o: &mut Out, url: &str, path: &str, args: &[&str]) -> Result<(), String> {
    use prism_commands::llm::gpu::Gpu;
    use prism_commands::llm::http::Stream;
    let mut want: Option<String> = None;
    let mut tags: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--blake3" {
            let hex = args.get(i + 1).ok_or("--blake3 needs the 64-hex-digit digest")?;
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(String::from("--blake3 needs the 64-hex-digit digest"));
            }
            want = Some(hex.to_ascii_lowercase());
            i += 2;
        } else {
            tags.push(args[i]);
            i += 1;
        }
    }
    if want.is_none() && tags.contains(&"installed") {
        return Err(String::from("refused: an installed file needs its digest (`store fetch <url> <path> --blake3 <digest> ... installed`)"));
    }
    let st = s();
    let mut stream = Stream::get(url)?;
    let frame = Gpu::frame(4 << 20)?;
    // Checked first: no path and no tags until the content is what was asked for.
    let id = match &want {
        Some(_) => st.create(&[], None, false),
        None => st.create(&tags, Some(path), true),
    }
    .map_err(|e| alloc::format!("{path}: {}", e.msg))?;
    let (h, _) = st.open(id, prism_abi::store::OPEN_WRITE | prism_abi::store::OPEN_TRUNC).map_err(|e| e.msg)?;
    let t0 = prism_rt::sys::uptime_ms();
    let mut at = 0u64;
    let result = loop {
        let n = match stream.read_into(frame.cap, frame.bytes(), 0, 4 << 20) {
            Ok(0) => break Ok(()),
            Ok(n) => n,
            Err(e) => break Err(e),
        };
        if let Err(e) = st.write_frame(h, at, n, frame.cap) {
            break Err(e.msg);
        }
        at += n as u64;
    };
    let closed = st.close(h).map_err(|e| e.msg);
    if let Err(e) = result.and(closed.map(|_| ())) {
        if want.is_some() {
            let _ = st.delete(id);
        }
        return Err(e);
    }
    if let Some(want) = &want {
        let got = st.digest(id).map(|d| d.iter().map(|b| alloc::format!("{b:02x}")).collect::<String>());
        match got {
            Ok(got) if got == *want => {}
            got => {
                let _ = st.delete(id);
                let got = got.map(|g| alloc::format!("{}..", &g[..16])).unwrap_or_else(|e| e.msg);
                return Err(alloc::format!("refused: {url} has BLAKE3 {got}, not {}..; nothing kept or tagged", &want[..16]));
            }
        }
        let placed = (|| {
            st.alias_set(id, path, true)?;
            st.set_attr(id, "blake3", want.as_bytes())?;
            for t in &tags {
                st.tag(id, t)?;
            }
            Ok::<_, prism_store::Error>(())
        })();
        if let Err(e) = placed {
            let _ = st.delete(id);
            return Err(alloc::format!("{path}: {}", e.msg));
        }
    }
    let ms = (prism_rt::sys::uptime_ms() - t0).max(1);
    let _ = write!(o, "fetched {at} bytes into {path} ({}) in {} s, {} MiB/s{}\r\n", st.label(id), ms / 1000, at * 1000 / ms >> 20,
        if want.is_some() { ", BLAKE3 verified" } else { "" });
    Ok(())
}

fn verify(o: &mut Out, q: &str) -> Result<(), String> {
    let st = s();
    let (mut ok, mut bad) = (0, Vec::new());
    for id in st.find(q).map_err(|e| e.msg)? {
        match st.verify(id) {
            Ok(()) => ok += 1,
            Err(e) => bad.push(alloc::format!("{}: {}", st.label(id), e.msg)),
        }
    }
    let _ = write!(o, "{ok} node(s) verified{}\r\n", if bad.is_empty() { String::new() } else { alloc::format!(", {} FAILED", bad.len()) });
    for b in bad {
        let _ = write!(o, "  {b}\r\n");
    }
    Ok(())
}

fn info(o: &mut Out) -> Result<(), String> {
    let i = s().info().map_err(|e| e.msg)?;
    let nodes = s().find("").map(|v| v.len()).unwrap_or(0);
    let _ = write!(o, "store (casd, CasFS): {nodes} node(s), generation {}\r\n", i[0]);
    let _ = write!(o, "chunks   {} of {} segments of {} in use ({} of {})\r\n", i[3], i[4], size(i[5]), size(i[3] * i[5]), size(i[4] * i[5]));
    let _ = write!(o, "metadata {} of {} pages ({} of {})\r\n", i[1], i[2], size(i[1] * 4096), size(i[2] * 4096));
    let _ = write!(o, "commits  explicit {} sync {} quiet {} pressure {} age {}; intent-log writes {} (since casd started)\r\n", i[6], i[7], i[8], i[9], i[10], i[11]);
    let _ = write!(o, "cleaner  {} segment(s) emptied, {} moved; chunks are {}\r\n", i[12], size(i[13]), if i[14] == 1 { "encrypted at rest" } else { "not encrypted" });
    let _ = write!(o, "reclaim  {} of dead data in sealed segments (the cleaner gives it back)\r\n", size(i[15]));
    Ok(())
}

fn main(_arg: u64) {
    let con = Console::new();
    let args = prism_commands::args();
    let a = args.trim();
    let words: Vec<&str> = a.split_whitespace().collect();
    // Text after the first two words, as typed.
    let text = a.splitn(3, char::is_whitespace).nth(2).unwrap_or("").trim_start();
    let st = s();
    let mut o = Out(&con, String::new());
    let r: Result<(), String> = match words.as_slice() {
        ["ls"] => ls(&mut o, "/"),
        ["ls", p] => ls(&mut o, p),
        ["find", ..] => {
            let q = a.strip_prefix("find").unwrap_or("").trim();
            st.find(q).map_err(|e| e.msg).map(|ids| {
                for id in &ids {
                    node_line(&mut o, *id);
                }
                let _ = write!(o, "{} node(s)\r\n", ids.len());
            })
        }
        ["stat", t] => stat(&mut o, t),
        ["cat", t] => cat(&mut o, t),
        ["tail", t] => tail(&mut o, t, 32),
        ["tail", t, kib] => tail(&mut o, t, kib.parse().unwrap_or(32)),
        ["put", p, ..] => put(&mut o, p, text, false),
        ["fetch", url, p, tags @ ..] => fetch(&mut o, url, p, tags),
        ["append", p, ..] => put(&mut o, p, text, true),
        ["rm", t] => node(t).and_then(|id| st.delete(id).map_err(|e| e.msg)).map(|_| {
            let _ = write!(o, "deleted {t}\r\n");
        }),
        ["mkdir", p] => st.mkdir(p).map_err(|e| e.msg),
        ["rmdir", p] => st.rmdir(p).map_err(|e| e.msg),
        ["tag", t, tags @ ..] if !tags.is_empty() => node(t).and_then(|id| tags.iter().try_for_each(|g| st.tag(id, g).map_err(|e| alloc::format!("{g}: {}", e.msg)))),
        ["untag", t, tags @ ..] if !tags.is_empty() => node(t).and_then(|id| tags.iter().try_for_each(|g| st.untag(id, g).map_err(|e| alloc::format!("{g}: {}", e.msg)))),
        ["attr", t] => node(t).and_then(|id| st.attrs(id).map_err(|e| e.msg)).map(|attrs| {
            for (k, v) in attrs {
                let _ = write!(o, "{k} = {}\r\n", String::from_utf8_lossy(&v));
            }
        }),
        ["attr", t, k] => node(t).and_then(|id| st.get_attr(id, k).map_err(|e| e.msg)).map(|v| {
            let _ = write!(o, "{}\r\n", v.map(|v| String::from_utf8_lossy(&v).into_owned()).unwrap_or_else(|| String::from("(unset)")));
        }),
        ["attr", t, k, ..] => {
            let value = a.splitn(4, char::is_whitespace).nth(3).unwrap_or("").trim_start();
            node(t).and_then(|id| st.set_attr(id, k, value.as_bytes()).map_err(|e| e.msg))
        }
        ["alias", t, p] => node(t).and_then(|id| st.alias_set(id, p, false).map_err(|e| e.msg)).map(|_| ()),
        ["unalias", p] => st.alias_del(p).map_err(|e| e.msg).map(|id| {
            let l = st.label(id);
            let _ = write!(o, "{p} removed; node {l} stays (`store rm {l}` deletes it)\r\n");
        }),
        ["mv", f, t] => st.alias_move(f, t, false).map_err(|e| e.msg).map(|_| ()),
        ["share", t, who @ ..] if !who.is_empty() => node(t).and_then(|id| {
            who.iter().try_for_each(|w| st.tag(id, &share_tag(w)).map_err(|e| alloc::format!("{w}: {}", e.msg)))?;
            let tags = st.stat(id).map(|x| x.tags).unwrap_or_default();
            let _ = write!(o, "{t}: {}\r\n", access_of(&tags));
            Ok(())
        }),
        ["unshare", t, who @ ..] if !who.is_empty() => node(t).and_then(|id| {
            who.iter().try_for_each(|w| st.untag(id, &share_tag(w)).map_err(|e| alloc::format!("{w}: {}", e.msg)))?;
            let tags = st.stat(id).map(|x| x.tags).unwrap_or_default();
            let _ = write!(o, "{t}: {}\r\n", access_of(&tags));
            Ok(())
        }),
        ["history", t] => node(t).and_then(|id| st.history(id).map_err(|e| e.msg)).map(|h| {
            if h.is_empty() {
                let _ = write!(o, "no versions kept (tag the node `history` or `history:<n>` to keep them)\r\n");
            }
            for line in h.lines() {
                let f: Vec<&str> = line.split(' ').collect();
                if f.len() >= 5 {
                    let _ = write!(o, "version {:<6} {:>9}  {}  by {}  {}\r\n", f[0], size(f[1].parse().unwrap_or(0)), when(f[2].parse().unwrap_or(0)), f[3], &f[4][..16.min(f[4].len())]);
                }
            }
        }),
        ["restore", t, seq] => match seq.parse() {
            Ok(n) => node(t).and_then(|id| st.restore(id, n).map_err(|e| e.msg)),
            Err(_) => Err(String::from("expected a version number from `store history`")),
        },
        ["verify"] => verify(&mut o, ""),
        ["verify", ..] => verify(&mut o, a.strip_prefix("verify").unwrap_or("").trim()),
        ["info"] => info(&mut o),
        ["usage"] => usage(&mut o, false),
        ["usage", "all"] => usage(&mut o, true),
        ["unlock", secret] => st.local.unlock(secret.as_bytes()).map_err(|e| e.msg).map(|_| {
            let _ = write!(o, "store unlocked; services that started without it pick it up when restarted\r\n");
        }),
        ["clean"] => st.local.clean(64).map_err(|e| e.msg).map(|(n, b)| {
            let _ = write!(o, "{n} segment(s) emptied, {} moved\r\n", size(b));
        }),
        ["snapshot", "list"] => st.local.snapshot(prism_abi::store::SNAP_LIST, "", "").map_err(|e| e.msg).map(|t| {
            if t.is_empty() {
                let _ = write!(o, "no snapshots\r\n");
            }
            for l in t.lines() {
                let f: Vec<&str> = l.split(' ').collect();
                if f.len() >= 4 {
                    let _ = write!(o, "{:<20} {}  {} node(s)  {}\r\n", f[0], when(f[1].parse().unwrap_or(0)), f[2], size(f[3].parse().unwrap_or(0)));
                }
            }
        }),
        ["snapshot", "create", name, ..] => {
            let q = a.splitn(4, char::is_whitespace).nth(3).unwrap_or("").trim();
            st.local.snapshot(prism_abi::store::SNAP_CREATE, name, q).map_err(|e| e.msg).map(|t| {
                let f: Vec<&str> = t.split(' ').collect();
                let _ = write!(o, "snapshot {name}: {} node(s), {} of content (shared, nothing copied)\r\n", f.first().unwrap_or(&"0"), size(f.get(1).and_then(|x| x.parse().ok()).unwrap_or(0)));
            })
        }
        ["snapshot", "show", name] => st.local.snapshot(prism_abi::store::SNAP_SHOW, name, "").map_err(|e| e.msg).map(|t| {
            for l in t.lines() {
                let f: Vec<&str> = l.split(' ').collect();
                if f.len() >= 2 {
                    let now = st.stat(f[0].parse().unwrap_or(0)).ok();
                    let name = now.as_ref().and_then(|s| s.aliases.first().cloned()).unwrap_or_else(|| alloc::format!("#{} (deleted)", f[0]));
                    let changed = now.as_ref().is_some_and(|s| s.digest.map(|d| hex(&d)).as_deref() != f.get(2).copied());
                    let _ = write!(o, "#{:<6} {:>9}  {name}{}\r\n", f[0], size(f[1].parse().unwrap_or(0)), if changed { "  (changed since)" } else { "" });
                }
            }
        }),
        ["snapshot", "drop", name] => st.local.snapshot(prism_abi::store::SNAP_DROP, name, "").map_err(|e| e.msg).map(|_| {
            let _ = write!(o, "snapshot {name} dropped\r\n");
        }),
        ["snapshot", "restore", name] => st.local.snapshot(prism_abi::store::SNAP_RESTORE, name, "").map_err(|e| e.msg).map(|t| {
            let f: Vec<&str> = t.split(' ').collect();
            let _ = write!(o, "snapshot {name}: {} node(s) restored, {} unchanged, {} deleted since\r\n", f.first().unwrap_or(&"0"), f.get(1).unwrap_or(&"0"), f.get(2).unwrap_or(&"0"));
        }),
        _ => {
            con.write(USAGE);
            Ok(())
        }
    };
    if let Err(e) = r {
        let _ = write!(o, "store: {e}\r\n");
    }
}
