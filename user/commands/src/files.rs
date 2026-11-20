//! Files in the machine's store, for `store` and the short commands over it (minimal-base
//! proposal Section 5): ls, cat, rm, mkdir, mv, stat, find, cp, touch, head, tail, wc, grep,
//! du, df, hexdump. A target is an alias path (`/etc/x`, `~/notes`), `#<node id>`,
//! `@<digest prefix>`, or tags naming one node (`readme`). There is no working directory:
//! paths are whole, `~` is your home.
//!
//! Each command takes its arguments as typed (`args`) and writes to an [`Out`]; errors come
//! back as text for the caller to print with its own name.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use prism_abi::slots;
use prism_store::{Cluster, Entry, NODE, hex};

use crate::Out;

/// What a file command reads at most of one file (the console is not a pager).
const READ_MAX: usize = 4 << 20;

/// The machine's store: this node's casd first, every other node's through the fabric
/// (a command's manifest grants `store` and `fabric`).
pub fn s() -> Cluster {
    Cluster::new(slots::ARG6, slots::ARG2)
}

pub fn size(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => alloc::format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => alloc::format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => alloc::format!("{} KiB", n >> 10),
        n => alloc::format!("{n} B"),
    }
}

/// Unix milliseconds as `YYYY-MM-DD hh:mm` (UTC).
pub fn when(ms: u64) -> String {
    let (date, secs) = civil(ms);
    alloc::format!("{date} {:02}:{:02}", secs / 3600, (secs / 60) % 60)
}

/// (`YYYY-MM-DD`, seconds into the day) of Unix milliseconds.
fn civil(ms: u64) -> (String, u64) {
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
    (alloc::format!("{y:04}-{m:02}-{d:02}"), rem)
}

/// The node a target names.
pub fn node(t: &str) -> Result<u64, String> {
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
            many => Err(alloc::format!("{t}: {} nodes have these tags (`find {t}`)", many.len())),
        };
    }
    s().node(t).map_err(|e| alloc::format!("{t}: {}", e.msg))
}

/// Whether a target is a folder (an alias directory).
fn is_folder(t: &str) -> bool {
    matches!(s().resolve(t), Ok(r) if matches!(r.entry, Entry::Folder(_)))
}

/// A file's bytes, at most [`READ_MAX`].
pub fn read(t: &str) -> Result<Vec<u8>, String> {
    let id = node(t)?;
    let st = s();
    let size = st.stat(id).map(|x| x.size).unwrap_or(0);
    if size as usize > READ_MAX {
        return Err(alloc::format!("{t}: {} is more than this command reads ({})", self::size(size), self::size(READ_MAX as u64)));
    }
    st.read_all(id).map_err(|e| alloc::format!("{t}: {}", e.msg))
}

/// One line per node: id, size, name (alias or #id), tags.
pub fn node_line(o: &mut Out, id: u64) {
    let Ok(st) = s().stat(id) else { return };
    let label = s().label(id);
    let name = st.aliases.first().cloned().unwrap_or_else(|| label.clone());
    let _ = write!(o, "{:<7} {:>9}  {:<40} {}\r\n", label, size(st.size), name, st.tags.join(" "));
}

/// The words of a command line, and its flags (`-n`, `-i`; `-n 20` is a flag with a value
/// when `valued` names it). `--` ends the flags.
pub struct Args<'a> {
    pub words: Vec<&'a str>,
    pub flags: Vec<(char, Option<&'a str>)>,
}

impl<'a> Args<'a> {
    pub fn parse(line: &'a str, valued: &str) -> Args<'a> {
        let mut words = Vec::new();
        let mut flags = Vec::new();
        let mut it = line.split_whitespace();
        let mut done = false;
        while let Some(w) = it.next() {
            if done || !w.starts_with('-') || w == "-" {
                words.push(w);
            } else if w == "--" {
                done = true;
            } else {
                let cs: Vec<char> = w[1..].chars().collect();
                for (i, c) in cs.iter().enumerate() {
                    if valued.contains(*c) {
                        // `-n20` or `-n 20`.
                        let rest = &w[1 + w[1..].char_indices().nth(i).map(|(b, _)| b).unwrap_or(0) + c.len_utf8()..];
                        flags.push((*c, Some(if rest.is_empty() { it.next().unwrap_or("") } else { rest })));
                        break;
                    }
                    flags.push((*c, None));
                }
            }
        }
        Args { words, flags }
    }

    pub fn has(&self, c: char) -> bool {
        self.flags.iter().any(|(f, _)| *f == c)
    }

    pub fn value(&self, c: char) -> Option<&'a str> {
        self.flags.iter().rev().find(|(f, _)| *f == c).and_then(|(_, v)| *v)
    }

    pub fn number(&self, c: char, default: usize) -> Result<usize, String> {
        match self.value(c) {
            Some(v) => v.parse().map_err(|_| alloc::format!("-{c}: expected a number, not {v:?}")),
            None => Ok(default),
        }
    }
}

// --- the commands -----------------------------------------------------------------------------

/// `ls [path...]`: a folder's entries (size, name, node, owner, tags), or one file's line.
pub fn ls(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "");
    let paths = if a.words.is_empty() { alloc::vec!["/"] } else { a.words.clone() };
    let st = s();
    for (i, path) in paths.iter().enumerate() {
        if paths.len() > 1 {
            let _ = write!(o, "{}{path}:\r\n", if i > 0 { "\r\n" } else { "" });
        }
        if !path.starts_with(['/', '~']) || !is_folder(path) {
            // A file (or tags naming one): its line.
            if let Ok(id) = node(path)
                && !is_folder(path)
            {
                node_line(o, id);
                continue;
            }
        }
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
    }
    Ok(())
}

/// `cat <target...>`.
pub fn cat(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "");
    if a.words.is_empty() {
        return Err(String::from("usage: cat <file...>"));
    }
    for t in &a.words {
        let data = read(t)?;
        for line in String::from_utf8_lossy(&data[..data.len().min(256 << 10)]).lines() {
            let _ = write!(o, "{line}\r\n");
        }
    }
    Ok(())
}

/// `rm <target...>`: deletes nodes (a folder: `rmdir`).
pub fn rm(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "");
    if a.words.is_empty() {
        return Err(String::from("usage: rm <file...>"));
    }
    for t in &a.words {
        if is_folder(t) {
            return Err(alloc::format!("{t}: a folder (`store rmdir {t}` once it is empty)"));
        }
        let id = node(t)?;
        s().delete(id).map_err(|e| alloc::format!("{t}: {}", e.msg))?;
        let _ = write!(o, "deleted {t}\r\n");
    }
    Ok(())
}

/// `mkdir [-p] <path...>`: folders (-p: and their parents; existing ones are fine).
pub fn mkdir(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "");
    if a.words.is_empty() {
        return Err(String::from("usage: mkdir [-p] <path...>"));
    }
    let st = s();
    for p in &a.words {
        if a.has('p') {
            let mut at = String::new();
            for part in p.split('/').filter(|x| !x.is_empty()) {
                at.push('/');
                at.push_str(part);
                if !is_folder(&at) {
                    st.mkdir(&at).map_err(|e| alloc::format!("{at}: {}", e.msg))?;
                }
            }
        } else {
            st.mkdir(p).map_err(|e| alloc::format!("{p}: {}", e.msg))?;
        }
        let _ = o;
    }
    Ok(())
}

/// The destination path for `mv`/`cp`: into a folder keeps the source's name.
fn into(from: &str, to: &str) -> String {
    if is_folder(to) {
        let name = from.rsplit('/').next().unwrap_or(from);
        alloc::format!("{}/{name}", to.trim_end_matches('/'))
    } else {
        String::from(to)
    }
}

/// `mv <from> <to>`: moves an alias (the node stays the same).
pub fn mv(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "");
    let [from, to] = a.words.as_slice() else { return Err(String::from("usage: mv <from> <to>")) };
    let to = into(from, to);
    s().alias_move(from, &to, false).map_err(|e| alloc::format!("{from}: {}", e.msg))?;
    let _ = write!(o, "{from} -> {to}\r\n");
    Ok(())
}

/// `cp <from> <to>`: a new node with the same content (and no tags of the source's).
pub fn cp(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "");
    let [from, to] = a.words.as_slice() else { return Err(String::from("usage: cp <from> <to>")) };
    let data = read(from)?;
    let to = into(from, to);
    let st = s();
    let id = st.write_path(&to, &[], &data).map_err(|e| alloc::format!("{to}: {}", e.msg))?;
    let _ = write!(o, "copied {} to {to} ({})\r\n", size(data.len() as u64), st.label(id));
    Ok(())
}

/// `touch <path...>`: makes an empty file where there is none.
pub fn touch(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "");
    if a.words.is_empty() {
        return Err(String::from("usage: touch <path...>"));
    }
    let st = s();
    for p in &a.words {
        match st.node(p) {
            // There already: its modification time moves on (an empty append).
            Ok(id) => {
                st.write(NODE | id, u64::MAX, &[]).map_err(|e| alloc::format!("{p}: {}", e.msg))?;
            }
            Err(_) => {
                st.write_path(p, &[], &[]).map_err(|e| alloc::format!("{p}: {}", e.msg))?;
                let _ = write!(o, "created {p}\r\n");
            }
        }
    }
    Ok(())
}

/// `stat <target>`: a node's size, digest, tags, aliases, owner, times, access, attributes.
pub fn stat(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "");
    let [t] = a.words.as_slice() else { return Err(String::from("usage: stat <target>")) };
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

/// Who besides its owner (and admins) may use a node, from its tags.
pub fn access_of(tags: &[String]) -> String {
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

/// `find [query]`: nodes by tags (`find model onnx`, `find key:*`, `find -ramdisk`).
pub fn find(o: &mut Out, args: &str) -> Result<(), String> {
    let q = args.trim();
    let ids = s().find(q).map_err(|e| e.msg)?;
    for id in &ids {
        node_line(o, *id);
    }
    let _ = write!(o, "{} node(s)\r\n", ids.len());
    Ok(())
}

/// The lines of a file's text.
fn lines_of(data: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(data).lines().map(String::from).collect()
}

/// `head [-n N] <target...>`: the first N lines (10).
pub fn head(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "n");
    let n = a.number('n', 10)?;
    if a.words.is_empty() {
        return Err(String::from("usage: head [-n N] <file...>"));
    }
    for (i, t) in a.words.iter().enumerate() {
        if a.words.len() > 1 {
            let _ = write!(o, "{}==> {t} <==\r\n", if i > 0 { "\r\n" } else { "" });
        }
        for line in lines_of(&read(t)?).iter().take(n) {
            let _ = write!(o, "{line}\r\n");
        }
    }
    Ok(())
}

/// `tail [-n N] <target...>`: the last N lines (10).
pub fn tail(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "n");
    let n = a.number('n', 10)?;
    if a.words.is_empty() {
        return Err(String::from("usage: tail [-n N] <file...>"));
    }
    for (i, t) in a.words.iter().enumerate() {
        if a.words.len() > 1 {
            let _ = write!(o, "{}==> {t} <==\r\n", if i > 0 { "\r\n" } else { "" });
        }
        let lines = lines_of(&read(t)?);
        for line in &lines[lines.len().saturating_sub(n)..] {
            let _ = write!(o, "{line}\r\n");
        }
    }
    Ok(())
}

/// `wc [-l] [-w] [-c] <target...>`: lines, words, bytes.
pub fn wc(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "");
    if a.words.is_empty() {
        return Err(String::from("usage: wc [-l] [-w] [-c] <file...>"));
    }
    let all = !(a.has('l') || a.has('w') || a.has('c'));
    let mut total = (0usize, 0usize, 0usize);
    for t in &a.words {
        let data = read(t)?;
        let l = data.iter().filter(|&&b| b == b'\n').count();
        let w = String::from_utf8_lossy(&data).split_whitespace().count();
        let c = data.len();
        total = (total.0 + l, total.1 + w, total.2 + c);
        wc_line(o, &a, all, (l, w, c), t);
    }
    if a.words.len() > 1 {
        wc_line(o, &a, all, total, "total");
    }
    Ok(())
}

fn wc_line(o: &mut Out, a: &Args, all: bool, (l, w, c): (usize, usize, usize), name: &str) {
    let mut s = String::new();
    if all || a.has('l') {
        let _ = write!(s, "{l:>8}");
    }
    if all || a.has('w') {
        let _ = write!(s, "{w:>8}");
    }
    if all || a.has('c') {
        let _ = write!(s, "{c:>9}");
    }
    let _ = write!(o, "{s} {name}\r\n");
}

/// A pattern for `grep`: literal text, or (with any of `^ $ . *`) the small regular
/// expression subset of Kernighan and Pike's matcher: `c` a character, `.` any, `*` the one
/// before repeated, `^` start, `$` end. `\` takes the next character literally.
pub struct Pattern {
    p: Vec<char>,
    literal: bool,
    fold: bool,
}

impl Pattern {
    pub fn new(p: &str, fold: bool, fixed: bool) -> Pattern {
        let literal = fixed || !p.contains(['^', '$', '.', '*', '\\']);
        let p = if fold { p.to_lowercase() } else { String::from(p) };
        Pattern { p: p.chars().collect(), literal, fold }
    }

    pub fn matches(&self, line: &str) -> bool {
        let line = if self.fold { line.to_lowercase() } else { String::from(line) };
        let t: Vec<char> = line.chars().collect();
        if self.literal {
            return self.p.is_empty() || t.windows(self.p.len()).any(|w| w == self.p.as_slice());
        }
        if self.p.first() == Some(&'^') {
            return match_here(&self.p[1..], &t);
        }
        (0..=t.len()).any(|i| match_here(&self.p, &t[i..]))
    }
}

/// One pattern element: (what it matches, how long it is in the pattern).
fn element(p: &[char]) -> (Option<char>, usize) {
    match p {
        ['\\', c, ..] => (Some(*c), 2),
        ['.', ..] => (None, 1),
        [c, ..] => (Some(*c), 1),
        [] => (None, 0),
    }
}

fn match_here(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return true;
    }
    if p == ['$'] {
        return t.is_empty();
    }
    let (c, len) = element(p);
    if p.get(len) == Some(&'*') {
        return match_star(c, &p[len + 1..], t);
    }
    !t.is_empty() && c.is_none_or(|c| c == t[0]) && match_here(&p[len..], &t[1..])
}

fn match_star(c: Option<char>, p: &[char], t: &[char]) -> bool {
    let mut i = 0;
    loop {
        if match_here(p, &t[i..]) {
            return true;
        }
        if i < t.len() && c.is_none_or(|c| c == t[i]) {
            i += 1;
        } else {
            return false;
        }
    }
}

/// The files under a folder, depth first (alias paths).
fn walk(path: &str, out: &mut Vec<(String, u64, u64)>, depth: usize) -> Result<(), String> {
    if depth > 32 {
        return Ok(());
    }
    let base = path.trim_end_matches('/');
    for e in s().list(path).map_err(|e| alloc::format!("{path}: {}", e.msg))? {
        let p = alloc::format!("{base}/{}", e.name);
        if e.folder {
            walk(&p, out, depth + 1)?;
        } else {
            out.push((p, e.id, e.size));
        }
    }
    Ok(())
}

/// `grep [-i] [-n] [-v] [-c] [-l] [-F] [-r] <pattern> <target...>`: matching lines. `-r`
/// searches every file under a folder (binary files skipped).
pub fn grep(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "");
    let usage = "usage: grep [-i] [-n] [-v] [-c] [-l] [-F] [-r] <pattern> <file...|folder with -r>";
    let (pattern, targets) = a.words.split_first().ok_or(usage)?;
    if targets.is_empty() {
        return Err(String::from(usage));
    }
    let pat = Pattern::new(pattern, a.has('i'), a.has('F'));
    let mut files: Vec<(String, bool)> = Vec::new();
    for t in targets {
        if is_folder(t) {
            if !a.has('r') {
                return Err(alloc::format!("{t}: a folder (grep -r searches it)"));
            }
            let mut found = Vec::new();
            walk(t, &mut found, 0)?;
            files.extend(found.into_iter().filter(|(_, _, sz)| *sz as usize <= READ_MAX).map(|(p, _, _)| (p, true)));
        } else {
            files.push((String::from(*t), false));
        }
    }
    let many = files.len() > 1 || a.has('r');
    let mut any = false;
    for (f, walked) in &files {
        let data = match read(f) {
            Ok(d) => d,
            Err(e) if *walked => {
                let _ = e;
                continue;
            }
            Err(e) => return Err(e),
        };
        // A binary file under a folder is not text to search.
        if *walked && data[..data.len().min(4096)].contains(&0) {
            continue;
        }
        let mut count = 0;
        for (i, line) in String::from_utf8_lossy(&data).lines().enumerate() {
            if pat.matches(line) == a.has('v') {
                continue;
            }
            count += 1;
            any = true;
            if a.has('c') || a.has('l') {
                continue;
            }
            let prefix = if many { alloc::format!("{f}:") } else { String::new() };
            let number = if a.has('n') { alloc::format!("{}:", i + 1) } else { String::new() };
            let _ = write!(o, "{prefix}{number}{line}\r\n");
        }
        if a.has('l') && count > 0 {
            let _ = write!(o, "{f}\r\n");
        } else if a.has('c') {
            let _ = write!(o, "{}{count}\r\n", if many { alloc::format!("{f}:") } else { String::new() });
        }
    }
    if !any && !a.has('c') {
        let _ = write!(o, "(no match)\r\n");
    }
    Ok(())
}

/// `du [-s] [path...]`: bytes under folders (each subfolder, then the total; -s: the total).
pub fn du(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "");
    let paths = if a.words.is_empty() { alloc::vec!["/"] } else { a.words.clone() };
    for p in paths {
        if !is_folder(p) {
            let id = node(p)?;
            let _ = write!(o, "{:>9}  {p}\r\n", size(s().stat(id).map(|x| x.size).unwrap_or(0)));
            continue;
        }
        if !a.has('s') {
            let base = p.trim_end_matches('/');
            for e in s().list(p).map_err(|e| alloc::format!("{p}: {}", e.msg))? {
                if e.folder {
                    let sub = alloc::format!("{base}/{}", e.name);
                    let mut files = Vec::new();
                    walk(&sub, &mut files, 1)?;
                    let _ = write!(o, "{:>9}  {sub}/\r\n", size(files.iter().map(|f| f.2).sum()));
                }
            }
        }
        let mut files = Vec::new();
        walk(p, &mut files, 0)?;
        let _ = write!(o, "{:>9}  {p} ({} files)\r\n", size(files.iter().map(|f| f.2).sum()), files.len());
    }
    Ok(())
}

/// `df`: each node's store: chunk space in use and free, metadata pages.
pub fn df(o: &mut Out, _args: &str) -> Result<(), String> {
    let c = s();
    let (_, me) = c.me();
    let mut stores: Vec<(String, prism_store::Store)> = alloc::vec![(me, c.local)];
    for (_, name, cap) in c.peers() {
        stores.push((name, prism_store::Store(cap)));
    }
    let _ = write!(o, "{:<14} {:>10} {:>10} {:>10} {:>5}  METADATA\r\n", "NODE", "SIZE", "USED", "FREE", "USE%");
    for (node, st) in stores {
        match st.info() {
            Ok(i) => {
                let (used, total) = (i[3] * i[5], i[4] * i[5]);
                let pct = if total == 0 { 0 } else { used * 100 / total };
                let _ = write!(o, "{node:<14} {:>10} {:>10} {:>10} {pct:>4}%  {} of {} pages\r\n", size(total), size(used), size(total - used), i[1], i[2]);
            }
            Err(e) => {
                let _ = write!(o, "{node:<14} {}\r\n", e.msg);
            }
        }
    }
    Ok(())
}

/// `hexdump [-s offset] [-n bytes] <target>`: offset, 16 bytes in hex, and as text.
pub fn hexdump(o: &mut Out, args: &str) -> Result<(), String> {
    let a = Args::parse(args, "sn");
    let [t] = a.words.as_slice() else { return Err(String::from("usage: hexdump [-s offset] [-n bytes] <file>")) };
    let data = read(t)?;
    let from = a.number('s', 0)?.min(data.len());
    let len = a.number('n', 4096)?.min(data.len() - from);
    for (row, chunk) in data[from..from + len].chunks(16).enumerate() {
        let mut hexes = String::new();
        for (i, b) in chunk.iter().enumerate() {
            let _ = write!(hexes, "{b:02x} {}", if i == 7 { " " } else { "" });
        }
        let text: String = chunk.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
        let _ = write!(o, "{:08x}  {hexes:<49} |{text}|\r\n", from + row * 16);
    }
    let _ = write!(o, "{:08x}\r\n", from + len);
    if from + len < data.len() && a.value('n').is_none() {
        let _ = write!(o, "({} more bytes: -s {} or -n)\r\n", data.len() - from - len, from + len);
    }
    Ok(())
}

/// `date`: the machine's clock (UTC) and the time since boot.
pub fn date(o: &mut Out, _args: &str) -> Result<(), String> {
    let up = prism_rt::sys::uptime_ms() / 1000;
    match prism_rt::sys::wall_ms() {
        0 => {
            let _ = write!(o, "no clock on this machine; up {up} s\r\n");
        }
        ms => {
            let (day, secs) = civil(ms);
            let _ = write!(o, "{day} {:02}:{:02}:{:02} UTC (up {up} s)\r\n", secs / 3600, (secs / 60) % 60, secs % 60);
        }
    }
    Ok(())
}

/// `sleep <seconds>`: waits (fractions allowed: `sleep 0.5`).
pub fn sleep(_o: &mut Out, args: &str) -> Result<(), String> {
    let t = args.trim();
    let ms = match t.split_once('.') {
        Some((s, f)) => {
            let f = alloc::format!("{f:0<3}");
            s.parse::<u64>().ok().zip(f[..3].parse::<u64>().ok()).map(|(s, f)| s * 1000 + f)
        }
        None => t.parse::<u64>().ok().map(|s| s * 1000),
    }
    .ok_or("usage: sleep <seconds>")?;
    let ntf = prism_rt::ipc::notification_create().map_err(|e| alloc::format!("{e:?}"))?;
    let _ = prism_rt::ipc::timer_set(ntf, ms.max(1), 1);
    let _ = prism_rt::ipc::wait(ntf);
    Ok(())
}

/// Runs one of these commands as a program: its arguments, its output, `name: error`.
pub fn main_of(name: &str, f: fn(&mut Out, &str) -> Result<(), String>) {
    let con = crate::Console::new();
    let mut o = Out(&con, String::new());
    if let Err(e) = f(&mut o, crate::args()) {
        let _ = write!(o, "{name}: {e}\r\n");
    }
}
