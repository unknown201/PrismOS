//! `/app`: the files a program's manifest carries with it (`app = "<name>.tar"` in its
//! component), read-only. procd hands the archive over as a frame nobody can write
//! (`link::APP_OPEN`), and this module answers `open`, `stat`, `access` and directory
//! listings from it: no call leaves the process once the archive is mapped. See "An app
//! folder beside a native program" in docs/proposals/2026-11-29-native-node.md.
//!
//! The archive is a tar file (ustar names with their prefix, GNU long names and pax
//! `path` records): regular files and folders; anything else in it is not shown.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::link;
use prism_rt::{cap, ipc, mem};
use prism_store::ListEntry;


/// Where a program sees its archive.
const ROOT: &str = "/app";

pub(crate) struct Found {
    pub dir: bool,
    /// A file's bytes: mapped readable for as long as the process lives.
    pub at: u64,
    pub len: u64,
    pub ino: u64,
    pub modified_ms: u64,
    /// The permission bits the archive gives it (it cannot be written whatever they say).
    pub mode: u32,
}

struct File {
    at: u64,
    len: u64,
    ino: u64,
    modified_ms: u64,
    mode: u32,
}

#[derive(Default)]
struct Index {
    /// By path inside the archive, without a leading slash.
    files: BTreeMap<String, File>,
    /// A folder's entries (name, is a folder); the root is "".
    dirs: BTreeMap<String, BTreeMap<String, bool>>,
}

fn octal(field: &[u8]) -> u64 {
    field.iter().take_while(|b| (b'0'..=b'7').contains(b) || **b == b' ').filter(|b| **b != b' ').fold(0, |v, b| v * 8 + (b - b'0') as u64)
}

fn text(field: &[u8]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    core::str::from_utf8(&field[..end]).unwrap_or("")
}

impl Index {
    fn folder(&mut self, path: &str) {
        let mut at = path;
        loop {
            self.dirs.entry(String::from(at)).or_default();
            let Some((parent, name)) = at.rsplit_once('/').or(if at.is_empty() { None } else { Some(("", at)) }) else { break };
            self.dirs.entry(String::from(parent)).or_default().insert(String::from(name), true);
            at = parent;
        }
    }

    fn parse(base: u64, data: &[u8]) -> Index {
        let mut index = Index::default();
        index.folder("");
        let (mut off, mut long): (usize, Option<String>) = (0, None);
        while off + 512 <= data.len() {
            let h = &data[off..off + 512];
            if h.iter().all(|&b| b == 0) {
                break;
            }
            let size = octal(&h[124..136]) as usize;
            let body = off + 512;
            if body + size > data.len() {
                break;
            }
            let next = body + size.next_multiple_of(512);
            match h[156] {
                // A GNU long name, or a pax record with `path=`: the next entry's name.
                b'L' => long = Some(String::from(text(&data[body..body + size]))),
                b'x' => {
                    let mut records = &data[body..body + size];
                    while let Some(space) = records.iter().position(|&b| b == b' ') {
                        let len: usize = core::str::from_utf8(&records[..space]).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
                        if len <= space + 1 || len > records.len() {
                            break;
                        }
                        if let Some(path) = core::str::from_utf8(&records[space + 1..len - 1]).ok().and_then(|r| r.strip_prefix("path=")) {
                            long = Some(String::from(path));
                        }
                        records = &records[len..];
                    }
                }
                kind @ (b'0' | 0 | b'5') => {
                    let name = long.take().unwrap_or_else(|| {
                        let (name, prefix) = (text(&h[0..100]), if &h[257..262] == b"ustar" { text(&h[345..500]) } else { "" });
                        if prefix.is_empty() { String::from(name) } else { alloc::format!("{prefix}/{name}") }
                    });
                    let name = name.trim_start_matches("./").trim_matches('/');
                    // Nothing that climbs out of its folder.
                    if !name.is_empty() && !name.split('/').any(|part| part.is_empty() || part == "." || part == "..") {
                        if kind == b'5' {
                            index.folder(name);
                        } else {
                            let (parent, leaf) = name.rsplit_once('/').unwrap_or(("", name));
                            index.folder(parent);
                            index.dirs.entry(String::from(parent)).or_default().insert(String::from(leaf), false);
                            let file = File { at: base + body as u64, len: size as u64, ino: 0x4150_5000_0000_0000 | (off as u64 / 512 + 2), modified_ms: octal(&h[136..148]) * 1000, mode: octal(&h[100..108]) as u32 & 0o777 };
                            index.files.insert(String::from(name), file);
                        }
                    }
                }
                _ => long = None,
            }
            off = next;
        }
        index
    }
}

/// The program's archive, asked of procd and mapped the first time a path under `/app` is
/// named. None: its manifest carries none.
fn index() -> Option<&'static Index> {
    archive(&INDEX, link::APP_OPEN)
}

/// The time zone data (`link::ZONES_OPEN`), the same way. None: not installed.
fn zones() -> Option<&'static Index> {
    archive(&ZONES, link::ZONES_OPEN)
}

fn archive(kept: &spin::Mutex<Option<Option<&'static Index>>>, request: u64) -> Option<&'static Index> {
    *kept.lock().get_or_insert_with(|| {
        (|| {
            if !crate::proc::linked() {
                return None;
            }
            let r = crate::proc::ask(ipc::Message::new(request)).ok()?;
            let (offset, len) = (r.word(0), r.word(1));
            let frame = *r.caps().first()?;
            let pages = (offset + len).div_ceil(prism_abi::PAGE_SIZE).max(1);
            let Ok(at) = mem::map_frame(frame, pages, prism_abi::Rights::READ) else {
                let _ = cap::delete(frame);
                return None;
            };
            // SAFETY: `pages` pages mapped readable from here on, for the life of the process.
            let data = unsafe { core::slice::from_raw_parts((at + offset) as *const u8, len as usize) };
            Some(&*alloc::boxed::Box::leak(alloc::boxed::Box::new(Index::parse(at + offset, data))))
        })()
    })
}

/// (Asked once; a forked child asks again: the archive is mapped in its parent, not in it.)
static INDEX: spin::Mutex<Option<Option<&'static Index>>> = spin::Mutex::new(None);
static ZONES: spin::Mutex<Option<Option<&'static Index>>> = spin::Mutex::new(None);

/// In a forked child (`fork.rs`).
pub(crate) fn after_fork() {
    // SAFETY: the one thread of a new process; a lock its copy shows held is nobody's.
    unsafe {
        INDEX.force_unlock();
        ZONES.force_unlock();
    }
    *INDEX.lock() = None;
    *ZONES.lock() = None;
}

/// The part of `path` inside an archive and that archive's index, if the path is `/app`
/// or the time zone folder, or under one of them, and the archive is there.
fn inside(path: &str) -> Option<(&str, &'static Index)> {
    let under = |root: &str| {
        let rest = path.strip_prefix(root)?;
        if rest.is_empty() { Some("") } else { rest.strip_prefix('/').map(|r| r.trim_end_matches('/')) }
    };
    if let Some(rest) = under(ROOT) {
        return Some((rest, index()?));
    }
    Some((under(link::ZONES_ROOT)?, zones()?))
}

/// None: the path is not under `/app`, or the program has no archive (the store answers).
/// Some(None): under `/app` and not there.
pub(crate) fn lookup(path: &str) -> Option<Option<Found>> {
    let (rest, index) = inside(path)?;
    if index.dirs.contains_key(rest) {
        return Some(Some(Found { dir: true, at: 0, len: 0, ino: 0x4150_5000_0000_0001, modified_ms: 0, mode: 0o555 }));
    }
    Some(index.files.get(rest).map(|f| Found { dir: false, at: f.at, len: f.len, ino: f.ino, modified_ms: f.modified_ms, mode: f.mode }))
}

/// An archive file by its number, for a child that was handed a descriptor of it
/// (`proc.rs`): in the time zone archive (`zone`) or the program's own.
pub(crate) fn by_number(ino: u64, zone: bool) -> Option<Found> {
    let index = if zone { zones()? } else { index()? };
    index.files.values().find(|f| f.ino == ino).map(|f| Found { dir: false, at: f.at, len: f.len, ino: f.ino, modified_ms: f.modified_ms, mode: f.mode })
}

/// Whether the archive file mapped at `at` is one of the time zone archive.
pub(crate) fn is_zone(at: u64, ino: u64) -> bool {
    !index().is_some_and(|i| i.files.values().any(|f| f.ino == ino && f.at == at))
}

/// A folder's entries, with "." and ".." first, as `getdents` wants them.
pub(crate) fn list(path: &str) -> Option<Vec<ListEntry>> {
    let (rest, index) = inside(path)?;
    let entries = index.dirs.get(rest)?;
    let mut out: Vec<ListEntry> = [".", ".."].iter().map(|n| ListEntry { folder: true, id: 1, size: 0, name: String::from(*n) }).collect();
    for (name, folder) in entries {
        let size = if *folder { 0 } else { index.files.get(&if rest.is_empty() { name.clone() } else { alloc::format!("{rest}/{name}") }).map_or(0, |f| f.len) };
        out.push(ListEntry { folder: *folder, id: 2, size, name: name.clone() });
    }
    Some(out)
}
