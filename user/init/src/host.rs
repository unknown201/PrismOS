//! The machine's own settings (single-guest roadmap, Section 6.2): what belongs to one
//! machine and not to the cluster, and is read before its store opens. Under a hypervisor
//! the host passes them (QEMU `-fw_cfg name=opt/prism/<name>`); a machine on the metal has
//! no such host, and reads them from the host record, a small fixed file on its ESP that
//! only the console changes (`svc host set`). Nothing secret is kept there, and a setting
//! that is nowhere has its safe value.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{blk, host};
use prism_rt::ipc;
use spin::Mutex;

/// The record's lines as last read or written (None: not read yet).
static RECORD: Mutex<Option<Vec<(String, String)>>> = Mutex::new(None);

struct Esp;

impl prism_esp::Sectors for Esp {
    fn read(&mut self, lba: u64) -> Result<[u8; 512], String> {
        let r = ipc::Message::new(blk::READ).word(lba).word(blk::PART_ESP).call(*crate::BLOCK.lock()).map_err(|e| alloc::format!("blkd: {e:?}"))?;
        let mut s = [0u8; 512];
        if r.label() != 0 || r.bytes_at(0, &mut s) != 512 {
            return Err(alloc::format!("ESP read at {lba} failed"));
        }
        Ok(s)
    }

    fn write(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), String> {
        match ipc::Message::new(blk::WRITE).word(lba).word(blk::PART_ESP).bytes(data).call(*crate::BLOCK.lock()) {
            Ok(r) if r.label() == 0 => Ok(()),
            _ => Err(alloc::format!("ESP write at {lba} failed")),
        }
    }
}

/// Lines init keeps for itself: not settings, not shown, not set from the console.
const INTERNAL: [&str; 4] = [crate::tpm::SLOT, crate::tpm::NEXT, crate::tpm::SEALED_TO, crate::credentials::LINE];

/// The lines of a record's bytes; nothing when it was never written (zeros) or is not one.
fn parse(raw: &[u8]) -> Vec<(String, String)> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let Ok(text) = core::str::from_utf8(&raw[..end]) else { return Vec::new() };
    let mut lines = text.lines();
    if lines.next() != Some(host::MAGIC) {
        return Vec::new();
    }
    lines
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (String::from(k.trim()), String::from(v.trim())))
        .filter(|(k, v)| !v.is_empty() && (host::NAMES.iter().any(|n| n.0 == k) || INTERNAL.contains(&k.as_str())))
        .collect()
}

/// The record, read from the ESP once (the block service must be up). A machine with no
/// disk, no ESP or an ESP made before the record existed has an empty one.
fn record() -> Vec<(String, String)> {
    let mut r = RECORD.lock();
    if r.is_none() {
        let read = prism_esp::Fat::open(&mut Esp).and_then(|fat| fat.read(&mut Esp, host::FILE));
        *r = Some(read.map(|raw| parse(&raw)).unwrap_or_default());
    }
    r.clone().unwrap()
}

/// The SHA-256 of the boot partition's file `name` as it is on the disk now (what a
/// measured start's first stage hashes: tpm.rs). Read a sector at a time, never whole.
pub fn esp_digest(name: &str) -> Result<[u8; 32], String> {
    let fat = prism_esp::Fat::open(&mut Esp)?;
    let file = fat.find(&mut Esp, name)?;
    let (mut hash, mut left) = (prism_tpm::Hash::new(), file.size as usize);
    for lba in fat.sectors(&mut Esp, file)? {
        let sector = prism_esp::Sectors::read(&mut Esp, lba)?;
        let n = left.min(512);
        hash.update(&sector[..n]);
        left -= n;
    }
    if left != 0 {
        return Err(alloc::format!("{name}: the boot partition has fewer sectors of it than its size says"));
    }
    Ok(hash.finish())
}

/// Setting `name`: the hypervisor's, else the host record's, else None. A value in the
/// host record that turns a security default off (`host::WEAKENING`) is not taken: init
/// says so and the default stands (review 3, M5).
pub fn setting(name: &str) -> Option<Vec<u8>> {
    if let Some(v) = crate::fw_cfg_file(&alloc::format!("opt/prism/{name}")) {
        return Some(v);
    }
    let (_, value) = record().into_iter().find(|l| l.0 == name)?;
    if name == "zfs-takeover" && host::weakens(name, &value) {
        prism_rt::dprintln!("init: the host record's zfs-takeover = {value} is ignored: a pool is taken over by an admin in the web interface (Storage, Take over), who sees what its labels say; remove the line with: svc host set zfs-takeover");
        return None;
    }
    if host::weakens(name, &value) {
        prism_rt::dprintln!("init: the host record's {name} = {value} turns a security default off: ignored (only the hypervisor's opt/prism/{name} is taken for that)");
        return None;
    }
    Some(value.into_bytes())
}

/// Write the record with these lines, and remember them.
fn write(lines: Vec<(String, String)>) -> Result<(), String> {
    let mut text = alloc::format!("{}\n", host::MAGIC);
    for (k, v) in &lines {
        text.push_str(&alloc::format!("{k} = {v}\n"));
    }
    if text.len() > host::BYTES {
        return Err(String::from("the host record is full"));
    }
    let fat = prism_esp::Fat::open(&mut Esp).map_err(|e| alloc::format!("this machine has no boot partition to keep it on ({e})"))?;
    fat.write(&mut Esp, host::FILE, text.as_bytes(), true)
        .map_err(|e| alloc::format!("the boot partition has no host record (it was made before there was one): {e}"))?;
    *RECORD.lock() = Some(lines);
    Ok(())
}

/// A line init keeps for itself (`INTERNAL`).
pub fn internal(name: &str) -> Option<String> {
    record().into_iter().find(|l| l.0 == name).map(|l| l.1)
}

/// Set or remove a line init keeps for itself.
pub fn set_internal(name: &str, value: Option<&str>) -> Result<(), String> {
    let mut lines = record();
    lines.retain(|l| l.0 != name);
    if let Some(v) = value {
        lines.push((String::from(name), String::from(v)));
    }
    write(lines)
}

/// Bytes of the listing one reply carries (a message holds 936).
const SHOW_PAGE: usize = 880;

/// The console's request: `show [<line>]`, or `set <name> <value>` (no value: the line is
/// removed). The listing is longer than one message: a reply holds the lines from
/// `<line>` that fit, and ends with "\u{1}more <next line>" when there are more.
pub fn request(text: &str) -> Result<String, String> {
    let mut words = text.split_whitespace();
    match words.next() {
        Some("show") | None => {
            let from: usize = words.next().and_then(|w| w.parse().ok()).unwrap_or(0);
            let all = listing();
            let mut out = String::new();
            for (i, line) in all.lines().enumerate().skip(from) {
                if !out.is_empty() && out.len() + line.len() + 1 > SHOW_PAGE {
                    out.push_str(&alloc::format!("\u{1}more {i}\n"));
                    return Ok(out);
                }
                // A line longer than a page is cut (it would never fit).
                let mut end = line.len().min(SHOW_PAGE - 16);
                while !line.is_char_boundary(end) {
                    end -= 1;
                }
                out.push_str(&line[..end]);
                out.push('\n');
            }
            Ok(out)
        }
        _ => request_other(text),
    }
}

/// Every setting, where its value comes from and what it does, one a line.
fn listing() -> String {
    let lines = record();
    let mut out = String::new();
    for (name, what) in host::NAMES {
        let from_host = crate::fw_cfg_file(&alloc::format!("opt/prism/{name}")).map(|v| String::from_utf8_lossy(v.trim_ascii()).into_owned());
        let recorded = lines.iter().find(|l| l.0 == name).map(|l| l.1.clone());
        let (value, source) = match (from_host, recorded) {
            (Some(v), Some(r)) => (v, alloc::format!("the hypervisor; the host record's {r:?} is not used")),
            (Some(v), None) => (v, String::from("the hypervisor")),
            (None, Some(r)) if name == "zfs-takeover" && host::weakens(name, &r) => (String::from("-"), alloc::format!("the host record's {r:?} is ignored: a pool is taken over in the web interface (Storage)")),
            (None, Some(r)) if host::weakens(name, &r) => (String::from("-"), alloc::format!("the host record's {r:?} is ignored: it turns a security default off")),
            (None, Some(r)) => (r, String::from("the host record")),
            (None, None) => (String::from("-"), String::from("not set")),
        };
        out.push_str(&alloc::format!("{name} = {value}   [{source}]   {what}\n"));
    }
    out.push_str(if internal(crate::tpm::SLOT).is_some() {
        "the store's secret is sealed to this machine's TPM (a slot in the host record)\n"
    } else {
        "no TPM slot: the store's secret is not kept by a TPM here\n"
    });
    out
}

fn request_other(text: &str) -> Result<String, String> {
    let mut words = text.split_whitespace();
    match words.next() {
        Some("show") | None => Ok(listing()),
        Some("set") => {
            let name = words.next().ok_or("usage: svc host set <name> [<value>]")?;
            if !host::NAMES.iter().any(|n| n.0 == name) {
                return Err(alloc::format!("{name} is not a host setting (svc host show lists them)"));
            }
            let value = words.collect::<Vec<_>>().join(" ");
            if name == "unlock" && !matches!(value.as_str(), "" | "tpm" | "person" | "tpm-unmeasured") {
                return Err(String::from("unlock is tpm (the machine unlocks itself, the default), person (someone unlocks it at every start) or tpm-unmeasured (as tpm, and the slot may name no kernel again)"));
            }
            if name == "zfs-takeover" && !value.is_empty() {
                return Err(String::from("zfs-takeover is not kept in the host record: a pool is taken over by an admin in the web interface (Storage, Take over), once, for the pool as its labels then say. Without a value this removes an old line"));
            }
            if !value.bytes().all(|b| (0x20..0x7F).contains(&b)) {
                return Err(String::from("a value is printable ASCII on one line"));
            }
            let mut lines = record();
            lines.retain(|l| l.0 != name);
            if !value.is_empty() {
                lines.push((String::from(name), value.clone()));
            }
            write(lines)?;
            // (`unlock`: the store remembers `person`, review 4 M5. Said here: `tpm`, or
            // the line removed at this console, is the owner's word; a line that is gone
            // at the next start is not.)
            let more = if name == "unlock" { crate::remember_unlock(&value) } else { String::new() };
            Ok(if value.is_empty() {
                alloc::format!("{name}: removed from the host record; in effect at the next start{more}")
            } else if host::weakens(name, &value) {
                alloc::format!("{name} = {value}: in the host record, but it turns a security default off and is ignored there (only the hypervisor's opt/prism/{name} is taken for that)")
            } else {
                alloc::format!("{name} = {value}: in the host record; in effect at the next start{more}")
            })
        }
        // Share passwords (credentials.rs): kept encrypted under the cluster secret.
        Some(word @ ("credential" | "credentials")) => {
            let words: Vec<&str> = core::iter::once(word).chain(words).collect();
            // What follows the target, spaces and all (a password may have them).
            let rest = words.get(1).and_then(|t| text.split_once(*t)).map_or("", |(_, r)| r);
            let secret = crate::SUP.lock().as_ref().and_then(|s| s.casd.as_ref().map(|c| c.1.clone())).unwrap_or_default();
            crate::credentials::request(&words, rest, &secret)
        }
        Some(other) => Err(alloc::format!("svc host {other}: show, set <name> [<value>], credentials, or credential <server/share> [<user> <password>]")),
    }
}
