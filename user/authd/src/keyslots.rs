//! Key slots and the unlock record (setup proposal S4).
//!
//! An admin's passkey that offers the WebAuthn PRF extension can unlock a node: the browser
//! evaluates PRF for a random salt, authd checks a fresh assertion from that passkey, and
//! init seals the cluster secret under a key derived from the PRF output (`svc::SEAL`). The
//! slots live in a machine record (`key-slots`, replicated like accounts) and, with what a
//! locked node needs to serve the unlock page (the cluster's name, the web interface's MAC
//! and address, its certificate and key), in each node's unlock record: a plaintext file on
//! its ESP (`prism_abi::unlock`) that authd rewrites when it changes. The certificate's key
//! is there only while slots exist: it is what lets a locked node answer as the cluster.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, blk, slots, svc, unlock};
use prism_rt::{dprintln, ipc, sys};

use crate::webauthn::{self, b64url, unb64url};
use crate::{audit_line, head, lock_state, machine, piece, record, refresh, resolve, take_challenge, write_record};

/// init's svc endpoint, badged for authd (`svc::SEAL`).
const SVC: CapSlot = slots::ARG3;
/// The ESP, for the unlock record.
const ESP: CapSlot = slots::ARG4;

#[derive(Clone, Debug)]
pub struct Slot {
    pub person: String,
    pub id: Vec<u8>,
    pub salt: [u8; 32],
    pub sealed: Vec<u8>,
    /// When it was made (wall ms).
    pub added: u64,
}

impl Slot {
    fn render(&self) -> String {
        alloc::format!("slot {} {} {} {} {}\n", self.person, b64url(&self.id), b64url(&self.salt), b64url(&self.sealed), self.added)
    }

    fn parse(line: &str) -> Option<Slot> {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.first() != Some(&"slot") || f.len() < 5 {
            return None;
        }
        Some(Slot {
            person: String::from(f[1]),
            id: unb64url(f[2])?,
            salt: unb64url(f[3])?.try_into().ok()?,
            sealed: unb64url(f[4])?,
            added: f.get(5).and_then(|a| a.parse().ok()).unwrap_or(0),
        })
    }
}

/// The slots (and their record's node, 0: none yet).
pub fn load() -> (Vec<Slot>, u64) {
    let id = record("key-slots");
    if id == 0 {
        return (Vec::new(), 0);
    }
    let text = machine().read_all(id).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    (text.lines().filter_map(Slot::parse).collect(), id)
}

fn save(slots: &[Slot], mut node: u64) -> Result<(), String> {
    let text: String = slots.iter().map(Slot::render).collect();
    write_record(&mut node, &["key-slots", "history", "backup"], text.as_bytes())?;
    DIRTY.store(true, core::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// The unlock record changed: write it at the next look.
static DIRTY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

/// KEY_SLOT: a fresh assertion from one of the session's own passkeys (an admin's), with
/// the PRF output for `salt`.
pub fn key_slot(badge: u64, raw: &[u8]) -> Result<String, String> {
    let (h, rest) = head(raw, 2).ok_or("malformed slot request")?;
    crate::sessions::site(&h[0], &h[1])?;
    let (id, rest) = piece(rest, false).ok_or("malformed slot request")?;
    let (cdj, rest) = piece(rest, true).ok_or("malformed slot request")?;
    let (ad, rest) = piece(rest, true).ok_or("malformed slot request")?;
    let (sig, rest) = piece(rest, true).ok_or("malformed slot request")?;
    if rest.len() != 64 {
        return Err(String::from("expected the salt and the PRF output (32 bytes each)"));
    }
    let (salt, prf) = rest.split_at(32);
    let (name, tags) = resolve(badge).ok_or("no such session (log in again)")?;
    if !tags.iter().any(|t| t == "role:admin") {
        return Err(String::from("only admins' passkeys unlock nodes"));
    }
    let c = webauthn::client(cdj)?;
    let mut st = lock_state();
    take_challenge(&mut st, &c.challenge, badge)?;
    st.loaded_at = 0;
    refresh(&mut st);
    let Some(mut p) = st.principals.iter().find(|p| p.name == name && p.kind == "person").cloned() else { return Err(String::from("no such person")) };
    let Some(i) = p.passkeys.iter().position(|k| k.id == id) else { return Err(String::from("that passkey is not one of yours")) };
    let k = p.passkeys[i].clone();
    if k.rp != h[0] {
        return Err(alloc::format!("this passkey was made for {}", k.rp));
    }
    let (count, _) = webauthn::login(&c.challenge, &h[0], &h[1], cdj, ad, sig, &k.key)?;
    if (count != 0 || k.count != 0) && count <= k.count {
        return Err(String::from("the passkey's counter went back (a copied key?)"));
    }
    if count != k.count {
        p.passkeys[i].count = count;
        let _ = crate::save(&mut p);
        if let Some(q) = st.principals.iter_mut().find(|q| q.id == p.id) {
            *q = p.clone();
        }
    }
    drop(st);
    let key = blake3::derive_key(unlock::KEY_CONTEXT, prf);
    let r = ipc::Message::new(svc::SEAL).bytes(&key).call(SVC).map_err(|e| alloc::format!("init: {e:?}"))?;
    let mut b = [0u8; 200];
    let n = r.bytes_at(0, &mut b);
    if r.label() != 0 {
        return Err(String::from_utf8_lossy(&b[..n]).into_owned());
    }
    let (mut all, node) = load();
    all.retain(|s| s.id != id);
    if all.len() >= unlock::MAX_SLOTS {
        return Err(alloc::format!("{} slots already (`cluster unslot <n>` removes one)", unlock::MAX_SLOTS));
    }
    all.push(Slot { person: name.clone(), id: id.to_vec(), salt: salt.try_into().unwrap(), sealed: b[..n].to_vec(), added: crate::now_wall() });
    save(&all, node)?;
    audit_line(&mut lock_state(), "cluster", &name, &alloc::format!("key slot for passkey {}", k.label));
    Ok(alloc::format!("passkey {} unlocks this cluster's nodes now (a key slot; `cluster slots`)\n", k.label))
}

/// `cluster slots`.
pub fn list() -> String {
    let (all, _) = load();
    if all.is_empty() {
        return String::from("no key slots: an admin's passkey with PRF adds one (the web interface, after adding a passkey)\n");
    }
    let st = lock_state();
    let mut t = String::new();
    for (i, s) in all.iter().enumerate() {
        let label = st.principals.iter().find(|p| p.name == s.person).and_then(|p| p.passkeys.iter().find(|k| k.id == s.id)).map(|k| k.label.clone()).unwrap_or_else(|| String::from("(passkey gone)"));
        t.push_str(&alloc::format!("{:>2}  {:<16} {:<24} {}\n", i + 1, s.person, label, &b64url(&s.id)[..b64url(&s.id).len().min(12)]));
    }
    t
}

/// `cluster unslot <n>`.
pub fn unslot(n: &str) -> Result<String, String> {
    let n: usize = n.parse().map_err(|_| String::from("expected the slot's number from `cluster slots`"))?;
    let (mut all, node) = load();
    if n == 0 || n > all.len() {
        return Err(String::from("no such slot"));
    }
    let s = all.remove(n - 1);
    save(&all, node)?;
    audit_line(&mut lock_state(), "cluster", "system", &alloc::format!("key slot of {} removed", s.person));
    Ok(alloc::format!("slot {n} ({}) removed\n", s.person))
}

/// A passkey (or every passkey of a person) went: so do its slots.
pub fn forget(person: &str, id: Option<&[u8]>) {
    let (mut all, node) = load();
    let before = all.len();
    all.retain(|s| !(s.person == person && id.is_none_or(|i| s.id == i)));
    if all.len() != before
        && let Err(e) = save(&all, node)
    {
        dprintln!("authd: key slots not saved: {e}");
    }
}

// --- the unlock record on the ESP ------------------------------------------------------------

struct Esp;

impl prism_esp::Sectors for Esp {
    fn read(&mut self, lba: u64) -> Result<[u8; 512], String> {
        let r = ipc::Message::new(blk::READ).word(lba).word(blk::PART_ESP).call(ESP).map_err(|e| alloc::format!("blkd: {e:?}"))?;
        let mut s = [0u8; 512];
        if r.label() != 0 || r.bytes_at(0, &mut s) != 512 {
            return Err(alloc::format!("ESP read at {lba} failed"));
        }
        Ok(s)
    }

    fn write(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), String> {
        match ipc::Message::new(blk::WRITE).word(lba).word(blk::PART_ESP).bytes(data).call(ESP) {
            Ok(r) if r.label() == 0 => Ok(()),
            _ => Err(alloc::format!("ESP write at {lba} failed")),
        }
    }
}

/// What a locked node needs, as the record's text.
fn record_text() -> String {
    let m = machine();
    let site = crate::load_cluster().map(|c| prism_web::login::signin(&c.name)).unwrap_or_default();
    // The web interface's network: a locked node takes it over to answer at the name.
    let wl = m.find("workload:gate -backup-copy").unwrap_or_default().into_iter().chain(m.find("workload:gate backup-copy").unwrap_or_default()).find(|&id| crate::machine_owned(&m, id)).unwrap_or(0);
    let attr = |k: &str| if wl == 0 { String::new() } else { m.get_attr(wl, k).ok().flatten().map(|v| String::from_utf8_lossy(&v).into_owned()).unwrap_or_default() };
    let (slots, _) = load();
    let mut t = alloc::format!("{}\nsite {site}\nmac {}\naddress {}\n", unlock::MAGIC, attr("mac"), attr("address").split('/').next().unwrap_or(""));
    if !slots.is_empty() {
        let read = |tag: &str| match record(tag) {
            0 => None,
            id => m.read_all(id).ok(),
        };
        if let (Some(cert), Some(key)) = (read("web-cert"), read("web-key")) {
            t.push_str(&alloc::format!("cert {}\nkey {}\n", b64url(&cert), b64url(&key)));
        }
    }
    let mut st = lock_state();
    refresh(&mut st);
    for s in &slots {
        if st.principals.iter().any(|p| p.name == s.person && st.effective_tags(p).iter().any(|t| t == "role:admin") && p.passkeys.iter().any(|k| k.id == s.id && k.rp == site)) {
            t.push_str(&s.render());
        }
    }
    t
}

/// Keeps this node's unlock record current (the access thread, every half minute or when
/// the slots changed): written only when its text differs from what the ESP holds.
pub fn sync(last: &mut Option<[u8; 32]>, every: &mut u64) {
    let now = sys::uptime_ms();
    if !DIRTY.swap(false, core::sync::atomic::Ordering::Relaxed) && now < *every {
        return;
    }
    *every = now + 30_000;
    let text = record_text();
    let digest = *blake3::hash(text.as_bytes()).as_bytes();
    if *last == Some(digest) {
        return;
    }
    let r = prism_esp::Fat::open(&mut Esp).and_then(|fat| {
        let on_disk = fat.read(&mut Esp, unlock::FILE)?;
        let end = on_disk.iter().position(|&b| b == 0).unwrap_or(on_disk.len());
        if on_disk[..end] == *text.as_bytes() {
            return Ok(false);
        }
        fat.write(&mut Esp, unlock::FILE, text.as_bytes(), true).map(|_| true)
    });
    match r {
        Ok(wrote) => {
            *last = Some(digest);
            if wrote {
                dprintln!("authd: unlock record written ({} bytes, {} slot(s))", text.len(), text.lines().filter(|l| l.starts_with("slot ")).count());
            }
        }
        Err(e) => {
            // An image from before S4 has no `unlock` file: say so once.
            if last.is_none() {
                dprintln!("authd: no unlock record on this node's ESP ({e}); passkeys cannot unlock it");
            }
            *last = Some(digest);
        }
    }
}
