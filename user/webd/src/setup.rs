//! Setup mode (setup proposal S3, S6, Section 11): init starts this webd itself, with the
//! argument `setup`, while the node has no cluster secret. It listens on the node's own
//! address (port 80, no TLS), serves only the setup page (from the ramdisk), and prints the
//! page's address and a setup code on the console. The code guards every step; five wrong
//! tries make a new one.
//!
//! A locked node whose unlock record (on the ESP, written by authd: setup proposal S4) has
//! key slots answers for the cluster instead: it takes over the web interface's network
//! (its MAC, so DHCP gives it the interface's address) unless the interface answers there,
//! serves the cluster's certificate on 443 (and plain HTTP on 8080), and the page unlocks
//! it with an admin's passkey: the browser evaluates the passkey's PRF for the slot's salt,
//! and the output opens the slot (the cluster secret, sealed under a key derived from it).
//! Once unlocked, the network is released for the interface itself.
//!
//! The steps here give the node its secret through init (`svc::SETUP`): *Create a cluster*
//! (a new join key from the node's and the browser's randomness), *Join* (a join key
//! pasted), *Unlock* (an encrypted pool's key) and *Install to this disk* (live media). Once
//! the boot has gone on, the page continues with the usual steps (`setup_step`: the
//! cluster's name, its certificate, the admin's invite) with a code this webd asks authd
//! for, as the console that started it.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use prism_abi::{CapSlot, ProgramInfo, blk, net, procd, slots, svc, unlock};
use prism_rt::{cap, dprintln, ipc, sys};
use spin::Mutex;

use crate::{AUTHD, OWN_PROCD, OWN_SVC, certs, entropy, http, netd, set_netd, tls};

/// The console, granted in setup mode only.
const CONSOLE: prism_abi::CapSlot = slots::ARG7;
/// The setup page's port on the node's address.
pub const PORT: u64 = 80;
/// The ESP (read only here): the unlock record.
const ESP: CapSlot = slots::AUTH + 1;
const TRIES: u32 = 5;
/// Crockford's base32: no I, L, O, U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

static ACTIVE: AtomicBool = AtomicBool::new(false);

struct Setup {
    /// The code the console shows, and the wrong tries left.
    code: String,
    tries: u32,
    /// The node's address, for the banner.
    address: String,
    /// The node has its secret: the code of init's steps is spent.
    done: bool,
}

static SETUP: Mutex<Setup> = Mutex::new(Setup { code: String::new(), tries: TRIES, address: String::new(), done: false });

/// Whether init started us in setup mode.
pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

pub fn init() {
    if ProgramInfo::current().args().trim() == "setup" {
        ACTIVE.store(true, Ordering::Relaxed);
        SETUP.lock().code = new_code();
    }
}

/// Eight digits, `4721-9036`.
fn new_code() -> String {
    let mut b = [0u8; 8];
    entropy::fill(&mut b);
    let n = u64::from_le_bytes(b) % 100_000_000;
    alloc::format!("{:04}-{:04}", n / 10_000, n % 10_000)
}

/// The page's address and the code, on the console (the screen and the serial line).
pub fn banner() {
    let ip = match ipc::Message::new(net::INFO).call(netd()) {
        Ok(r) => r.word(1) as u32,
        Err(_) => 0,
    };
    let b = ip.to_be_bytes();
    let site = UNLOCK.lock().as_ref().filter(|_| VIF.load(Ordering::Relaxed) != 0).map(|r| r.site.clone());
    let mut st = SETUP.lock();
    st.address = alloc::format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
    let text = match site {
        Some(site) => alloc::format!(
            "\r\nPrismOS: this node is locked. Unlock it with an admin's passkey at https://{site}/\r\n(it answers for the cluster's interface at {}), or with the join key at\r\nhttp://{}:8080/setup and this code: {}\r\n",
            st.address,
            st.address,
            st.code
        ),
        None => alloc::format!(
            "\r\nPrismOS setup: open http://{}/setup on this network\r\nsetup code: {}   (valid while this node is in setup)\r\n",
            st.address,
            st.code
        ),
    };
    drop(st);
    dprintln!("webd: setup mode on http://{}/setup", SETUP.lock().address);
    for chunk in text.as_bytes().chunks(prism_abi::console::MAX_BYTES - 8) {
        let _ = ipc::Message::new(prism_abi::console::WRITE).bytes(chunk).call(CONSOLE);
    }
}

/// The code a step carries: right, or a try spent (the fifth wrong one makes a new code).
fn check(code: &str) -> Result<(), String> {
    let mut st = SETUP.lock();
    if st.done {
        return Err(String::from("this node is set up; the steps that remain need a code from `cluster setup` at a console"));
    }
    let given: String = code.chars().filter(char::is_ascii_digit).collect();
    let want: String = st.code.chars().filter(char::is_ascii_digit).collect();
    if !given.is_empty() && given == want {
        st.tries = TRIES;
        return Ok(());
    }
    st.tries -= 1;
    if st.tries == 0 {
        st.code = new_code();
        st.tries = TRIES;
        drop(st);
        banner();
        return Err(String::from("wrong setup code, five times: the console shows a new one"));
    }
    Err(alloc::format!("wrong setup code ({} tries left)", st.tries))
}

/// A request to init's setup.
fn init_call(line: &str) -> Result<String, String> {
    match ipc::Message::new(svc::SETUP).bytes(line.as_bytes()).call(OWN_SVC) {
        Ok(r) => {
            let mut b = [0u8; 300];
            let n = r.bytes_at(0, &mut b);
            let t = String::from_utf8_lossy(&b[..n]).into_owned();
            if r.label() == 0 { Ok(t) } else { Err(t) }
        }
        Err(e) => Err(alloc::format!("init: {e:?}")),
    }
}

/// A join key: 32 random bytes (the node's and the browser's, mixed) as 52 characters of
/// base32 in groups of four. The text itself is the cluster's secret (a host's fw_cfg file
/// holds exactly this).
fn new_key(browser: &[u8]) -> String {
    let mut mine = [0u8; 32];
    entropy::fill(&mut mine);
    let mut h = blake3::Hasher::new_derive_key("PrismOS join key v1");
    h.update(&mine);
    h.update(browser);
    let bytes = *h.finalize().as_bytes();
    let mut bits = 0u32;
    let mut have = 0;
    let mut out = String::new();
    for &b in bytes.iter() {
        bits = (bits << 8) | b as u32;
        have += 8;
        while have >= 5 {
            have -= 5;
            out.push(ALPHABET[((bits >> have) & 31) as usize] as char);
        }
    }
    if have > 0 {
        out.push(ALPHABET[((bits << (5 - have)) & 31) as usize] as char);
    }
    group(&out)
}

fn group(s: &str) -> String {
    s.as_bytes().chunks(4).map(|c| core::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join("-")
}

/// A key as typed: a join key in any case, with or without its dashes and spaces, becomes
/// its one spelling; anything else (a host file's own key) is used as given.
fn normalize(key: &str) -> String {
    let squeezed: String = key.chars().filter(|c| !c.is_whitespace() && *c != '-').map(|c| c.to_ascii_uppercase()).collect();
    if squeezed.len() == 52 && squeezed.bytes().all(|b| ALPHABET.contains(&b)) {
        group(&squeezed)
    } else {
        String::from(key.trim())
    }
}

/// A setup-mode step, or None when `step` is one of the usual ones.
pub fn step(step: &str, code: &str, rest: &str) -> Option<Result<String, String>> {
    if !active() {
        return None;
    }
    let r = match step {
        // Passkey unlock (S4): no code (the passkey is the proof, and the person may be far
        // from the console).
        "unlock-options" => unlock_options(),
        "unlock-passkey" => unlock_passkey(code, rest),
        // Where the node stands: `blank`, `locked`, `nodisk <sectors>` (or `ready`).
        // And, on a machine whose TPM was asked and kept the secret back, why (`why: ...`).
        "node" => check_current(code).and_then(|_| init_call("state")).map(|s| {
            let why = tpm_refusal();
            alloc::format!("state: {}\n{}", s.trim(), if why.is_empty() { String::new() } else { alloc::format!("why: {why}\n") })
        }),
        "install" => check_current(code).and_then(|_| {
            if rest.trim() != "erase" { return Err("confirm erasing the target disk first".into()); }
            init_call("install")
        }),
        "finish" if init_call("state").is_ok_and(|s| s.starts_with("live ")) || FINISH.lock().is_some() => finish_install(code, rest),
        "create" => check(code).and_then(|_| {
            let browser = rest.trim().as_bytes();
            if browser.len() < 32 {
                return Err(String::from("expected the browser's random bytes"));
            }
            let key = new_key(browser);
            init_call(&alloc::format!("create {key}"))?;
            SETUP.lock().done = true;
            // The rest of the setup is authd's, which starts now: its code, as the console.
            // The key is shown whatever happens: it exists nowhere else.
            Ok(match authd_code() {
                Ok(code) => alloc::format!("key: {key}\ncode: {code}\n"),
                Err(e) => alloc::format!("key: {key}\ncode: \n{e}; run `cluster setup` at the console for a code\n"),
            })
        }),
        "join" | "unlock" => check(code).and_then(|_| {
            let key = normalize(rest);
            init_call(&alloc::format!("{step} {key}"))?;
            SETUP.lock().done = true;
            Ok(String::from(if step == "join" {
                "joined: the node formats its pool with the cluster's key and starts; the cluster's interface has the rest\n"
            } else {
                "unlocked: the node starts\n"
            }))
        }),
        _ => return None,
    };
    Some(r)
}

/// Where the cluster's interface (webd, the workload) answers, for the page's last words:
/// in setup mode not here (this is the node's address); empty otherwise (the page is on it).
pub fn interface_address() -> String {
    if !active() {
        return String::new();
    }
    // procd places the workload and DHCP gives it its address: seconds after the boot (up to 30).
    for _ in 0..60 {
        if let Ok(r) = ipc::Message::new(procd::WORKLOADS).call(OWN_PROCD) {
            let mut b = [0u8; 900];
            let n = r.bytes_at(0, &mut b);
            let text = String::from_utf8_lossy(&b[..n]).into_owned();
            let found = text.lines().find_map(|l| {
                let f: Vec<&str> = l.split('\t').collect();
                (f.first() == Some(&"gate") && f.get(5).is_some_and(|a| !a.is_empty())).then(|| String::from(f[5].split('/').next().unwrap_or("")))
            });
            if let Some(a) = found {
                return a;
            }
        }
        sleep(500);
    }
    String::new()
}

fn sleep(ms: u64) {
    if let Ok(n) = ipc::notification_create() {
        let _ = ipc::timer_set(n, ms, 1);
        let _ = ipc::wait(n);
        let _ = prism_rt::cap::delete(n);
    }
}

// --- unlocking with a passkey (S4) -------------------------------------------------------

/// The unlock record, as read from the ESP at start.
pub struct Record {
    pub site: String,
    mac: u64,
    address: u32,
    cert: String,
    key: String,
    slots: Vec<Slot>,
}

/// A key slot: (person, credential id, salt, sealed secret).
type Slot = (String, Vec<u8>, [u8; 32], Vec<u8>);

static UNLOCK: Mutex<Option<Record>> = Mutex::new(None);
/// The web interface's network while this node answers for it (netd's vif id; 0: none).
static VIF: AtomicU64 = AtomicU64::new(0);
/// When to give that network back (uptime ms; 0: not yet).
static RELEASE_AT: AtomicU64 = AtomicU64::new(0);
/// Failed passkey unlocks: (count, since ms).
static FAILS: Mutex<(u32, u64)> = Mutex::new((0, 0));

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

    fn write(&mut self, _: u64, _: &[u8; 512]) -> Result<(), String> {
        Err(String::from("setup mode does not write the ESP"))
    }
}

fn read_record() -> Option<Record> {
    let fat = prism_esp::Fat::open(&mut Esp).ok()?;
    let raw = fat.read(&mut Esp, unlock::FILE).ok()?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let text = core::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = text.lines();
    if lines.next() != Some(unlock::MAGIC) {
        return None;
    }
    let mut r = Record { site: String::new(), mac: 0, address: 0, cert: String::new(), key: String::new(), slots: Vec::new() };
    let pem = |v: &str| http::unb64url(v).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    for l in lines {
        let (k, v) = l.split_once(' ').unwrap_or((l, ""));
        match k {
            "site" => r.site = String::from(v.trim()),
            "mac" => r.mac = u64::from_str_radix(v.trim(), 16).unwrap_or(0),
            "address" => r.address = v.trim().split('.').filter_map(|o| o.parse::<u8>().ok()).fold(0u32, |a, o| (a << 8) | o as u32),
            "cert" => r.cert = pem(v),
            "key" => r.key = pem(v),
            "slot" => {
                let f: Vec<&str> = v.split_whitespace().collect();
                if let (Some(p), Some(id), Some(salt), Some(sealed)) = (f.first(), f.get(1).and_then(|x| http::unb64url(x)), f.get(2).and_then(|x| http::unb64url(x)), f.get(3).and_then(|x| http::unb64url(x)))
                    && let Ok(salt) = <[u8; 32]>::try_from(salt)
                {
                    r.slots.push((String::from(*p), id, salt, sealed));
                }
            }
            _ => {}
        }
    }
    Some(r)
}

/// Setup mode's network: the port for plain HTTP and the TLS configuration. A locked node
/// whose unlock record has slots and the interface's certificate takes over the interface's
/// network (8080, and 443 with the certificate), unless something answers at the
/// interface's address (it runs on another node); otherwise the node's own address, 80.
pub fn prepare() -> (u64, Option<Arc<rustls::ServerConfig>>) {
    let Some(r) = read_record() else { return (PORT, None) };
    let usable = !r.site.is_empty() && r.mac != 0 && !r.cert.is_empty() && !r.key.is_empty() && !r.slots.is_empty();
    let locked = init_call("state").is_ok_and(|s| s.trim() == "locked");
    let tls_cfg = (usable && locked).then(|| certs::material(&r.cert, &r.key).and_then(|(chain, key)| tls::config(chain, key))).and_then(|c| c.map_err(|e| dprintln!("webd: the unlock record's certificate: {e}")).ok());
    let Some(tls_cfg) = tls_cfg else {
        *UNLOCK.lock() = Some(r);
        return (PORT, None);
    };
    if r.address != 0 && answers(r.address, 443) {
        dprintln!("webd: the cluster's interface answers at its address (another node): unlock with the join key here, or from there");
        *UNLOCK.lock() = Some(r);
        return (PORT, None);
    }
    match ipc::Message::new(net::VIF_UP).word(r.mac).word(net::VIF_DHCP).word(0).word(0).word(0).bytes(b"gate").call(slots::ARG1) {
        Ok(m) if m.label() == 0 && !m.caps().is_empty() => {
            VIF.store(m.word(0), Ordering::Relaxed);
            set_netd(m.caps()[0]);
            dprintln!("webd: locked: answering for {} on the interface's network ({} slot(s))", r.site, r.slots.len());
            *UNLOCK.lock() = Some(r);
            (8080, Some(tls_cfg))
        }
        _ => {
            dprintln!("webd: netd did not bring up the interface's network");
            *UNLOCK.lock() = Some(r);
            (PORT, None)
        }
    }
}

/// Whether something accepts a connection at `ip:port` (from the node's own address).
fn answers(ip: u32, port: u64) -> bool {
    // The node needs its own address first.
    for _ in 0..30 {
        if matches!(ipc::Message::new(net::INFO).call(netd()), Ok(r) if r.word(1) != 0) {
            break;
        }
        sleep(500);
    }
    let Ok(r) = ipc::Message::new(net::TCP_CONNECT).word(ip as u64).word(port).call(netd()) else { return false };
    if r.label() != 0 {
        return false;
    }
    let h = r.word(0);
    let deadline = sys::uptime_ms() + 3000;
    let mut up = false;
    while sys::uptime_ms() < deadline {
        match ipc::Message::new(net::TCP_INFO).word(h).call(netd()) {
            Ok(i) if i.label() == 0 && i.word(0) & net::READY_SEND != 0 => {
                up = true;
                break;
            }
            Ok(i) if i.label() == 0 && i.word(0) & net::READY_OPEN != 0 => sleep(100),
            _ => break,
        }
    }
    let _ = ipc::Message::new(net::TCP_CLOSE).word(h).call(netd());
    up
}

/// `{"rpId", "slots": [{"id", "salt"}]}` for the page's `navigator.credentials.get`.
fn unlock_options() -> Result<String, String> {
    let u = UNLOCK.lock();
    let r = u.as_ref().filter(|r| !r.slots.is_empty() && VIF.load(Ordering::Relaxed) != 0).ok_or("this node has no passkey slots to unlock with here (use the join key)")?;
    if SETUP.lock().done {
        return Err(String::from("this node is unlocked"));
    }
    let slots: Vec<String> = r.slots.iter().map(|(_, id, salt, _)| alloc::format!("{{\"id\":\"{}\",\"salt\":\"{}\"}}", http::b64url(id), http::b64url(salt))).collect();
    Ok(alloc::format!("{{\"rpId\":\"{}\",\"slots\":[{}],\"why\":\"{}\"}}", r.site, slots.join(","), tpm_refusal()))
}

/// Why this machine's TPM did not unlock it by itself (init's sentence), if it was asked:
/// one line of plain characters, so it stands in a JSON string as it is.
fn tpm_refusal() -> String {
    init_call("why").unwrap_or_default().trim().chars().filter(|c| (' '..='~').contains(c) && !matches!(c, '"' | '\\')).take(300).collect()
}

/// The passkey's credential id and its PRF output for the slot's salt: the slot opens, and
/// init gets the secret.
fn unlock_passkey(id: &str, prf: &str) -> Result<String, String> {
    {
        let mut f = FAILS.lock();
        let now = sys::uptime_ms();
        if now > f.1 + 60_000 {
            *f = (0, now);
        }
        if f.0 >= 10 {
            return Err(String::from("too many failed unlocks: wait a minute"));
        }
    }
    if SETUP.lock().done {
        return Err(String::from("this node is unlocked"));
    }
    let (id, prf) = (http::unb64url(id.trim()).ok_or("expected the credential id")?, http::unb64url(prf.trim()).ok_or("expected the PRF output")?);
    let sealed = UNLOCK.lock().as_ref().and_then(|r| r.slots.iter().find(|s| s.1 == id).map(|s| (s.0.clone(), s.3.clone())));
    let Some((person, sealed)) = sealed else { return Err(String::from("this passkey has no slot on this node")) };
    let key = blake3::derive_key(unlock::KEY_CONTEXT, &prf);
    let secret = open(&key, &sealed).and_then(|s| String::from_utf8(s).ok());
    let Some(secret) = secret else {
        FAILS.lock().0 += 1;
        return Err(String::from("the passkey's answer does not open its slot"));
    };
    init_call(&alloc::format!("unlock {secret}"))?;
    SETUP.lock().done = true;
    // The answer goes out first; then the interface's network is the interface's again.
    RELEASE_AT.store(sys::uptime_ms() + 2000, Ordering::Relaxed);
    dprintln!("webd: unlocked with {person}'s passkey");
    Ok(alloc::format!("unlocked with {person}'s passkey: the node starts, and the interface comes back here in a minute\n"))
}

fn open(key: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::aead::{AeadInPlace, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
    if sealed.len() < 16 {
        return None;
    }
    let (ct, tag) = sealed.split_at(sealed.len() - 16);
    let mut out = ct.to_vec();
    ChaCha20Poly1305::new(key.into()).decrypt_in_place_detached(Nonce::from_slice(&[0; 12]), b"", &mut out, Tag::from_slice(tag)).ok()?;
    Some(out)
}

/// After an unlock: the interface's network to give back (its vif id), once.
pub fn release_due(now: u64) -> Option<u64> {
    let at = RELEASE_AT.load(Ordering::Relaxed);
    if at == 0 || now < at {
        return None;
    }
    RELEASE_AT.store(0, Ordering::Relaxed);
    let vif = VIF.swap(0, Ordering::Relaxed);
    (vif != 0).then_some(vif)
}

/// Gives the interface's network back to netd (the workload brings it up again) and
/// returns to the node's own network.
pub fn release(vif: u64) {
    let mine = netd();
    let _ = ipc::Message::new(net::VIF_DOWN).word(vif).call(slots::ARG1);
    set_netd(slots::ARG1);
    let _ = cap::delete(mine);
    dprintln!("webd: the interface's network is released");
}

/// `cluster setup` as the console: authd answers once it has started (the boot goes on
/// after the secret), so this may wait a few seconds.
fn authd_code() -> Result<String, String> {
    match ipc::Message::new(prism_abi::auth::CLUSTER).bytes(b"setup").call(AUTHD) {
        Ok(r) if r.label() == 0 => {
            let mut b = [0u8; 64];
            let n = r.bytes_at(0, &mut b);
            Ok(String::from(String::from_utf8_lossy(&b[..n]).trim()))
        }
        Ok(r) => {
            let mut b = [0u8; 200];
            let n = r.bytes_at(0, &mut b);
            Err(alloc::format!("authd: {}", String::from_utf8_lossy(&b[..n])))
        }
        Err(e) => Err(alloc::format!("authd: {e:?}")),
    }
}

/// PRF output is accepted only on the TLS signin leaf during an unlock takeover.
pub fn request_allowed(tls: Option<&tls::Tls>, req: &crate::http::Request) -> bool {
    let record = UNLOCK.lock();
    let Some(r) = record.as_ref() else { return !req.path.starts_with("/setup/unlock-"); };
    if let Some(tls) = tls {
        let origin = alloc::format!("https://{}", r.site);
        req.host.as_deref() == Some(r.site.as_str()) && tls.server_name().as_deref() == Some(r.site.as_str())
            && (req.method == "GET" || req.origin.as_deref() == Some(origin.as_str()))
    } else { !req.path.starts_with("/setup/unlock-") }
}

// Retry a failed disk copy without consuming a second invite or losing setup's code.
static FINISH: Mutex<Option<(String, String)>> = Mutex::new(None);
fn check_current(code: &str) -> Result<(), String> {
    if !SETUP.lock().done { return check(code); }
    if code == SETUP.lock().code { return check(code); }
    match ipc::Message::new(prism_abi::auth::CLUSTER).bytes(alloc::format!("setup-check {code}").as_bytes()).call(AUTHD) {
        Ok(r) if r.label() == 0 => Ok(()),
        _ => Err("wrong or expired setup code".into()),
    }
}
fn finish_install(code: &str, rest: &str) -> Result<String, String> {
    if rest.trim() != "erase" { return Err("confirm erasing the target disk first".into()); }
    let cached = FINISH.lock().clone();
    let invite = match cached {
        Some((c, invite)) if c == code => invite,
        Some(_) => return Err("wrong setup code".into()),
        None => {
            check_current(code)?;
            let state = init_call("state")?;
            if state.trim() == "live 0" { return Err("no target disk: attach a writable virtio disk before booting setup".into()); }
            let r = ipc::Message::new(prism_abi::auth::CLUSTER).bytes(alloc::format!("setup-finish {code}").as_bytes()).call(AUTHD).map_err(|_| "authd unavailable")?;
            let mut b=[0;400]; let n=r.bytes_at(0,&mut b);
            let invite=String::from_utf8_lossy(&b[..n]).trim().into();
            if r.label()!=0 { return Err(invite); }
            *FINISH.lock()=Some((code.into(),invite.clone()));
            invite
        }
    };
    let status = if init_call("state")?.trim() == "ready" { String::from("already installed") } else { init_call("install")? };
    Ok(alloc::format!("{invite}\n{}\n{}\n{status}", prism_web::certs::cluster_name().unwrap_or_default(),interface_address()))
}
