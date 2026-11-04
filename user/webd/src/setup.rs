//! Setup mode (setup proposal S3, S6, Section 11): init starts this webd itself, with the
//! argument `setup`, while the node has no cluster secret. It listens on the node's own
//! address (port 80, no TLS), serves only the setup page (from the ramdisk), and prints the
//! page's address and a setup code on the console. The code guards every step; five wrong
//! tries make a new one.
//!
//! The steps here give the node its secret through init (`svc::SETUP`): *Create a cluster*
//! (a new join key from the node's and the browser's randomness), *Join* (a join key
//! pasted), *Unlock* (an encrypted pool's key) and *Install to this disk* (live media). Once
//! the boot has gone on, the page continues with the usual steps (`setup_step`: the
//! cluster's name, its certificate, the admin's invite) with a code this webd asks authd
//! for, as the console that started it.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use prism_abi::{ProgramInfo, net, procd, slots, svc};
use prism_rt::{dprintln, ipc};
use spin::Mutex;

use crate::{AUTHD, NETD, OWN_PROCD, OWN_SVC, entropy};

/// The console, granted in setup mode only.
const CONSOLE: prism_abi::CapSlot = slots::ARG7;
/// The setup page's port on the node's address.
pub const PORT: u64 = 80;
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
    let ip = match ipc::Message::new(net::INFO).call(NETD) {
        Ok(r) => r.word(1) as u32,
        Err(_) => 0,
    };
    let b = ip.to_be_bytes();
    let mut st = SETUP.lock();
    st.address = alloc::format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
    let text = alloc::format!(
        "\r\nPrismOS setup: open http://{}/setup on this network\r\nsetup code: {}   (valid while this node is in setup)\r\n",
        st.address,
        st.code
    );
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
        // Where the node stands: `blank`, `locked`, `nodisk <sectors>` (or `ready`).
        "node" => check(code).and_then(|_| init_call("state")).map(|s| alloc::format!("state: {}\n", s.trim())),
        "install" => check(code).and_then(|_| init_call("install")),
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
                (f.first() == Some(&"webd") && f.get(5).is_some_and(|a| !a.is_empty())).then(|| String::from(f[5].split('/').next().unwrap_or("")))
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
