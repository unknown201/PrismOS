//! Certificates by ACME (setup proposal Section 10): the interface's certificate from Let's
//! Encrypt or any ACME CA, requested from the setup page and renewed by webd itself.
//!
//! - **Challenge:** DNS-01 only (the interface is on a LAN address the CA cannot reach). The
//!   TXT record `_acme-challenge.<name>` is set by a provider: `cloudflare` (an API token
//!   with Zone: DNS: Edit and Zone: Read; renewals are automatic), `manual` (the setup page
//!   shows the record and waits for the person; renewals ask again) or `challtestsrv`
//!   (Pebble's test DNS server, for tests: the token is its management URL).
//! - **Account:** a P-256 key (JWS ES256) made here, kept with the e-mail address, the CA and
//!   the provider in `acme-config`, a machine record (invisible to people, encrypted with the
//!   pool, replicated). The person agrees to the CA's terms on the setup page.
//! - **Issuance:** new order, the DNS-01 key authorisation, the TXT record (then a wait for
//!   it to be visible), the challenge answered, the authorisation polled, a CSR for a fresh
//!   P-256 key, the order finalised, the chain downloaded; it becomes `web-cert` and
//!   `web-key`, which the net thread serves within ten seconds.
//! - **Renewal:** two minutes after start and then twice a day, when the cluster's
//!   certificate is an ACME one with fewer than 30 days left.
//!
//! Everything runs on this module's thread: requests block, the browsers' thread never does.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use prism_abi::CapSlot;
use prism_rt::{dprintln, ipc, sys, thread};
use sha2::{Digest, Sha256};
use spin::Mutex;

use crate::http::{b64url, unb64url};
use crate::https::{self, Response};
use crate::json::{self, Json, esc};
use crate::certs;

const BIT_ISSUE: u64 = 1;
const BIT_TIMER: u64 = 2;
const BIT_TERMS: u64 = 4;
/// Renew when fewer days than this are left.
const RENEW_DAYS: u64 = 30;
const CHECK_EVERY_MS: u64 = 12 * 3600 * 1000;

/// What `acme-config` holds.
#[derive(Clone, Default)]
pub struct Settings {
    pub directory: String,
    /// A CA certificate (PEM) to trust for the directory's server (test CAs such as Pebble).
    pub ca: String,
    pub email: String,
    pub provider: String,
    pub token: String,
    /// The account key's scalar (base64url) and the account's URL once made.
    pub account_key: String,
    pub account: String,
}

impl Settings {
    fn render(&self) -> String {
        alloc::format!(
            "directory = {}\nca = {}\nemail = {}\nprovider = {}\ntoken = {}\naccount_key = {}\naccount = {}\n",
            self.directory,
            b64url(self.ca.as_bytes()),
            self.email,
            self.provider,
            self.token,
            self.account_key,
            self.account
        )
    }

    fn parse(text: &str) -> Settings {
        let get = |k: &str| text.lines().find_map(|l| l.split_once('=').filter(|(a, _)| a.trim() == k).map(|(_, v)| String::from(v.trim()))).unwrap_or_default();
        Settings {
            directory: get("directory"),
            ca: unb64url(&get("ca")).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default(),
            email: get("email"),
            provider: get("provider"),
            token: get("token"),
            account_key: get("account_key"),
            account: get("account"),
        }
    }

    pub fn load() -> Option<Settings> {
        certs::read_record("acme-config").map(|t| Settings::parse(&t)).filter(|s| !s.directory.is_empty())
    }

    pub fn save(&self) -> Result<(), String> {
        certs::write_record("acme-config", self.render().as_bytes())
    }
}

/// The job the setup page watches.
struct Job {
    running: bool,
    log: Vec<String>,
    /// For the `manual` provider: the TXT record to add (name, value), until the person says
    /// it is there.
    manual: Option<(String, String)>,
    go_on: bool,
    /// The outcome of the last run: Ok(what) or Err(why).
    done: Option<Result<String, String>>,
    /// The page has been told of the success (authd records the mode once).
    confirmed: bool,
    /// A CA whose terms the page asked for: (directory, CA PEM), and the answer.
    terms_for: Option<(String, String)>,
    terms: Option<Result<String, String>>,
}

static JOB: Mutex<Job> = Mutex::new(Job { running: false, log: Vec::new(), manual: None, go_on: false, done: None, confirmed: false, terms_for: None, terms: None });

/// The setup page wants the CA's terms (its directory's `meta.termsOfService`) to show beside
/// the box the person ticks: fetched on this thread, answered through `status`.
pub fn lookup_terms(directory: &str, ca: &str) {
    {
        let mut j = JOB.lock();
        j.terms_for = Some((String::from(directory), String::from(ca)));
        j.terms = None;
    }
    let ntf = NTF.load(Ordering::Relaxed);
    if ntf != 0 {
        let _ = ipc::signal(ntf as CapSlot, BIT_TERMS);
    }
}

fn fetch_terms(directory: &str, ca: &str) -> Result<String, String> {
    let ca = if ca.trim().is_empty() { None } else { certs::pem_blocks(ca).into_iter().map(|(_, d)| d).next() };
    let r = https::request("GET", directory, &[], &[], ca.as_deref())?;
    let dir = json::parse(&r.text()).ok_or_else(|| alloc::format!("not an ACME directory (HTTP {})", r.status))?;
    dir.get("newAccount").ok_or("not an ACME directory")?;
    Ok(String::from(dir.get("meta").and_then(|m| m.s("termsOfService")).unwrap_or("(the CA names no terms)")))
}
static NTF: AtomicU64 = AtomicU64::new(0);
/// This webd renews the cluster's certificate (not setup mode's: the workload does).
static RENEW: AtomicBool = AtomicBool::new(true);

fn log(line: String) {
    dprintln!("webd: acme: {line}");
    let mut j = JOB.lock();
    if j.log.len() >= 60 {
        j.log.remove(0);
    }
    j.log.push(line);
}

/// Starts the ACME thread (once).
/// `renew` false: issue when asked, never renew (setup mode's webd: the workload renews).
pub fn init(renew: bool) {
    RENEW.store(renew, Ordering::Relaxed);
    if let Ok(ntf) = ipc::notification_create() {
        NTF.store(ntf as u64, Ordering::Relaxed);
        let _ = thread::spawn(acme_thread, ntf as u64);
    }
}

/// The setup page asks for a certificate with the settings it saved.
pub fn start() -> Result<(), String> {
    {
        let mut j = JOB.lock();
        if j.running {
            return Err(String::from("a request is already running"));
        }
        j.running = true;
        j.log.clear();
        j.manual = None;
        j.go_on = false;
        j.done = None;
        j.confirmed = false;
    }
    let ntf = NTF.load(Ordering::Relaxed);
    if ntf == 0 {
        return Err(String::from("the ACME thread is not running"));
    }
    let _ = ipc::signal(ntf as CapSlot, BIT_ISSUE);
    Ok(())
}

/// The manual provider's record is in place.
pub fn go_on() {
    JOB.lock().go_on = true;
}

/// For the setup page: `state`, the TXT record when one is wanted, the log; and whether a
/// success is new (true once, so authd records the mode once).
pub fn status() -> (String, bool) {
    let mut j = JOB.lock();
    let state = if j.running {
        if j.manual.is_some() { "waiting" } else { "running" }
    } else {
        match &j.done {
            Some(Ok(_)) => "done",
            Some(Err(_)) => "failed",
            None => "idle",
        }
    };
    let mut text = alloc::format!("state: {state}\n");
    match &j.terms {
        Some(Ok(t)) => text.push_str(&alloc::format!("terms: {t}\n")),
        Some(Err(e)) => text.push_str(&alloc::format!("terms-error: {e}\n")),
        None => {}
    }
    if let Some((n, v)) = &j.manual {
        text.push_str(&alloc::format!("txt: {n} {v}\n"));
    }
    for l in &j.log {
        text.push_str(l);
        text.push('\n');
    }
    let new = matches!(j.done, Some(Ok(_))) && !j.confirmed;
    if new {
        j.confirmed = true;
    }
    (text, new)
}

extern "C" fn acme_thread(ntf: u64) -> ! {
    let ntf = ntf as CapSlot;
    let mut next_check = sys::uptime_ms() + 120_000;
    loop {
        let now = sys::uptime_ms();
        let _ = ipc::timer_set(ntf, next_check.saturating_sub(now).clamp(1000, 600_000), BIT_TIMER);
        let bits = ipc::wait(ntf).unwrap_or(0);
        if bits & BIT_TERMS != 0 {
            let asked = JOB.lock().terms_for.take();
            if let Some((d, ca)) = asked {
                let t = fetch_terms(&d, &ca);
                if let Err(e) = &t {
                    dprintln!("webd: acme: {d}: {e}");
                }
                JOB.lock().terms = Some(t);
            }
        }
        if bits & BIT_ISSUE != 0 {
            let r = Settings::load().ok_or_else(|| String::from("no ACME settings")).and_then(|mut s| issue_and_store(&mut s, ntf));
            match &r {
                Ok(t) => log(t.clone()),
                Err(e) => log(alloc::format!("failed: {e}")),
            }
            let mut j = JOB.lock();
            j.running = false;
            j.manual = None;
            j.done = Some(r);
        }
        if RENEW.load(Ordering::Relaxed) && sys::uptime_ms() >= next_check {
            next_check = sys::uptime_ms() + CHECK_EVERY_MS;
            renew_if_due(ntf);
        }
    }
}

/// The cluster's certificate is an ACME one with fewer than RENEW_DAYS left: renew it.
fn renew_if_due(ntf: CapSlot) {
    let mode = certs::read_record("cluster-config").and_then(|t| t.lines().find_map(|l| l.split_once('=').filter(|(k, _)| k.trim() == "mode").map(|(_, v)| String::from(v.trim()))));
    if mode.as_deref() != Some("acme") {
        return;
    }
    let Some(mut s) = Settings::load() else { return };
    let days = certs::read_record("web-cert")
        .and_then(|pem| certs::pem_blocks(&pem).into_iter().find(|(l, _)| l == "CERTIFICATE").map(|(_, d)| d))
        .and_then(|der| certs::cert_info(&der))
        .map(|(_, not_after)| not_after.saturating_sub(sys::wall_ms() / 1000) / 86400);
    match days {
        Some(d) if d >= RENEW_DAYS => dprintln!("webd: acme: the certificate has {d} days left"),
        _ => {
            if s.provider == "manual" {
                note(false, "acme: the certificate needs renewing, and its DNS record is set by hand: open the setup page (`cluster setup`)");
                return;
            }
            match issue_and_store(&mut s, ntf) {
                Ok(t) => note(true, &alloc::format!("acme: {t}")),
                Err(e) => note(false, &alloc::format!("acme: renewal failed: {e}")),
            }
        }
    }
}

/// Into the audit trail (webd holds the machine's authd capability).
fn note(ok: bool, text: &str) {
    dprintln!("webd: {text}");
    let _ = ipc::Message::new(prism_abi::auth::NOTE).word(0).word(ok as u64).bytes(text.as_bytes()).call(prism_abi::slots::AUTH);
}

fn issue_and_store(s: &mut Settings, ntf: CapSlot) -> Result<String, String> {
    let name = certs::cluster_name().ok_or("the cluster has no name")?;
    let (chain, key_pem) = issue(s, &name, ntf)?;
    certs::write_record("web-key", key_pem.as_bytes())?;
    certs::write_record("web-cert", chain.as_bytes())?;
    let days = certs::pem_blocks(&chain)
        .into_iter()
        .find(|(l, _)| l == "CERTIFICATE")
        .and_then(|(_, d)| certs::cert_info(&d))
        .map(|(_, na)| na.saturating_sub(sys::wall_ms() / 1000) / 86400)
        .unwrap_or(0);
    Ok(alloc::format!("a certificate for {name} from the CA, {days} days; the interface serves it within ten seconds"))
}

// --- the protocol (RFC 8555) -------------------------------------------------------------------

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    let _ = getrandom::getrandom(&mut b);
    b
}

fn new_key() -> SigningKey {
    loop {
        if let Ok(k) = SigningKey::from_bytes(p256::FieldBytes::from_slice(&random32())) {
            return k;
        }
    }
}

struct Client {
    key: SigningKey,
    kid: String,
    nonce: String,
    ca: Option<Vec<u8>>,
    dir: Json,
}

/// An ACME problem document as text.
fn problem(r: &Response) -> String {
    let t = r.text();
    match json::parse(&t) {
        Some(j) => alloc::format!("{} ({})", j.s("detail").unwrap_or(""), j.s("type").unwrap_or("")),
        None => alloc::format!("HTTP {}: {}", r.status, t.chars().take(200).collect::<String>()),
    }
}

impl Client {
    fn url(&self, k: &str) -> Result<String, String> {
        self.dir.s(k).map(String::from).ok_or_else(|| alloc::format!("the directory has no {k}"))
    }

    fn jwk(&self) -> String {
        let p = self.key.verifying_key().to_encoded_point(false);
        alloc::format!("{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}", b64url(p.x().unwrap()), b64url(p.y().unwrap()))
    }

    fn thumbprint(&self) -> String {
        b64url(&Sha256::digest(self.jwk().as_bytes()))
    }

    fn jws(&self, url: &str, payload: Option<&str>) -> String {
        let protected = if self.kid.is_empty() {
            alloc::format!("{{\"alg\":\"ES256\",\"jwk\":{},\"nonce\":{},\"url\":{}}}", self.jwk(), esc(&self.nonce), esc(url))
        } else {
            alloc::format!("{{\"alg\":\"ES256\",\"kid\":{},\"nonce\":{},\"url\":{}}}", esc(&self.kid), esc(&self.nonce), esc(url))
        };
        let p = b64url(protected.as_bytes());
        let pl = payload.map(|x| b64url(x.as_bytes())).unwrap_or_default();
        let sig: Signature = self.key.sign(alloc::format!("{p}.{pl}").as_bytes());
        alloc::format!("{{\"protected\":\"{p}\",\"payload\":\"{pl}\",\"signature\":\"{}\"}}", b64url(&sig.to_bytes()))
    }

    fn fresh_nonce(&mut self) -> Result<(), String> {
        let r = https::request("GET", &self.url("newNonce")?, &[], &[], self.ca.as_deref())?;
        self.nonce = String::from(r.header("Replay-Nonce").ok_or("the CA gave no nonce")?);
        Ok(())
    }

    /// A signed POST (`None`: POST-as-GET); a bad nonce is retried.
    fn post(&mut self, url: &str, payload: Option<&str>, accept: Option<&str>) -> Result<Response, String> {
        for attempt in 0..3 {
            if self.nonce.is_empty() {
                self.fresh_nonce()?;
            }
            let body = self.jws(url, payload);
            let mut headers = alloc::vec![("Content-Type", String::from("application/jose+json"))];
            if let Some(a) = accept {
                headers.push(("Accept", String::from(a)));
            }
            let r = https::request("POST", url, &headers, body.as_bytes(), self.ca.as_deref())?;
            self.nonce = String::from(r.header("Replay-Nonce").unwrap_or(""));
            if r.status == 400 && r.text().contains("badNonce") && attempt < 2 {
                continue;
            }
            if r.status >= 400 {
                return Err(problem(&r));
            }
            return Ok(r);
        }
        Err(String::from("the CA kept refusing nonces"))
    }

    fn post_json(&mut self, url: &str, payload: Option<&str>) -> Result<(Json, Response), String> {
        let r = self.post(url, payload, None)?;
        let j = json::parse(&r.text()).ok_or("the CA's answer is not JSON")?;
        Ok((j, r))
    }
}

fn sleep(ntf: CapSlot, ms: u64) {
    let _ = ipc::timer_set(ntf, ms, BIT_TIMER);
    let _ = ipc::wait(ntf);
}

/// (the chain, the key) for `name`.
fn issue(s: &mut Settings, name: &str, ntf: CapSlot) -> Result<(String, String), String> {
    let ca = if s.ca.trim().is_empty() {
        None
    } else {
        Some(certs::pem_blocks(&s.ca).into_iter().map(|(_, d)| d).next().ok_or("the CA certificate is not PEM")?)
    };
    log(alloc::format!("directory {}", s.directory));
    let r = https::request("GET", &s.directory, &[], &[], ca.as_deref())?;
    let dir = json::parse(&r.text()).ok_or_else(|| alloc::format!("the directory is not JSON (HTTP {})", r.status))?;
    let key = match unb64url(&s.account_key).filter(|k| k.len() == 32).and_then(|k| SigningKey::from_bytes(p256::FieldBytes::from_slice(&k)).ok()) {
        Some(k) => k,
        None => {
            let k = new_key();
            s.account_key = b64url(&k.to_bytes());
            s.account.clear();
            s.save()?;
            k
        }
    };
    let mut c = Client { key, kid: String::new(), nonce: String::new(), ca, dir };

    // The account (the person agreed to the CA's terms on the setup page). Asked for every
    // time: the CA answers with the account it has for this key, or makes one (a test CA
    // that restarted, or an account the CA dropped, needs no repair here).
    let contact = if s.email.is_empty() { String::new() } else { alloc::format!(",\"contact\":[{}]", esc(&alloc::format!("mailto:{}", s.email))) };
    let url = c.url("newAccount")?;
    let (_, r) = c.post_json(&url, Some(&alloc::format!("{{\"termsOfServiceAgreed\":true{contact}}}")))?;
    c.kid = String::from(r.header("Location").ok_or("the CA gave no account URL")?);
    if s.account != c.kid {
        s.account = c.kid.clone();
        s.save()?;
    }
    log(String::from(if r.status == 201 { "account made" } else { "account found" }));

    // The order.
    let url = c.url("newOrder")?;
    let (order, r) = c.post_json(&url, Some(&alloc::format!("{{\"identifiers\":[{{\"type\":\"dns\",\"value\":{}}},{{\"type\":\"dns\",\"value\":{}}}]}}", esc(name), esc(&alloc::format!("*.{name}")))))?;
    let order_url = String::from(r.header("Location").ok_or("the CA gave no order URL")?);
    let finalize = String::from(order.s("finalize").ok_or("the order has no finalize URL")?);
    log(alloc::format!("order for {name}"));

    for authz in order.get("authorizations").map(Json::arr).unwrap_or(&[]).iter().filter_map(Json::str).map(String::from).collect::<Vec<_>>() {
        let (a, _) = c.post_json(&authz, None)?;
        if a.s("status") == Some("valid") {
            log(String::from("already authorised"));
            continue;
        }
        let ident = String::from(a.get("identifier").and_then(|i| i.s("value")).unwrap_or(name));
        let ch = a.get("challenges").map(Json::arr).unwrap_or(&[]).iter().find(|ch| ch.s("type") == Some("dns-01")).cloned().ok_or("the CA offers no DNS-01 challenge")?;
        let token = String::from(ch.s("token").ok_or("the challenge has no token")?);
        let ch_url = String::from(ch.s("url").ok_or("the challenge has no URL")?);
        let txt = b64url(&Sha256::digest(alloc::format!("{token}.{}", c.thumbprint()).as_bytes()));
        let fqdn = alloc::format!("_acme-challenge.{}", ident.trim_start_matches("*."));
        let handle = set_txt(s, &fqdn, &txt, ntf)?;
        let r = (|| {
            c.post_json(&ch_url, Some("{}"))?;
            log(String::from("challenge answered; the CA is checking the record"));
            let deadline = sys::uptime_ms() + 180_000;
            loop {
                sleep(ntf, 2000);
                let (a, _) = c.post_json(&authz, None)?;
                match a.s("status") {
                    Some("valid") => return Ok(()),
                    Some("invalid") => {
                        let why = a.get("challenges").map(Json::arr).unwrap_or(&[]).iter().find_map(|ch| ch.get("error").and_then(|e| e.s("detail")).map(String::from));
                        return Err(alloc::format!("the CA refused the challenge: {}", why.unwrap_or_default()));
                    }
                    _ if sys::uptime_ms() > deadline => return Err(String::from("the CA did not decide in three minutes")),
                    _ => {}
                }
            }
        })();
        clear_txt(s, &fqdn, &handle);
        r?;
        log(alloc::format!("{ident} authorised"));
    }

    // The key and the CSR, then the certificate.
    let leaf = new_key();
    let csr = csr(name, &leaf);
    let (mut o, _) = c.post_json(&finalize, Some(&alloc::format!("{{\"csr\":\"{}\"}}", b64url(&csr))))?;
    let deadline = sys::uptime_ms() + 120_000;
    while o.s("status") != Some("valid") {
        if o.s("status") == Some("invalid") || sys::uptime_ms() > deadline {
            return Err(alloc::format!("the order ended {}", o.s("status").unwrap_or("?")));
        }
        sleep(ntf, 2000);
        o = c.post_json(&order_url, None)?.0;
    }
    let cert_url = String::from(o.s("certificate").ok_or("the order has no certificate URL")?);
    let r = c.post(&cert_url, None, Some("application/pem-certificate-chain"))?;
    let chain = r.text();
    if !chain.contains("BEGIN CERTIFICATE") {
        return Err(String::from("the CA's certificate is not PEM"));
    }
    log(String::from("certificate downloaded"));
    Ok((chain, pem("EC PRIVATE KEY", &sec1(&leaf))))
}

// --- DNS providers -----------------------------------------------------------------------------

/// Puts the TXT record up; returns what `clear_txt` needs to take it down.
fn set_txt(s: &Settings, fqdn: &str, value: &str, ntf: CapSlot) -> Result<String, String> {
    match s.provider.as_str() {
        "cloudflare" => {
            let zone = cf_zone(&s.token, fqdn)?;
            let body = alloc::format!("{{\"type\":\"TXT\",\"name\":{},\"content\":{},\"ttl\":60}}", esc(fqdn), esc(value));
            let r = cf("POST", &alloc::format!("/zones/{zone}/dns_records"), &s.token, &body)?;
            let id = String::from(r.get("result").and_then(|x| x.s("id")).ok_or("Cloudflare gave no record id")?);
            log(alloc::format!("TXT {fqdn} set at Cloudflare; waiting 20 s for it to be visible"));
            sleep(ntf, 20_000);
            Ok(alloc::format!("{zone}/{id}"))
        }
        "challtestsrv" => {
            let body = alloc::format!("{{\"host\":{},\"value\":{}}}", esc(&alloc::format!("{fqdn}.")), esc(value));
            let r = https::request("POST", &alloc::format!("{}/set-txt", s.token.trim_end_matches('/')), &[], body.as_bytes(), None)?;
            if r.status >= 300 {
                return Err(alloc::format!("the test DNS server answered {}", r.status));
            }
            log(alloc::format!("TXT {fqdn} set at the test DNS server"));
            Ok(String::new())
        }
        "manual" => {
            {
                let mut j = JOB.lock();
                j.manual = Some((String::from(fqdn), String::from(value)));
                j.go_on = false;
            }
            log(alloc::format!("add a TXT record {fqdn} = {value} at your DNS provider, then press Continue"));
            let deadline = sys::uptime_ms() + 30 * 60_000;
            loop {
                if JOB.lock().go_on {
                    break;
                }
                if sys::uptime_ms() > deadline {
                    return Err(String::from("nobody confirmed the TXT record in 30 minutes"));
                }
                sleep(ntf, 1000);
            }
            JOB.lock().manual = None;
            Ok(String::new())
        }
        p => Err(alloc::format!("unknown DNS provider {p}")),
    }
}

fn clear_txt(s: &Settings, fqdn: &str, handle: &str) {
    match s.provider.as_str() {
        "cloudflare" => {
            if let Some((zone, id)) = handle.split_once('/') {
                let _ = cf("DELETE", &alloc::format!("/zones/{zone}/dns_records/{id}"), &s.token, "");
            }
        }
        "challtestsrv" => {
            let body = alloc::format!("{{\"host\":{}}}", esc(&alloc::format!("{fqdn}.")));
            let _ = https::request("POST", &alloc::format!("{}/clear-txt", s.token.trim_end_matches('/')), &[], body.as_bytes(), None);
        }
        _ => log(alloc::format!("you may remove the TXT record {fqdn} now")),
    }
}

/// A Cloudflare API call; Ok(the answer) when it says success.
fn cf(method: &str, path: &str, token: &str, body: &str) -> Result<Json, String> {
    let headers = [("Authorization", alloc::format!("Bearer {token}")), ("Content-Type", String::from("application/json"))];
    let r = https::request(method, &alloc::format!("https://api.cloudflare.com/client/v4{path}"), &headers, body.as_bytes(), None)?;
    let j = json::parse(&r.text()).ok_or_else(|| alloc::format!("Cloudflare: HTTP {}", r.status))?;
    if j.get("success") != Some(&Json::Bool(true)) {
        let why = j.get("errors").map(Json::arr).and_then(|e| e.first()).and_then(|e| e.s("message")).unwrap_or("refused");
        return Err(alloc::format!("Cloudflare: {why}"));
    }
    Ok(j)
}

/// The Cloudflare zone holding `fqdn`: the longest suffix Cloudflare knows.
fn cf_zone(token: &str, fqdn: &str) -> Result<String, String> {
    let labels: Vec<&str> = fqdn.split('.').collect();
    for i in 1..labels.len().saturating_sub(1) {
        let cand = labels[i..].join(".");
        let j = cf("GET", &alloc::format!("/zones?name={cand}"), token, "")?;
        if let Some(id) = j.get("result").map(Json::arr).and_then(|r| r.first()).and_then(|z| z.s("id")) {
            return Ok(String::from(id));
        }
    }
    Err(alloc::format!("no Cloudflare zone holds {fqdn} (does the token have Zone: Read?)"))
}

// --- DER: the CSR and the key ------------------------------------------------------------------

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![tag];
    match body.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend_from_slice(&[0x81, n as u8]),
        n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn bits(b: &[u8]) -> Vec<u8> {
    let mut v = alloc::vec![0u8];
    v.extend_from_slice(b);
    tlv(0x03, &v)
}

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_EXTENSION_REQUEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];

/// A PKCS#10 request for `name` (CN and SAN), signed by `key`.
fn csr(name: &str, key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_encoded_point(false);
    let subject = seq(&[&tlv(0x31, &seq(&[&tlv(0x06, OID_CN), &tlv(0x0c, name.as_bytes())]))]);
    let spki = seq(&[&seq(&[&tlv(0x06, OID_EC_PUBLIC_KEY), &tlv(0x06, OID_P256)]), &bits(point.as_bytes())]);
    let san = seq(&[&tlv(0x82, name.as_bytes()), &tlv(0x82, alloc::format!("*.{name}").as_bytes())]);
    let exts = seq(&[&seq(&[&tlv(0x06, OID_SAN), &tlv(0x04, &san)])]);
    let attr = seq(&[&tlv(0x06, OID_EXTENSION_REQUEST), &tlv(0x31, &exts)]);
    let info = seq(&[&tlv(0x02, &[0]), &subject, &spki, &tlv(0xa0, &attr)]);
    let sig: Signature = key.sign(&info);
    seq(&[&info, &seq(&[&tlv(0x06, OID_ECDSA_SHA256)]), &bits(sig.to_der().as_bytes())])
}

fn sec1(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_encoded_point(false);
    seq(&[&tlv(0x02, &[1]), &tlv(0x04, &key.to_bytes()), &tlv(0xa0, &tlv(0x06, OID_P256)), &tlv(0xa1, &bits(point.as_bytes()))])
}

fn pem(label: &str, der: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b = String::new();
    for c in der.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            b.push(if i <= c.len() { B64[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    let mut out = alloc::format!("-----BEGIN {label}-----\n");
    for line in b.as_bytes().chunks(64) {
        out.push_str(core::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&alloc::format!("-----END {label}-----\n"));
    out
}
