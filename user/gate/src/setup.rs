//! Console-code protected provisioning, including ACME, on the gate's LAN endpoint.
use alloc::{string::String, vec::Vec};
use prism_abi::{auth, net, slots};
use prism_rt::{ipc, sys};
use prism_web::{acme, certs, http, tls};
const AUTHD: u32 = slots::AUTH;
struct Conn {
    tx: Vec<u8>,
    close_after_flush: bool,
}
impl Conn {
    fn respond(&mut self, status: &str, body: &str) {
        self.tx.extend(http::response(status, "text/plain", body.as_bytes()));
    }
}
fn auth_text(r: &ipc::Reply, at: usize) -> String {
    let mut b = [0; 400];
    let n = r.bytes_at(at, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
}
pub(super) fn address() -> String {
    ipc::Message::new(net::INFO).call(slots::ARG1).map(|r| super::ip(r.word(1) as u32)).unwrap_or_default()
}
pub fn handle(method: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let mut c = Conn { tx: Vec::new(), close_after_flush: true };
    match (method, path) {
        ("GET", "/setup") => {
            c.tx.extend(http::response_with("200 OK", "text/html", "Cache-Control: no-store\r\n", include_bytes!("../../../ui/web/setup.html")))
        }
        ("POST", p) if p.starts_with("/setup/") => setup_step(&mut c, &p[7..], &String::from_utf8_lossy(body)),
        _ => c.respond("404 Not Found", "no setup endpoint"),
    }
    c.tx
}
pub(super) fn cluster_call(cmd: &str) -> Result<String, String> {
    match ipc::Message::new(auth::CLUSTER).bytes(cmd.as_bytes()).call(AUTHD) {
        Ok(r) if r.label() == 0 => Ok(auth_text(&r, 0)),
        Ok(r) => Err(auth_text(&r, 0)),
        Err(_) => Err(String::from("authd is not answering")),
    }
}

/// The PEM blocks of `text` whose label `keep` accepts, as text.
fn pem_text(text: &str, keep: impl Fn(&str) -> bool) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("-----BEGIN ") {
        let block = &rest[at..];
        let label = block[11..].split("-----").next().unwrap_or("");
        let end_marker = alloc::format!("-----END {label}-----");
        let Some(end) = block.find(&end_marker) else { break };
        if keep(label) {
            out.push_str(&block[..end + end_marker.len()]);
            out.push('\n');
        }
        rest = &block[end + end_marker.len()..];
    }
    out
}

/// The setup page's steps (S2): each carries the code a console handed out
/// (`cluster setup`); authd checks it. Body: the code, a newline, the step's argument.
fn setup_step(c: &mut Conn, step: &str, body: &str) {
    c.close_after_flush = true;
    let (code, rest) = body.split_once('\n').unwrap_or((body, ""));
    let code = code.trim();
    let r = match step {
        "check" => cluster_call(&alloc::format!("setup-check {code}")),
        "name" => cluster_call(&alloc::format!("setup-name {code} {}", rest.trim())),
        "local" => cluster_call(&alloc::format!("setup-local {code}")),
        "finish" => cluster_call(&alloc::format!("setup-finish {code}"))
            .map(|invite| alloc::format!("{}\n{}\n{}", invite.trim(), certs::cluster_name().unwrap_or_default(), address())),
        "own" => setup_own(code, rest),
        "acme" => setup_acme(code, rest),
        "acme-status" => cluster_call(&alloc::format!("setup-check {code}")).and_then(|_| {
            let (text, new) = acme::status();
            if new {
                cluster_call(&alloc::format!("setup-acme {code}"))?;
            }
            Ok(text)
        }),
        "acme-terms" => cluster_call(&alloc::format!("setup-check {code}")).map(|_| {
            let get =
                |k: &str| rest.lines().find_map(|l| l.split_once('=').filter(|(a, _)| a.trim() == k).map(|(_, v)| String::from(v.trim()))).unwrap_or_default();
            let ca = http::unb64url(&get("ca")).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            acme::lookup_terms(&get("directory"), &ca);
            String::from("looking")
        }),
        "acme-continue" => cluster_call(&alloc::format!("setup-check {code}")).map(|_| {
            acme::go_on();
            String::from("continuing")
        }),
        _ => return c.respond("404 Not Found", "no such setup step"),
    };
    match r {
        Ok(t) => {
            // A new name is used at once (the timer would take up to ten seconds).

            c.tx.extend_from_slice(&http::response("200 OK", "text/plain; charset=utf-8", t.as_bytes()));
        }
        Err(e) => c.respond(if e.contains("code") || e.contains("setup") { "403 Forbidden" } else { "400 Bad Request" }, &e),
    }
}

/// A certificate by ACME (Section 10): the page's settings, `key = value` lines: the
/// directory, a CA to trust for it (base64 PEM, for test CAs), the e-mail address, the DNS
/// provider and its token, and `agree = 1` (the person agreed to the CA's terms).
fn setup_acme(code: &str, rest: &str) -> Result<String, String> {
    cluster_call(&alloc::format!("setup-check {code}"))?;
    let name = certs::cluster_name().ok_or("name the cluster first")?;
    let get = |k: &str| rest.lines().find_map(|l| l.split_once('=').filter(|(a, _)| a.trim() == k).map(|(_, v)| String::from(v.trim()))).unwrap_or_default();
    if get("agree") != "1" {
        return Err(String::from("agree to the CA's terms first"));
    }
    let directory = get("directory");
    if !directory.starts_with("https://") {
        return Err(String::from("the CA's directory is an https:// URL"));
    }
    let provider = get("provider");
    match provider.as_str() {
        "cloudflare" if get("token").is_empty() => return Err(String::from("Cloudflare needs an API token (Zone: DNS: Edit, Zone: Read)")),
        "cloudflare" | "manual" | "challtestsrv" => {}
        _ => return Err(String::from("choose how the DNS record is set")),
    }
    let ca = http::unb64url(&get("ca")).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let mut s = acme::Settings::load().unwrap_or_default();
    if s.directory != directory {
        // Another CA: another account.
        s.account.clear();
    }
    s.directory = directory.clone();
    s.ca = ca;
    s.email = get("email");
    s.provider = provider;
    s.token = get("token");
    s.save()?;
    acme::start()?;
    Ok(alloc::format!("asking {directory} for a certificate for {name}\n"))
}

/// The owner's certificate: the chain and key as PEM (certbot's fullchain.pem and
/// privkey.pem, pasted or read from files), checked, then stored for every node.
fn setup_own(code: &str, pem: &str) -> Result<String, String> {
    cluster_call(&alloc::format!("setup-check {code}"))?;
    let name = certs::cluster_name().ok_or("name the cluster first")?;
    let (chain, key) = certs::material(pem, pem)?;
    certs::key_matches(&chain[0], &key)?;
    tls::config(chain.clone(), key.clone_key()).map_err(|e| alloc::format!("the key and the certificate do not belong together ({e})"))?;
    let (names, not_after) = certs::cert_info(&chain[0]).ok_or("the certificate could not be read")?;
    if !certs::covers(&names, &name) || !certs::covers(&names, &alloc::format!("*.{name}")) {
        return Err(alloc::format!("the certificate must cover {name} and *.{name}; it is for {}", names.join(", ")));
    }
    let now = sys::wall_ms() / 1000;
    if now > 0 && not_after <= now {
        return Err(String::from("the certificate has expired"));
    }
    let days = not_after.saturating_sub(now) / 86400;
    certs::write_record("web-key", pem_text(pem, |l| l.ends_with("PRIVATE KEY")).as_bytes())?;
    certs::write_record("web-cert", pem_text(pem, |l| l == "CERTIFICATE").as_bytes())?;
    let t = cluster_call(&alloc::format!("setup-own {code}"))?;
    let warn = if now > 0 && days < 21 { " (renew it soon: import the new files here)" } else { "" };
    Ok(alloc::format!("{t}certificate for {}, {} more days{warn}\n", names.join(", "), days))
}
