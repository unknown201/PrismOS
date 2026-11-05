//! Passkey ceremonies live only on the fixed signin origin.
use alloc::{string::String, vec::Vec};
use prism_abi::{auth, slots};
use prism_rt::ipc;
use prism_web::{http, login, proxy::Head};
const AUTHD: u32 = slots::AUTH;
struct Caps {
    badge: u64,
}
struct Conn {
    tx: Vec<u8>,
    who: Option<(Caps, String)>,
    close_after_flush: bool,
}
impl Conn {
    fn respond(&mut self, status: &str, text: &str) {
        self.tx.extend(http::response(status, "text/plain", text.as_bytes()));
    }
}
fn site(_: &Conn, req: &http::Request) -> Result<(String, String), String> {
    let rp = req.host.clone().ok_or("no host")?;
    Ok((rp.clone(), alloc::format!("https://{rp}")))
}
fn auth_text(r: &ipc::Reply, at: usize) -> String {
    let mut b = [0u8; 400];
    let n = r.bytes_at(at, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

/// `{"challenge", "rpId", "userId", "userName"}` for `navigator.credentials`: a login's, or
/// (`register`) the signed-in person's for a new passkey.
fn passkey_options(c: &mut Conn, req: &http::Request, purpose: &str, invite: &str) {
    c.close_after_flush = true;
    let (rp, _) = match site(c, req) {
        Ok(s) => s,
        Err(e) => return c.respond("400 Bad Request", &e),
    };
    let (badge, invite) = match purpose {
        "register" => match &c.who {
            Some((caps, _)) if caps.badge != 0 => (caps.badge, ""),
            _ => return c.respond("401 Unauthorized", "log in first to add a passkey"),
        },
        // A key slot (S4): an admin's passkey that will unlock nodes.
        "slot" => match &c.who {
            Some((caps, _)) if caps.badge != 0 => match prism_rt::auth::require(AUTHD, caps.badge, "admin", "key slot") {
                Ok(()) => (caps.badge, ""),
                Err(_) => return c.respond("403 Forbidden", "only admins' passkeys unlock nodes"),
            },
            _ => return c.respond("401 Unauthorized", "log in first"),
        },
        "enroll" if !invite.is_empty() => (0, invite),
        "enroll" => return c.respond("400 Bad Request", "expected the invite code"),
        _ => (0, ""),
    };
    match ipc::Message::new(auth::KEY_CHALLENGE).word(badge).bytes(invite.as_bytes()).call(AUTHD) {
        Ok(r) if r.label() == 0 => {
            let id = r.word(0);
            let mut b = [0u8; 160];
            let n = r.bytes_at(1, &mut b);
            if n < 32 {
                return c.respond("503 Service Unavailable", "authd gave no challenge");
            }
            let name = String::from_utf8_lossy(&b[32..n]).into_owned();
            let json = alloc::format!(
                "{{\"challenge\":\"{}\",\"rpId\":\"{rp}\",\"userId\":\"{}\",\"userName\":\"{}\"}}",
                http::b64url(&b[..32]),
                http::b64url(&id.to_be_bytes()),
                name.replace('"', "")
            );
            c.tx.extend_from_slice(&http::response("200 OK", "application/json", json.as_bytes()));
        }
        Ok(r) => c.respond("400 Bad Request", &auth_text(&r, 0)),
        Err(_) => c.respond("503 Service Unavailable", "authd is not answering"),
    }
}

/// Body lines: label, clientDataJSON, attestationObject (base64url).
/// Body lines: label, clientDataJSON, attestationObject (base64url), and for a first
/// passkey the invite code (the person is then logged in).
fn passkey_register(c: &mut Conn, req: &http::Request, body: &str) {
    c.close_after_flush = true;
    let mut lines = body.lines();
    let label = lines.next().unwrap_or("").trim().replace('\0', "");
    let (Some(cdj), Some(att)) = (lines.next().and_then(http::unb64url), lines.next().and_then(http::unb64url)) else {
        return c.respond("400 Bad Request", "expected a label, clientDataJSON and attestationObject");
    };
    let invite = lines.next().unwrap_or("").trim().replace('\0', "");
    let badge = match &c.who {
        Some((caps, _)) if caps.badge != 0 => caps.badge,
        _ if !invite.is_empty() => 0,
        _ => return c.respond("401 Unauthorized", "log in first to add a passkey"),
    };
    let invite = if badge != 0 { String::new() } else { invite };
    let (rp, origin) = match site(c, req) {
        Ok(s) => s,
        Err(e) => return c.respond("400 Bad Request", &e),
    };
    let mut b = alloc::format!("{rp}\0{origin}\0{label}\0{invite}\0").into_bytes();
    b.extend_from_slice(&(cdj.len() as u16).to_le_bytes());
    b.extend_from_slice(&cdj);
    b.extend_from_slice(&att);
    if b.len() > prism_abi::IPC_DATA_BYTES - 16 {
        return c.respond("400 Bad Request", "the passkey's registration is too large (ask for attestation \"none\")");
    }
    match ipc::Message::new(auth::KEY_REGISTER).word(badge).bytes(&b).call(AUTHD) {
        Ok(r) if r.label() == 0 => {
            let session = r.word(0);
            let t = auth_text(&r, 1);
            let (secret, text) = t.split_once('\n').unwrap_or(("", t.as_str()));
            if session != 0 && !secret.is_empty() {
                // Enrolled from an invite: logged in.
                let secure = "; Secure";
                let head = alloc::format!("Set-Cookie: __Host-prism_signin={secret}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000{secure}\r\n");
                c.tx.extend_from_slice(&http::response_with("200 OK", "text/plain", &head, text.as_bytes()));
            } else {
                c.tx.extend_from_slice(&http::response("200 OK", "text/plain", text.as_bytes()));
            }
        }
        Ok(r) => c.respond("400 Bad Request", &auth_text(&r, 0)),
        Err(_) => c.respond("503 Service Unavailable", "authd is not answering"),
    }
}

/// Body lines: credential id, clientDataJSON, authenticatorData, signature (base64url).
fn passkey_login(c: &mut Conn, req: &http::Request, body: &str) {
    c.close_after_flush = true;
    let (rp, origin) = match site(c, req) {
        Ok(s) => s,
        Err(e) => return c.respond("400 Bad Request", &e),
    };
    let f: Vec<Vec<u8>> = body.lines().filter_map(http::unb64url).collect();
    let [id, cdj, ad, sig] = f.as_slice() else {
        return c.respond("400 Bad Request", "expected the credential id, clientDataJSON, authenticatorData and signature");
    };
    if id.len() > 255 {
        return c.respond("400 Bad Request", "credential id too long");
    }
    let mut b = alloc::format!("{rp}\0{origin}\0web\0").into_bytes();
    b.push(id.len() as u8);
    b.extend_from_slice(id);
    b.extend_from_slice(&(cdj.len() as u16).to_le_bytes());
    b.extend_from_slice(cdj);
    b.extend_from_slice(&(ad.len() as u16).to_le_bytes());
    b.extend_from_slice(ad);
    b.extend_from_slice(sig);
    if b.len() > prism_abi::IPC_DATA_BYTES - 8 {
        return c.respond("400 Bad Request", "the passkey's answer is too large");
    }
    match ipc::Message::new(auth::KEY_LOGIN).bytes(&b).call(AUTHD) {
        Ok(r) if r.label() == 0 => {
            let mut s = [0u8; 80];
            let n = r.bytes_at(1, &mut s);
            let secret = String::from_utf8_lossy(&s[..n]).into_owned();
            let secure = "; Secure";
            let head = alloc::format!(
                "HTTP/1.1 204 No Content\r\nSet-Cookie: __Host-prism_signin={secret}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000{secure}\r\nConnection: close\r\n\r\n"
            );
            c.tx.extend_from_slice(head.as_bytes());
        }
        Ok(r) => c.respond("401 Unauthorized", &auth_text(&r, 0)),
        Err(_) => c.respond("503 Service Unavailable", "authd is not answering"),
    }
}

/// A key slot for the logged-in admin's passkey (S4). Body lines (base64url): credential
/// id, clientDataJSON, authenticatorData, signature (an answer to a `slot` challenge), the
/// salt and the passkey's PRF output for it.
fn passkey_slot(c: &mut Conn, req: &http::Request, body: &str) {
    c.close_after_flush = true;
    let badge = match &c.who {
        Some((caps, _)) if caps.badge != 0 => caps.badge,
        _ => return c.respond("401 Unauthorized", "log in first"),
    };
    let (rp, origin) = match site(c, req) {
        Ok(s) => s,
        Err(e) => return c.respond("400 Bad Request", &e),
    };
    let f: Vec<Vec<u8>> = body.lines().filter_map(http::unb64url).collect();
    let [id, cdj, ad, sig, salt, prf] = f.as_slice() else {
        return c.respond("400 Bad Request", "expected the credential id, clientDataJSON, authenticatorData, signature, salt and PRF output");
    };
    if id.len() > 255 || salt.len() != 32 || prf.len() != 32 {
        return c.respond("400 Bad Request", "a 32-byte salt and PRF output, and a credential id under 256 bytes");
    }
    let mut b = alloc::format!("{rp}\0{origin}\0").into_bytes();
    b.push(id.len() as u8);
    b.extend_from_slice(id);
    for part in [cdj, ad, sig] {
        b.extend_from_slice(&(part.len() as u16).to_le_bytes());
        b.extend_from_slice(part);
    }
    b.extend_from_slice(salt);
    b.extend_from_slice(prf);
    if b.len() > prism_abi::IPC_DATA_BYTES - 16 {
        return c.respond("400 Bad Request", "the passkey's answer is too large");
    }
    match ipc::Message::new(auth::KEY_SLOT).word(badge).bytes(&b).call(AUTHD) {
        Ok(r) if r.label() == 0 => c.respond("200 OK", &auth_text(&r, 0)),
        Ok(r) => c.respond("400 Bad Request", &auth_text(&r, 0)),
        Err(_) => c.respond("503 Service Unavailable", "authd is not answering"),
    }
}

pub fn handle(h: &Head, body: &[u8], base: &str) -> Vec<u8> {
    let (method, target) = h.request();
    let host = login::signin(base);
    let origin = alloc::format!("https://{host}");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let secret = login::cookie(h.header("cookie").unwrap_or(""), "__Host-prism_signin").unwrap_or("");
    let who = ipc::Message::new(auth::SESSION)
        .bytes(secret.as_bytes())
        .call(AUTHD)
        .ok()
        .filter(|r| r.label() == 0)
        .map(|r| (Caps { badge: r.word(0) }, auth_text(&r, 1)));
    let mut c = Conn { tx: Vec::new(), who, close_after_flush: true };
    if method != "GET" && (h.header("origin") != Some(origin.as_str()) || h.headers.iter().filter(|(k, _)| k == "origin").count() != 1) {
        c.respond("403 Forbidden", "signin Origin required");
        return c.tx;
    }
    let raw = alloc::format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let req = http::parse_request(raw.as_bytes()).unwrap().0;
    let body = String::from_utf8_lossy(body);
    match (method, path) {
        ("GET", "/authorize") => {
            let (client, redirect, state, challenge) =
                (http::query(query, "client"), http::query(query, "redirect"), http::query(query, "state"), http::query(query, "code_challenge"));
            if client != "admin" || redirect != login::callback(base) || !login::token(&state) || !login::token(&challenge) || challenge.len() != 43 {
                c.respond("400 Bad Request", "unregistered client, redirect or state");
            } else if c.who.is_some() {
                let raw = alloc::format!("{secret}\0{client}\0{redirect}\0{challenge}\0");
                match ipc::Message::new(auth::GRANT).bytes(raw.as_bytes()).call(AUTHD) {
                    Ok(r) if r.label() == 0 => {
                        let code = auth_text(&r, 0);
                        c.tx.extend(http::response_with(
                            "302 Found",
                            "text/plain",
                            &alloc::format!("Location: {redirect}?code={code}&state={state}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n"),
                            b"",
                        ));
                    }
                    Ok(r) => c.respond("403 Forbidden", &auth_text(&r, 0)),
                    Err(_) => c.respond("503 Service Unavailable", "authd unavailable"),
                }
            } else {
                page(&mut c);
            }
        }
        (_, p) if p == "/setup" || p.starts_with("/setup/") => c.tx = super::setup::handle(method, path, body.as_bytes()),
        ("GET", "/") => page(&mut c),
        ("GET", "/ca.crt") => match prism_web::certs::read_record("cluster-ca") {
            Some(ca) => c.tx.extend(http::response("200 OK", "application/x-x509-ca-cert", ca.as_bytes())),
            None => c.respond("404 Not Found", "no local CA"),
        },
        ("GET", "/signin.js") => c.tx.extend(http::response("200 OK", "text/javascript", include_bytes!("signin.js"))),
        ("GET", "/session") => {
            let name = c.who.as_ref().map(|w| w.1.as_str()).unwrap_or("");
            let data = alloc::format!("{}\nhttps://{}", name, login::admin(base));
            c.tx.extend(http::response_with("200 OK", "text/plain", "Cache-Control: no-store\r\n", data.as_bytes()));
        }
        ("POST", "/logout") => {
            if let Some((caps, _)) = c.who {
                let _ = ipc::Message::new(auth::LOGOUT).word(caps.badge).call(AUTHD);
            }
            c.tx.extend(http::response_with("200 OK", "text/plain", &login::set_cookie("signin", "", 0), b"Signed out everywhere"));
        }
        ("POST", "/passkey/options") => passkey_options(&mut c, &req, &http::query(query, "purpose"), body.trim()),
        ("POST", "/passkey/register") => passkey_register(&mut c, &req, &body),
        ("POST", "/passkey/login") => passkey_login(&mut c, &req, &body),
        ("POST", "/passkey/slot") => passkey_slot(&mut c, &req, &body),
        _ => c.respond("404 Not Found", "no signin endpoint"),
    }
    c.tx
}
fn page(c: &mut Conn) {
    c.tx.extend(http::response_with("200 OK", "text/html", "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n", include_bytes!("signin.html")));
}

/// Fixed-window per-source bound on signin/provisioning requests, in addition to authd's
/// per-account failure backoff and the gate's connection limits.
pub fn allow(source: u32) -> bool {
    static SOURCES: spin::Mutex<Vec<(u32, u64, u32)>> = spin::Mutex::new(Vec::new());
    let now = prism_rt::sys::uptime_ms();
    let mut sources = SOURCES.lock();
    sources.retain(|s| now < s.1);
    if let Some(s) = sources.iter_mut().find(|s| s.0 == source) {
        if s.2 >= 120 {
            return false;
        }
        s.2 += 1;
    } else {
        if sources.len() >= 256 {
            return false;
        }
        sources.push((source, now + 60_000, 1));
    }
    true
}
