//! Admin relying party: gate authentication, exact origins, state and PKCE.
use crate::*;
use p256::ecdsa::VerifyingKey;
use prism_web::{assertion::VerifierCache, login};

static FLOWS: Mutex<Vec<(String, String, String, u64)>> = Mutex::new(Vec::new());
static VERIFIED: Mutex<Option<VerifierCache>> = Mutex::new(None);
static KEYS: Mutex<(u64, u32, Vec<VerifyingKey>)> = Mutex::new((0, 0, Vec::new()));

pub fn peer(handle: u64) -> bool {
    let mut keys = KEYS.lock();
    let now = sys::uptime_ms();
    if keys.0 == 0 || now >= keys.0 + 5000 {
        let r = ipc::Message::new(auth::SERVICE).bytes(b"gate").call(AUTHD);
        let principal = r.ok().filter(|r| r.label() == 0).map(|r| auth::principal_of(r.word(0))).unwrap_or(0);
        let s = prism_store::Cluster::new(OWN_STORE, OWN_FABRIC);
        // The running gate republishes its public key on its current node before serving.
        // A machine-owned replica alone is not evidence of the original service owner.
        let public = s
            .find("gate-signing-public -backup-copy")
            .unwrap_or_default()
            .into_iter()
            .filter_map(|id| {
                let st = s.stat(id).ok()?;
                if st.owner != principal {
                    return None;
                }
                VerifyingKey::from_sec1_bytes(&s.read_all(id).ok()?).ok()
            })
            .collect();
        *keys = (now.max(1), principal, public);
    }
    keys.1 >= auth::P_FIRST && ipc::Message::new(net::TCP_PEER).word(handle).call(netd()).is_ok_and(|r| r.label() == 0 && r.word(0) as u32 == keys.1)
}

pub fn verify(handle: u64, req: &http::Request) -> bool {
    if !peer(handle) {
        return false;
    }
    let base = SHARED.lock().cluster.clone();
    if base.is_empty() {
        return false;
    }
    let host = login::admin(&base);
    let origin = alloc::format!("https://{host}");
    if req.host.as_deref() != Some(host.as_str()) {
        return false;
    }
    if (req.upgrade || !matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS")) && req.origin.as_deref() != Some(origin.as_str()) {
        return false;
    }
    let Some(token) = req.assertion.as_deref() else {
        return false;
    };
    let issuer = alloc::format!("https://{}", login::signin(&base));
    let url = alloc::format!("{origin}{}", req.path);
    let mut cache = VERIFIED.lock();
    let cache = cache.get_or_insert_with(VerifierCache::default);
    KEYS.lock().2.iter().any(|key| cache.verify(token, key, &issuer, &origin, &req.method, &url, sys::wall_ms() / 1000).is_ok())
}

fn random() -> String {
    let mut b = [0; 32];
    entropy::fill(&mut b);
    http::b64url(&b)
}
pub fn begin(c: &mut Conn) {
    let base = SHARED.lock().cluster.clone();
    let now = sys::uptime_ms();
    let mut flows = FLOWS.lock();
    flows.retain(|f| now < f.3);
    if flows.len() >= 128 {
        c.respond("503 Service Unavailable", "too many pending signins");
        return;
    }
    let state = random();
    let verifier = random();
    let redirect = login::callback(&base);
    let location = alloc::format!(
        "https://{}/authorize?client=admin&redirect={redirect}&state={state}&code_challenge={}",
        login::signin(&base),
        login::challenge(&verifier)
    );
    flows.push((state.clone(), verifier, redirect, now + 120_000));
    c.tx.extend(http::response_with(
        "302 Found",
        "text/plain",
        &alloc::format!("Location: {location}\r\nCache-Control: no-store\r\n{}", login::set_cookie("flow", &state, 120)),
        b"",
    ));
    c.close_after_flush = true;
}
pub fn callback(c: &mut Conn, req: &http::Request, query: &str) {
    c.close_after_flush = true;
    let state = http::query(query, "state");
    if !login::token(&state) || req.flow.as_deref() != Some(state.as_str()) {
        c.respond("403 Forbidden", "signin state mismatch");
        return;
    }
    let flow = {
        let mut flows = FLOWS.lock();
        flows.iter().position(|f| f.0 == state).map(|i| flows.remove(i))
    };
    let Some((_, verifier, redirect, until)) = flow.filter(|f| sys::uptime_ms() < f.3) else {
        c.respond("403 Forbidden", "signin flow expired or already used");
        return;
    };
    let _ = until;
    let code = http::query(query, "code");
    if code.contains('\0') {
        c.respond("400 Bad Request", "invalid code");
        return;
    }
    let raw = alloc::format!("{code}\0{verifier}\0admin\0{redirect}\0");
    match ipc::Message::new(auth::REDEEM).bytes(raw.as_bytes()).call(AUTHD) {
        Ok(r) if r.label() == 0 => {
            let secret = auth_text(&r, 1);
            let head = alloc::format!(
                "Location: /\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n{}{}",
                login::set_cookie("admin", &secret, 2592000),
                login::set_cookie("flow", "", 0)
            );
            c.tx.extend(http::response_with("302 Found", "text/plain", &head, b""));
        }
        Ok(r) => c.respond("403 Forbidden", &auth_text(&r, 0)),
        Err(_) => c.respond("503 Service Unavailable", "authd unavailable"),
    }
}
