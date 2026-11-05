//! First-party browser sessions. The calling capability, never a supplied client name,
//! chooses the scope. Codes and their descendants live on the signin session's node.
use crate::*;
use prism_web::login;

pub struct Grant {
    code: String,
    parent: u64,
    redirect: String,
    challenge: String,
    until: u64,
}
static GRANTS: Mutex<Vec<Grant>> = Mutex::new(Vec::new());

pub fn gate(caller: u64) -> bool {
    auth::session_of(caller) == 0 && resolve(caller).is_some_and(|(name, _)| name == "gate")
}
pub fn client(caller: u64) -> Option<&'static str> {
    if gate(caller) {
        Some("signin")
    } else if auth::is_machine(caller) {
        Some("admin")
    } else {
        None
    }
}
pub fn live(st: &State, badge: u64) -> bool {
    st.sessions.iter().find(|s| s.badge == badge).is_some_and(|s| {
        sys::uptime_ms() < s.started + 30 * 86400 * 1000
            && (s.parent == 0 || st.sessions.iter().any(|p| p.badge == s.parent && p.parent == 0 && sys::uptime_ms() < p.started + 30 * 86400 * 1000))
    })
}
pub fn owns(caller: u64, badge: u64) -> bool {
    let Some(client) = client(caller) else { return false };
    let st = lock_state();
    live(&st, badge) && st.sessions.iter().any(|s| s.badge == badge && s.client == client)
}
pub fn site(rp: &str, origin: &str) -> Result<(), String> {
    let base = load_cluster().ok_or("cluster has no name")?.name;
    let host = login::signin(&base);
    if !base.is_empty() && rp == host && origin == alloc::format!("https://{host}") { Ok(()) } else { Err("passkeys belong to the signin origin".into()) }
}
pub fn lookup(caller: u64, secret: &str) -> Result<(u64, String), String> {
    let scope = client(caller).ok_or("not a browser client")?;
    let badge = {
        let st = lock_state();
        st.sessions.iter().find(|s| s.secret == secret && s.client == scope && live(&st, s.badge)).map(|s| s.badge).ok_or("no such session")?
    };
    let (name, tags) = resolve(badge).ok_or("session ended")?;
    if scope == "admin" && !tags.iter().any(|t| t == "role:admin") {
        return Err("admin role required".into());
    }
    Ok((badge, name))
}
pub fn grant(caller: u64, raw: &[u8]) -> Result<String, String> {
    if !gate(caller) {
        return Err("not a login service".into());
    }
    let (f, rest) = head(raw, 4).ok_or("malformed grant")?;
    let base = load_cluster().ok_or("cluster has no name")?.name;
    if !rest.is_empty() || f[1] != "admin" || f[2] != login::callback(&base) || f[3].len() != 43 || !login::token(&f[3]) {
        return Err("unregistered client, redirect or challenge".into());
    }
    let (badge, _) = lookup(caller, &f[0])?;
    decide(badge, "admin", "web interface")?;
    let mut st = lock_state();
    let code = {
        let random = st.secret();
        alloc::format!("{:04x}.{random}", st.my_tag)
    };
    let mut grants = GRANTS.lock();
    let now = sys::uptime_ms();
    grants.retain(|g| now < g.until);
    if grants.len() >= 256 {
        return Err("too many pending signins".into());
    }
    grants.push(Grant { code: code.clone(), parent: badge, redirect: f[2].clone(), challenge: f[3].clone(), until: now + 60_000 });
    Ok(code)
}
pub fn redeem(caller: u64, raw: &[u8]) -> Result<(u64, String), String> {
    if client(caller) != Some("admin") {
        return Err("not the admin client".into());
    }
    let (f, rest) = head(raw, 4).ok_or("malformed redemption")?;
    if !rest.is_empty() || f[2] != "admin" || !login::token(&f[1]) {
        return Err("invalid redemption".into());
    }
    let g = {
        let mut grants = GRANTS.lock();
        let i = grants.iter().position(|g| g.code == f[0]).ok_or("unknown or used code")?;
        grants.remove(i) // even a failed exchange consumes the code
    };
    if sys::uptime_ms() >= g.until || g.redirect != f[3] || g.challenge != login::challenge(&f[1]) {
        return Err("expired code or incorrect redirect/PKCE".into());
    }
    decide(g.parent, "admin", "web interface")?;
    let mut st = lock_state();
    if !live(&st, g.parent) {
        return Err("signin ended".into());
    }
    let p = st.by_id(auth::principal_of(g.parent)).ok_or("account removed")?.clone();
    let result = open_session(&mut st, &p, "web/admin");
    let s = st.sessions.iter_mut().find(|s| s.badge == result.0).unwrap();
    s.client = "admin".into();
    s.parent = g.parent;
    Ok(result)
}
pub fn end(badge: u64) {
    let mut st = lock_state();
    st.sessions.retain(|s| s.badge != badge && s.parent != badge);
    GRANTS.lock().retain(|g| g.parent != badge);
}

/// Route admin session operations to the issuing authd, keeping machine authority on
/// the fabric. Untrusted callers cannot use this to acquire the machine's scope.
pub fn remote(caller: u64, label: u64, text: &str, badge: u64) -> Option<ipc::Message<'static>> {
    if !auth::is_machine(caller) || !matches!(label, auth::SESSION | auth::REDEEM | auth::LOGOUT) {
        return None;
    }
    let tag = if label == auth::LOGOUT { auth::session_node(auth::session_of(badge)) } else { u16::from_str_radix(text.split('.').next()?, 16).ok()? };
    if tag == lock_state().my_tag {
        return None;
    }
    let answer = (|| {
        let r = ipc::Message::new(fabric::NODES).call(FABRIC).ok()?;
        let n = r.word(0) as usize;
        let i = (0..n).find(|i| r.word(1 + i * fabric::NODE_WORDS) as u16 == tag)?;
        let mut b = [0; prism_abi::IPC_DATA_BYTES];
        let k = r.bytes_at(1 + n * fabric::NODE_WORDS, &mut b);
        let name = core::str::from_utf8(b[..k].split(|c| *c == 0).nth(2 * i)?).ok()?;
        let r = ipc::Message::new(fabric::LOOKUP).bytes(alloc::format!("auth@{name}").as_bytes()).call(FABRIC).ok()?;
        if r.label() != 0 {
            return None;
        }
        let ep = *r.caps().first()?;
        let r = if label == auth::LOGOUT { ipc::Message::new(label).word(badge).call(ep) } else { ipc::Message::new(label).bytes(text.as_bytes()).call(ep) };
        let _ = cap::delete(ep);
        let r = r.ok()?;
        let at = usize::from(r.label() == 0 && label != auth::LOGOUT);
        let mut b = [0; 1024];
        let n = r.bytes_at(at, &mut b);
        Some(if at == 1 { ipc::Message::new(0).word(r.word(0)).bytes(&b[..n]) } else { ipc::Message::new(r.label()).bytes(&b[..n]) })
    })();
    Some(answer.unwrap_or_else(|| ipc::Message::new(1).bytes(b"session issuer unavailable")))
}
