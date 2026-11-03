//! Asking `authd` about a request's badge (spec Section 5.9). Services check what they
//! guard with `require`; the machine's own principals (`system`, `console`) need no call.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, auth};

use crate::ipc;

fn text(r: &ipc::Reply) -> String {
    let mut b = [0u8; 400];
    let n = r.bytes_at(0, &mut b);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

/// May the holder of `badge` do `verb` to `what`? Ok(name) or Err(why). Every `run`, `use`
/// and `admin` decision and every refusal is written to the audit trail by authd.
pub fn check(authd: CapSlot, badge: u64, verb: &str, what: &str) -> Result<String, String> {
    let q = alloc::format!("{verb} {what}");
    match ipc::Message::new(auth::CHECK).word(badge).bytes(q.as_bytes()).call(authd) {
        Ok(r) if r.label() == 0 => Ok(text(&r)),
        Ok(r) => Err(text(&r)),
        Err(e) => Err(alloc::format!("authd: {e:?}")),
    }
}

/// Like `check`, but the machine's own principals pass without asking (and without an
/// audit line: they are the services themselves).
pub fn require(authd: CapSlot, badge: u64, verb: &str, what: &str) -> Result<(), String> {
    if auth::principal_of(badge) == auth::P_SYSTEM {
        return Ok(());
    }
    check(authd, badge, verb, what).map(|_| ())
}

/// (principal id, name, effective tags) of a badge.
pub fn whoami(authd: CapSlot, badge: u64) -> Option<(u32, String, Vec<String>)> {
    let r = ipc::Message::new(auth::WHOAMI).word(badge).call(authd).ok()?;
    if r.label() != 0 {
        return None;
    }
    let id = r.word(0) as u32;
    // The name follows the principal id word.
    let mut b = [0u8; 400];
    let n = r.bytes_at(1, &mut b);
    let t = String::from_utf8_lossy(&b[..n]).into_owned();
    let (name, tags) = t.split_once('\t').unwrap_or((&t, ""));
    Some((id, String::from(name), tags.split(',').filter(|x| !x.is_empty()).map(String::from).collect()))
}

/// The name of a badge's principal, `#<id>` when authd does not know it.
pub fn name_of(authd: CapSlot, badge: u64) -> String {
    match auth::principal_of(badge) {
        auth::P_SYSTEM => String::from("system"),
        auth::P_CONSOLE => String::from("console"),
        auth::P_NODE => String::from("node"),
        id => whoami(authd, badge).map(|(_, n, _)| n).unwrap_or_else(|| alloc::format!("#{id}")),
    }
}

/// Tell authd about a decision this service took itself, for the audit trail.
pub fn note(authd: CapSlot, badge: u64, allowed: bool, verb: &str, what: &str) {
    let q = alloc::format!("{verb} {what}");
    let _ = ipc::Message::new(auth::NOTE).word(badge).word(allowed as u64).bytes(q.as_bytes()).call(authd);
}
