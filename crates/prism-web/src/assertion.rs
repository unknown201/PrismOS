//! Request assertions. Verification uses a pinned key, exact audience/method/URL,
//! a short lifetime and a replay cache; an assertion is never a bearer login.
use crate::{
    http::{b64url, unb64url},
    json::{self, esc},
};
use alloc::{
    collections::{BTreeMap, VecDeque},
    string::String,
};
use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};

pub fn jwks(key: &VerifyingKey) -> String {
    let p = key.to_encoded_point(false);
    alloc::format!(
        "{{\"keys\":[{{\"kty\":\"EC\",\"crv\":\"P-256\",\"alg\":\"ES256\",\"use\":\"sig\",\"kid\":\"gate\",\"x\":\"{}\",\"y\":\"{}\"}}]}}",
        b64url(p.x().unwrap()),
        b64url(p.y().unwrap())
    )
}

pub fn sign(key: &SigningKey, issuer: &str, audience: &str, method: &str, url: &str, now: u64, nonce: &[u8]) -> String {
    // G3 has no authenticated visitors. Never invent a user assertion before G4/G5.
    let payload = alloc::format!(
        "{{\"iss\":{},\"aud\":{},\"sub\":\"\",\"provider\":\"public\",\"iat\":{},\"exp\":{},\"jti\":{},\"htm\":{},\"htu\":{}}}",
        esc(issuer),
        esc(audience),
        now,
        now + 60,
        esc(&b64url(nonce)),
        esc(method),
        esc(url)
    );
    let input = alloc::format!("{}.{}", b64url(b"{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"gate\"}"), b64url(payload.as_bytes()));
    let sig: Signature = key.sign(input.as_bytes());
    alloc::format!("{input}.{}", b64url(&sig.to_bytes()))
}

/// Tokens remembered at once: an assertion lives at most 65 s, so this is about 500
/// requests a second; past it verification fails closed until tokens expire.
const REPLAY_CAPACITY: usize = 32768;

#[derive(Default)]
pub struct VerifierCache {
    /// Token ids not yet expired, and their expiry.
    seen: BTreeMap<String, u64>,
    /// The same, oldest first (expiries arrive nearly in order; a late one waits its turn).
    order: VecDeque<(u64, String)>,
}
impl VerifierCache {
    #[allow(clippy::too_many_arguments)]
    pub fn verify(&mut self, token: &str, key: &VerifyingKey, issuer: &str, audience: &str, method: &str, url: &str, now: u64) -> Result<(), &'static str> {
        let (input, sig) = token.rsplit_once('.').ok_or("bad JWS")?;
        let (head, payload) = input.split_once('.').ok_or("bad JWS")?;
        let head = unb64url(head).ok_or("bad header")?;
        let head = json::parse(core::str::from_utf8(&head).map_err(|_| "bad header")?).ok_or("bad header")?;
        if head.s("alg") != Some("ES256") || head.s("kid") != Some("gate") {
            return Err("algorithm/key");
        }
        let sig = unb64url(sig).ok_or("bad signature")?;
        key.verify(input.as_bytes(), &Signature::from_slice(&sig).map_err(|_| "bad signature")?).map_err(|_| "signature")?;
        let payload = unb64url(payload).ok_or("bad payload")?;
        let text = core::str::from_utf8(&payload).map_err(|_| "bad payload")?;
        let p = json::parse(text).ok_or("bad payload")?;
        let number = |name: &str| match p.get(name) {
            Some(json::Json::Num(n)) => n.parse::<u64>().ok(),
            _ => None,
        };
        let (iat, exp) = (number("iat").ok_or("iat")?, number("exp").ok_or("exp")?);
        if now == 0 || iat > now + 5 || exp <= now || exp < iat || exp - iat > 60 {
            return Err("expired/future assertion");
        }
        if p.s("iss") != Some(issuer) || p.s("aud") != Some(audience) || p.s("htm") != Some(method) || p.s("htu") != Some(url) {
            return Err("request binding");
        }
        let jti = p.s("jti").filter(|s| !s.is_empty()).ok_or("jti")?;
        while let Some((expiry, id)) = self.order.front()
            && *expiry <= now
        {
            self.seen.remove(id);
            self.order.pop_front();
        }
        if self.seen.contains_key(jti) {
            return Err("replay");
        }
        if self.seen.len() >= REPLAY_CAPACITY {
            return Err("replay cache full");
        }
        self.seen.insert(String::from(jti), exp);
        self.order.push_back((exp, String::from(jti)));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binding_and_replay() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let t = sign(&key, "issuer", "aud", "GET", "https://app/x", 100, &[3; 16]);
        let mut v = VerifierCache::default();
        assert!(v.verify(&t, key.verifying_key(), "issuer", "aud", "POST", "https://app/x", 101).is_err());
        assert!(v.verify(&t, key.verifying_key(), "issuer", "other", "GET", "https://app/x", 101).is_err());
        assert!(v.verify(&t, key.verifying_key(), "issuer", "aud", "GET", "https://app/x", 161).is_err());
        assert!(v.verify(&t, key.verifying_key(), "issuer", "aud", "GET", "https://app/x", 101).is_ok());
        assert!(v.verify(&t, key.verifying_key(), "issuer", "aud", "GET", "https://app/x", 102).is_err());
        // Expired tokens leave the cache; a fresh one is taken.
        let u = sign(&key, "issuer", "aud", "GET", "https://app/x", 200, &[4; 16]);
        assert!(v.verify(&u, key.verifying_key(), "issuer", "aud", "GET", "https://app/x", 201).is_ok());
        assert_eq!(v.seen.len(), 1);
    }
}
