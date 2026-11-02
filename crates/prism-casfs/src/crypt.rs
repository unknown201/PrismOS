//! Encryption at rest (proposal Section 10.4). The **pool key** is derived from the
//! **cluster secret** (a random key file the hosts give every node), so every pool of the
//! cluster encrypts identical content identically: chunks can move between nodes as the
//! ciphertext already on disk, and dedup works across nodes. The superblock keeps the key
//! sealed under a stretch of the secret, which tells a wrong secret from a right one at
//! mount. From the pool key:
//!
//! - each chunk is encrypted with ChaCha20-Poly1305 under `BLAKE3-keyed(pool key, chunk id)`
//!   (a key per content, so the nonce can be fixed and identical content still dedups);
//!   the chunk header carries a keyed id, not the content hash, so the data partition alone
//!   reveals neither content nor which known files it holds;
//! - inline objects (stored in metadata pages) are encrypted the same way under their
//!   object digest;
//! - intent-log blocks are stream-encrypted under a key per generation.
//!
//! Names, tags and small attributes stay readable in the metadata partition: it is the
//! index, and together with the secret it is the key to everything else. The secret is meant
//! to be a long random key (`openssl rand -hex 32`): the content key is derived from it
//! directly, so a short passphrase is only as strong as its guessability. Rotating the
//! secret means re-encrypting every chunk.

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};

use crate::{Error, Result};

pub const TAG: usize = 16;
const SEAL_MAGIC: &[u8; 4] = b"SEAL";
const ROUNDS: u32 = 1 << 16;

#[derive(Clone)]
pub struct PoolKey([u8; 32]);

impl core::fmt::Debug for PoolKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PoolKey(..)")
    }
}

fn stretch(secret: &[u8], salt: &[u8; 16], rounds: u32) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("PrismOS CasFS operator key v1");
    h.update(secret);
    h.update(salt);
    let mut k = *h.finalize().as_bytes();
    for _ in 0..rounds {
        k = *blake3::keyed_hash(&k, salt).as_bytes();
    }
    k
}

impl PoolKey {
    /// The content key every pool formatted with this cluster secret shares.
    pub fn from_cluster_secret(secret: &[u8]) -> PoolKey {
        PoolKey(blake3::derive_key("PrismOS CasFS cluster content key v1", secret))
    }

    fn derive(&self, what: &[u8], id: &[u8]) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(&self.0);
        h.update(what);
        h.update(id);
        *h.finalize().as_bytes()
    }

    /// Seals the key under `secret`: 84 of the superblock's 96 sealed-key bytes.
    /// `random` gives the salt and nonce.
    pub fn seal(&self, secret: &[u8], random: &[u8; 28]) -> [u8; 96] {
        let salt: [u8; 16] = random[..16].try_into().unwrap();
        let nonce: [u8; 12] = random[16..].try_into().unwrap();
        let kek = stretch(secret, &salt, ROUNDS);
        let mut ct = self.0;
        let tag = ChaCha20Poly1305::new(&kek.into()).encrypt_in_place_detached(Nonce::from_slice(&nonce), SEAL_MAGIC, &mut ct).expect("seal");
        let mut out = [0u8; 96];
        out[..4].copy_from_slice(SEAL_MAGIC);
        out[4..8].copy_from_slice(&ROUNDS.to_le_bytes());
        out[8..24].copy_from_slice(&salt);
        out[24..36].copy_from_slice(&nonce);
        out[36..68].copy_from_slice(&ct);
        out[68..84].copy_from_slice(&tag);
        out
    }

    /// The pool key, if `secret` is the one it was sealed with.
    pub fn unseal(secret: &[u8], sealed: &[u8; 96]) -> Result<PoolKey> {
        if &sealed[..4] != SEAL_MAGIC {
            return Err(Error::Corrupt("sealed pool key"));
        }
        let rounds = u32::from_le_bytes(sealed[4..8].try_into().unwrap()).min(1 << 24);
        let salt: [u8; 16] = sealed[8..24].try_into().unwrap();
        let kek = stretch(secret, &salt, rounds);
        let mut k: [u8; 32] = sealed[36..68].try_into().unwrap();
        ChaCha20Poly1305::new(&kek.into())
            .decrypt_in_place_detached(Nonce::from_slice(&sealed[24..36]), SEAL_MAGIC, &mut k, Tag::from_slice(&sealed[68..84]))
            .map_err(|_| Error::Locked)?;
        Ok(PoolKey(k))
    }

    /// The id written in a chunk's header instead of its content hash.
    pub fn header_id(&self, chunk_id: &[u8; 32]) -> [u8; 32] {
        self.derive(b"header", chunk_id)
    }

    /// Encrypts content in place, appending the 16-byte tag; `id` is its BLAKE3 (the key
    /// is per content, so the nonce is fixed).
    pub fn seal_content(&self, kind: &[u8], id: &[u8; 32], buf: &mut alloc::vec::Vec<u8>) {
        let key = self.derive(kind, id);
        let tag = ChaCha20Poly1305::new(&key.into()).encrypt_in_place_detached(Nonce::from_slice(&[0; 12]), b"", buf).expect("encrypt");
        buf.extend_from_slice(&tag);
    }

    /// Reverses `seal_content`; an error when the bytes were altered.
    pub fn open_content(&self, kind: &[u8], id: &[u8; 32], buf: &mut alloc::vec::Vec<u8>) -> Result<()> {
        if buf.len() < TAG {
            return Err(Error::Corrupt("encrypted content too short"));
        }
        let tag_at = buf.len() - TAG;
        let tag = *Tag::from_slice(&buf[tag_at..]);
        buf.truncate(tag_at);
        let key = self.derive(kind, id);
        ChaCha20Poly1305::new(&key.into())
            .decrypt_in_place_detached(Nonce::from_slice(&[0; 12]), b"", buf, &tag)
            .map_err(|_| Error::Corrupt("encrypted content (authentication failed)"))
    }

    /// XORs an intent-log block's payload with the stream for (generation, block).
    pub fn log_stream(&self, generation: u64, block: u32, buf: &mut [u8]) {
        let key = self.derive(b"ilog", &generation.to_le_bytes());
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&block.to_le_bytes());
        chacha20::ChaCha20::new(&key.into(), &nonce.into()).apply_keystream(buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn seal_unseal_and_content() {
        let k = PoolKey::from_cluster_secret(b"correct horse");
        assert_eq!(k.0, PoolKey::from_cluster_secret(b"correct horse").0, "the same secret, the same key on every node");
        let sealed = k.seal(b"correct horse", &[3; 28]);
        assert!(matches!(PoolKey::unseal(b"wrong", &sealed), Err(Error::Locked)));
        let k2 = PoolKey::unseal(b"correct horse", &sealed).unwrap();
        let id = [9u8; 32];
        let mut buf: Vec<u8> = b"hello chunk".to_vec();
        k.seal_content(b"chunk", &id, &mut buf);
        assert_ne!(&buf[..11], b"hello chunk");
        let mut copy = buf.clone();
        k2.open_content(b"chunk", &id, &mut buf).unwrap();
        assert_eq!(buf, b"hello chunk");
        copy[0] ^= 1;
        assert!(k2.open_content(b"chunk", &id, &mut copy).is_err());
    }
}
