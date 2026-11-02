//! Encrypted fabric datagrams. With the cluster secret (the key file the hosts give every
//! node, see the CasFS proposal Section 10.4) every datagram travels sealed:
//!
//! ```text
//! "PRSE" sender:u64 boot:u64 counter:u64 ChaCha20-Poly1305(datagram) tag[16]
//! ```
//!
//! The fabric key is derived from the secret; each sender boot gets its own subkey
//! (`BLAKE3-keyed(fabric key, sender ‖ boot)`, `boot` random per fabricd start), so the
//! counter is a nonce that never repeats under one key, even across reboots. The header is
//! authenticated as associated data. Receivers keep, per peer, the current boot and a
//! 64-packet replay window; boots a peer has moved on from are refused. Only nodes holding
//! the secret can read or inject fabric traffic. It is a pre-shared key: there is no forward
//! secrecy, and anyone with the key file can read recorded traffic.

use alloc::vec::Vec;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};

pub const MAGIC: &[u8; 4] = b"PRSE";
const HDR: usize = 28;
const TAG: usize = 16;
/// Boots of a peer remembered as retired (their packets are refused).
const RETIRED: usize = 8;

pub struct Sealer {
    key: [u8; 32],
    id: u64,
    boot: u64,
    counter: u64,
    my_key: ChaCha20Poly1305,
    peers: Vec<PeerWindow>,
    pub dropped: u64,
}

struct PeerWindow {
    id: u64,
    boot: u64,
    cipher: ChaCha20Poly1305,
    /// Highest counter accepted, and a bitmap of the 64 below it.
    top: u64,
    seen: u64,
    retired: Vec<u64>,
}

fn subkey(key: &[u8; 32], id: u64, boot: u64) -> ChaCha20Poly1305 {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(&id.to_le_bytes());
    h.update(&boot.to_le_bytes());
    ChaCha20Poly1305::new(h.finalize().as_bytes().into())
}

fn nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

impl Sealer {
    pub fn new(secret: &[u8], id: u64, boot: u64) -> Sealer {
        let key = blake3::derive_key("PrismOS fabric key v1", secret);
        Sealer { my_key: subkey(&key, id, boot), key, id, boot, counter: 0, peers: Vec::new(), dropped: 0 }
    }

    pub fn seal(&mut self, datagram: &[u8]) -> Vec<u8> {
        self.counter += 1;
        let mut out = Vec::with_capacity(HDR + datagram.len() + TAG);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.boot.to_le_bytes());
        out.extend_from_slice(&self.counter.to_le_bytes());
        let mut body = datagram.to_vec();
        let tag = self.my_key.encrypt_in_place_detached(Nonce::from_slice(&nonce(self.counter)), &out[..HDR], &mut body).expect("seal");
        out.extend_from_slice(&body);
        out.extend_from_slice(&tag);
        out
    }

    /// The datagram inside, if it is genuine, fresh and not a replay.
    pub fn open(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let r = self.open_inner(data);
        if r.is_none() {
            self.dropped += 1;
        }
        r
    }

    fn open_inner(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        if data.len() < HDR + TAG || &data[..4] != MAGIC {
            return None;
        }
        let id = u64::from_le_bytes(data[4..12].try_into().ok()?);
        let boot = u64::from_le_bytes(data[12..20].try_into().ok()?);
        let counter = u64::from_le_bytes(data[20..28].try_into().ok()?);
        if id == self.id {
            return None;
        }
        let i = match self.peers.iter().position(|p| p.id == id) {
            Some(i) => i,
            None => {
                self.peers.push(PeerWindow { id, boot, cipher: subkey(&self.key, id, boot), top: 0, seen: 0, retired: Vec::new() });
                self.peers.len() - 1
            }
        };
        // A packet of a boot the peer has moved on from is a replay.
        if self.peers[i].retired.contains(&boot) {
            return None;
        }
        let new_boot = boot != self.peers[i].boot;
        let cipher = if new_boot { subkey(&self.key, id, boot) } else { self.peers[i].cipher.clone() };
        let p = &self.peers[i];
        if !new_boot && (counter + 64 <= p.top || (counter <= p.top && p.seen & (1 << (p.top - counter)) != 0)) {
            return None;
        }
        let tag_at = data.len() - TAG;
        let mut body = data[HDR..tag_at].to_vec();
        cipher.decrypt_in_place_detached(Nonce::from_slice(&nonce(counter)), &data[..HDR], &mut body, Tag::from_slice(&data[tag_at..])).ok()?;
        // Genuine: now move the window (a new boot only once a packet of it authenticated).
        let p = &mut self.peers[i];
        if new_boot {
            let old = p.boot;
            p.retired.push(old);
            if p.retired.len() > RETIRED {
                p.retired.remove(0);
            }
            p.boot = boot;
            p.cipher = cipher;
            p.top = 0;
            p.seen = 0;
        }
        if counter > p.top {
            let shift = counter - p.top;
            p.seen = if shift >= 64 { 0 } else { p.seen << shift };
            p.seen |= 1;
            p.top = counter;
        } else {
            p.seen |= 1 << (p.top - counter);
        }
        Some(body)
    }
}
