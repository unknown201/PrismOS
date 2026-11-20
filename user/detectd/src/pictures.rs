//! Pictures left for another program of the same owner (`detect::PICTURE_PUT`,
//! `PICTURE_GET`): the latest picture per (owner, name). The owner is always the caller's
//! badge's principal (detectd decides it, never the request). Bounded per owner and in all
//! (pictures and bytes), and a picture nobody has put again for PICTURE_MAX_AGE_MS goes:
//! the owner's programs ended, or stopped leaving pictures. No hardware here: a host test
//! (tools/xtask/tests/detect_pictures.rs) includes this file.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::detect::{PICTURE_BYTES_PER_OWNER, PICTURE_BYTES_TOTAL, PICTURE_MAX_AGE_MS, PICTURES_PER_OWNER, PICTURES_TOTAL};

pub struct Picture {
    pub owner: u32,
    pub name: String,
    pub sequence: u64,
    pub width: u32,
    pub height: u32,
    pub at_ms: u64,
    pub bytes: Vec<u8>,
}

#[derive(Default)]
pub struct Pictures {
    kept: Vec<Picture>,
}

/// What a GET found: the latest sequence (0: none), whether it is newer than the caller's
/// and fits (then `bytes` is it), its size and age.
pub struct Got<'a> {
    pub sequence: u64,
    pub bytes: Option<&'a [u8]>,
    pub width: u32,
    pub height: u32,
    pub age_ms: u64,
}

impl Pictures {
    /// Pictures not put again for PICTURE_MAX_AGE_MS go.
    pub fn expire(&mut self, now_ms: u64) {
        self.kept.retain(|p| now_ms.saturating_sub(p.at_ms) <= PICTURE_MAX_AGE_MS);
    }

    #[allow(dead_code)] // the host test's
    pub fn len(&self) -> usize {
        self.kept.len()
    }

    fn bytes_of(&self, owner: Option<u32>, except: Option<usize>) -> usize {
        self.kept.iter().enumerate().filter(|(i, p)| owner.is_none_or(|o| p.owner == o) && Some(*i) != except).map(|(_, p)| p.bytes.len()).sum()
    }

    /// The latest picture under `name` for `owner`, replacing the one before. `bytes` is
    /// width * height * 3 / 2 (checked by the caller against its frame).
    pub fn put(&mut self, owner: u32, name: &str, width: u32, height: u32, bytes: &[u8], now_ms: u64) -> Result<u64, &'static str> {
        self.expire(now_ms);
        let at = self.kept.iter().position(|p| p.owner == owner && p.name == name);
        if at.is_none() {
            if self.kept.iter().filter(|p| p.owner == owner).count() >= PICTURES_PER_OWNER {
                return Err("too many pictures for this owner");
            }
            if self.kept.len() >= PICTURES_TOTAL {
                return Err("too many pictures kept");
            }
        }
        if self.bytes_of(Some(owner), at) + bytes.len() > PICTURE_BYTES_PER_OWNER {
            return Err("too many picture bytes for this owner");
        }
        if self.bytes_of(None, at) + bytes.len() > PICTURE_BYTES_TOTAL {
            return Err("too many picture bytes kept");
        }
        let i = match at {
            Some(i) => i,
            None => {
                self.kept.push(Picture { owner, name: String::from(name), sequence: 0, width: 0, height: 0, at_ms: 0, bytes: Vec::new() });
                self.kept.len() - 1
            }
        };
        let p = &mut self.kept[i];
        p.bytes.clear();
        p.bytes.extend_from_slice(bytes);
        (p.sequence, p.width, p.height, p.at_ms) = (p.sequence + 1, width, height, now_ms);
        Ok(p.sequence)
    }

    /// `owner`'s latest picture under `name`, when newer than `has` and at most `capacity`
    /// bytes. Another owner's picture is never seen: it is as if there were none.
    pub fn get(&mut self, owner: u32, name: &str, has: u64, capacity: usize, now_ms: u64) -> Got<'_> {
        self.expire(now_ms);
        match self.kept.iter().find(|p| p.owner == owner && p.name == name) {
            None => Got { sequence: 0, bytes: None, width: 0, height: 0, age_ms: 0 },
            Some(p) => Got {
                sequence: p.sequence,
                bytes: (p.sequence != has && p.bytes.len() <= capacity).then_some(&p.bytes[..]),
                width: p.width,
                height: p.height,
                age_ms: now_ms.saturating_sub(p.at_ms),
            },
        }
    }
}
