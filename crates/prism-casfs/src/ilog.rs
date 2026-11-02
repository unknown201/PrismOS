//! The intent log: the operations accepted since the last commit, written to a ring of
//! blocks on the metadata device when a durability point cannot wait for a full commit
//! (proposal Section 6). On mount, the operations logged against the mounted generation
//! are replayed and committed.
//!
//! ```text
//! block: magic u32 "ILOG", base generation u64, index u32, bytes used u32, crc32c u32,
//!        then up to BLOCK - 24 bytes of the operation stream
//! stream: records of (length u32, operation bytes)
//! ```

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::codec::{Dec, Enc, crc32c, get_u32, get_u64, put_u32, put_u64};
use crate::crypt::PoolKey;
use crate::dev::BlockDev;
use crate::{BLOCK, Error, Result};

const MAGIC: u32 = 0x474f_4c49; // "ILOG"
const HDR: usize = 24;
const PAYLOAD: usize = BLOCK - HDR;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Create { id: u64, owner: u32, tags: Vec<String>, chunk_avg: u32 },
    Write { node: u64, off: u64, data: Vec<u8> },
    Truncate { node: u64, size: u64 },
    Tag { node: u64, tag: String },
    Untag { node: u64, tag: String },
    SetAttr { node: u64, key: String, value: Vec<u8> },
    DelAttr { node: u64, key: String },
    AliasSet { node: u64, path: String, replace: bool },
    AliasDel { path: String },
    AliasMove { from: String, to: String, replace: bool },
    Mkdir { path: String },
    Rmdir { path: String },
    Delete { node: u64 },
    Restore { node: u64, seq: u64 },
    Time { now: u64 },
}

fn s(e: Enc, v: &str) -> Enc {
    e.bytes(v.as_bytes())
}

fn ds(d: &mut Dec) -> Result<String> {
    String::from_utf8(d.bytes()?.to_vec()).map_err(|_| Error::Corrupt("intent log string"))
}

impl Op {
    pub fn encode(&self) -> Vec<u8> {
        let e = Enc::new();
        match self {
            Op::Create { id, owner, tags, chunk_avg } => {
                let mut e = e.u8(1).u64(*id).u32(*owner).u32(*chunk_avg).u32(tags.len() as u32);
                for t in tags {
                    e = s(e, t);
                }
                e
            }
            Op::Write { node, off, data } => e.u8(2).u64(*node).u64(*off).bytes(data),
            Op::Truncate { node, size } => e.u8(3).u64(*node).u64(*size),
            Op::Tag { node, tag } => s(e.u8(4).u64(*node), tag),
            Op::Untag { node, tag } => s(e.u8(5).u64(*node), tag),
            Op::SetAttr { node, key, value } => s(e.u8(6).u64(*node), key).bytes(value),
            Op::DelAttr { node, key } => s(e.u8(7).u64(*node), key),
            Op::AliasSet { node, path, replace } => s(e.u8(8).u64(*node), path).u8(*replace as u8),
            Op::AliasDel { path } => s(e.u8(9), path),
            Op::AliasMove { from, to, replace } => s(s(e.u8(10), from), to).u8(*replace as u8),
            Op::Mkdir { path } => s(e.u8(11), path),
            Op::Rmdir { path } => s(e.u8(12), path),
            Op::Delete { node } => e.u8(13).u64(*node),
            Op::Restore { node, seq } => e.u8(14).u64(*node).u64(*seq),
            Op::Time { now } => e.u8(15).u64(*now),
        }
        .done()
    }

    pub fn decode(b: &[u8]) -> Result<Op> {
        let mut d = Dec::new(b);
        let op = match d.u8()? {
            1 => {
                let (id, owner, chunk_avg, n) = (d.u64()?, d.u32()?, d.u32()?, d.u32()?);
                let mut tags = Vec::new();
                for _ in 0..n {
                    tags.push(ds(&mut d)?);
                }
                Op::Create { id, owner, tags, chunk_avg }
            }
            2 => Op::Write { node: d.u64()?, off: d.u64()?, data: d.bytes()?.to_vec() },
            3 => Op::Truncate { node: d.u64()?, size: d.u64()? },
            4 => Op::Tag { node: d.u64()?, tag: ds(&mut d)? },
            5 => Op::Untag { node: d.u64()?, tag: ds(&mut d)? },
            6 => Op::SetAttr { node: d.u64()?, key: ds(&mut d)?, value: d.bytes()?.to_vec() },
            7 => Op::DelAttr { node: d.u64()?, key: ds(&mut d)? },
            8 => Op::AliasSet { node: d.u64()?, path: ds(&mut d)?, replace: d.u8()? != 0 },
            9 => Op::AliasDel { path: ds(&mut d)? },
            10 => Op::AliasMove { from: ds(&mut d)?, to: ds(&mut d)?, replace: d.u8()? != 0 },
            11 => Op::Mkdir { path: ds(&mut d)? },
            12 => Op::Rmdir { path: ds(&mut d)? },
            13 => Op::Delete { node: d.u64()? },
            14 => Op::Restore { node: d.u64()?, seq: d.u64()? },
            15 => Op::Time { now: d.u64()? },
            _ => return Err(Error::Corrupt("intent log op")),
        };
        if !d.done() {
            return Err(Error::Corrupt("intent log op length"));
        }
        Ok(op)
    }
}

pub struct IntentLog {
    pub first: u64,
    pub blocks: u64,
    /// The committed generation the logged operations apply to.
    pub base: u64,
    /// The encoded operations since the last commit.
    stream: Vec<u8>,
    /// Stream bytes already on the device.
    durable: usize,
    /// More was recorded than the log can hold: the stream is dropped and the next
    /// durability point must be a commit.
    overflow: bool,
}

impl IntentLog {
    pub fn new(first: u64, blocks: u64, base: u64) -> IntentLog {
        IntentLog { first, blocks, base, stream: Vec::new(), durable: 0, overflow: false }
    }

    pub fn capacity(&self) -> usize {
        self.blocks as usize * PAYLOAD
    }

    pub fn pending(&self) -> usize {
        self.stream.len()
    }

    pub fn record(&mut self, op: &Op) {
        if self.overflow {
            return;
        }
        let b = op.encode();
        if self.stream.len() + 4 + b.len() > self.capacity() {
            self.overflow = true;
            self.stream = Vec::new();
            return;
        }
        self.stream.extend_from_slice(&(b.len() as u32).to_le_bytes());
        self.stream.extend_from_slice(&b);
    }

    /// Whether everything recorded so far fits on the device.
    pub fn fits(&self) -> bool {
        !self.overflow
    }

    /// Writes what is not yet on the device (rewriting the last partial block).
    /// With a pool key the payload of every block is encrypted (the crc covers what is
    /// written).
    pub fn persist(&mut self, dev: &mut dyn BlockDev, key: Option<&PoolKey>) -> Result<()> {
        if self.durable == self.stream.len() {
            return Ok(());
        }
        if !self.fits() {
            return Err(Error::NoSpace);
        }
        let from = self.durable / PAYLOAD;
        let to = self.stream.len().div_ceil(PAYLOAD);
        let mut buf = vec![0u8; (to - from) * BLOCK];
        for i in from..to {
            let b = &mut buf[(i - from) * BLOCK..(i - from + 1) * BLOCK];
            let part = &self.stream[i * PAYLOAD..self.stream.len().min((i + 1) * PAYLOAD)];
            put_u32(b, 0, MAGIC);
            put_u64(b, 4, self.base);
            put_u32(b, 12, i as u32);
            put_u32(b, 16, part.len() as u32);
            b[HDR..HDR + part.len()].copy_from_slice(part);
            if let Some(k) = key {
                k.log_stream(self.base, i as u32, &mut b[HDR..HDR + part.len()]);
            }
            let crc = crc32c(&b[HDR..HDR + part.len()]) ^ crc32c(&b[..20]);
            put_u32(b, 20, crc);
        }
        dev.write(self.first + from as u64, &buf)?;
        dev.flush()?;
        self.durable = self.stream.len();
        Ok(())
    }

    /// After a commit: the log now applies to `base` and is empty.
    pub fn reset(&mut self, base: u64) {
        self.base = base;
        self.stream.clear();
        self.overflow = false;
        self.durable = 0;
    }

    /// The operations logged against `base`, up to the first torn or foreign block or
    /// record.
    pub fn read(dev: &mut dyn BlockDev, first: u64, blocks: u64, base: u64, key: Option<&PoolKey>) -> Result<Vec<Op>> {
        let mut stream = Vec::new();
        let mut b = vec![0u8; BLOCK];
        for i in 0..blocks {
            dev.read(first + i, &mut b)?;
            let used = get_u32(&b, 16) as usize;
            if get_u32(&b, 0) != MAGIC || get_u64(&b, 4) != base || get_u32(&b, 12) as u64 != i || used > PAYLOAD {
                break;
            }
            if get_u32(&b, 20) != crc32c(&b[HDR..HDR + used]) ^ crc32c(&b[..20]) {
                break;
            }
            if let Some(k) = key {
                k.log_stream(base, i as u32, &mut b[HDR..HDR + used]);
            }
            stream.extend_from_slice(&b[HDR..HDR + used]);
            if used < PAYLOAD {
                break;
            }
        }
        let mut ops = Vec::new();
        let mut at = 0;
        while at + 4 <= stream.len() {
            let n = get_u32(&stream, at) as usize;
            if at + 4 + n > stream.len() {
                break;
            }
            match Op::decode(&stream[at + 4..at + 4 + n]) {
                Ok(op) => ops.push(op),
                Err(_) => break,
            }
            at += 4 + n;
        }
        Ok(ops)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::MemDev;
    use alloc::string::ToString;

    #[test]
    fn persist_and_read_back() {
        let mut dev = MemDev::new(64);
        let mut log = IntentLog::new(2, 16, 7);
        let ops = vec![
            Op::Create { id: 5, owner: 1, tags: vec!["a".to_string(), "b:c".to_string()], chunk_avg: 0 },
            Op::Write { node: 5, off: 0, data: vec![9; 10_000] },
            Op::AliasSet { node: 5, path: "/x/y".to_string(), replace: true },
        ];
        log.record(&ops[0]);
        log.persist(&mut dev, None).unwrap();
        log.record(&ops[1]);
        log.record(&ops[2]);
        log.persist(&mut dev, None).unwrap();
        assert_eq!(IntentLog::read(&mut dev, 2, 16, 7, None).unwrap(), ops);
        assert!(IntentLog::read(&mut dev, 2, 16, 8, None).unwrap().is_empty(), "another generation's log");
        // A new, shorter log for the next generation hides the old blocks.
        log.reset(8);
        log.record(&ops[0]);
        log.persist(&mut dev, None).unwrap();
        assert_eq!(IntentLog::read(&mut dev, 2, 16, 8, None).unwrap(), ops[..1]);
    }
}
