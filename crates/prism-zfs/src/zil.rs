//! The intent log: what a dataset was asked to make durable (by fsync or a synchronous
//! write) between the last transaction group on disk and a crash. We never write one (a
//! commit is our fsync); we read one so that a pool that was not shut down cleanly can be
//! brought to the state its applications were promised, by replaying the records as
//! OpenZFS does at mount.
//!
//! A dataset's object set holds a header with a pointer to the first block of a chain.
//! Each block starts with a small header (`zil_chain_t`: the pointer to the next block,
//! how many bytes are used, and the block's own checksum, salted with the checksum words
//! of the pointer that names it); records follow. OpenZFS ends a chain by pointing at a
//! block that does not verify: after a clean unmount the header usually still names one
//! allocated block, under a fresh salt, so the chain is empty although the pointer is not
//! a hole.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::blkptr::{self, BlkPtr, Kind};
use crate::{DATA_START, Disks, Error, Result, fletcher, le64};

/// The checksum kind of log blocks with the header in front (`ZIO_CHECKSUM_ZILOG2`).
const CHECKSUM_ZILOG2: u8 = 9;
const CHAIN_HEADER: usize = 184;
const TAIL_MAGIC: u64 = 0x0210_da7a_b10c_7a11;
/// Bytes of the header in the object set (`zil_header_t`).
pub const HEADER_BYTES: usize = 192;

// Record kinds (the low bits of a record's first word) that replay knows.
pub const TX_CREATE: u64 = 1;
pub const TX_MKDIR: u64 = 2;
pub const TX_SYMLINK: u64 = 4;
pub const TX_REMOVE: u64 = 5;
pub const TX_RMDIR: u64 = 6;
pub const TX_LINK: u64 = 7;
pub const TX_RENAME: u64 = 8;
pub const TX_WRITE: u64 = 9;
pub const TX_TRUNCATE: u64 = 10;
pub const TX_SETATTR: u64 = 11;

/// A log block's contents if the block is what `bp` promises (None: the chain ends here).
fn block(disks: &mut dyn Disks, bp: &BlkPtr) -> Result<Option<Vec<u8>>> {
    let Kind::Stored(dvas) = &bp.kind else { return Ok(None) };
    if bp.checksum_kind != CHECKSUM_ZILOG2 {
        return Err(Error::Unsupported("an intent log in the old block format".into()));
    }
    let dva = dvas.first().ok_or(Error::Corrupt("intent log: a pointer without a copy"))?;
    if bp.psize < 4096 || dva.gang || bp.compression != blkptr::COMPRESS_OFF {
        return Err(Error::Unsupported("an intent log block that is tiny, ganged or compressed".into()));
    }
    let mut block = vec![0u8; bp.psize];
    disks.read(dva.vdev, DATA_START + dva.offset, &mut block)?;
    let used = le64(&block, 136) as usize;
    if le64(&block, 144) != TAIL_MAGIC || used < CHAIN_HEADER || used > block.len() {
        return Ok(None);
    }
    // The checksum covers the used part rounded up to 4K, with the checksum's own place
    // holding the pointer's words.
    let stored: [u64; 4] = core::array::from_fn(|i| le64(&block, 152 + i * 8));
    let mut salted = block.clone();
    for (i, w) in bp.checksum.iter().enumerate() {
        salted[152 + i * 8..160 + i * 8].copy_from_slice(&w.to_le_bytes());
    }
    let covered = used.next_multiple_of(4096).min(salted.len());
    Ok((fletcher::fletcher4(&salted[..covered]) == stored).then_some(block))
}

/// Whether the chain starting at `first` has no block at all (nothing to replay).
pub fn is_empty(disks: &mut dyn Disks, first: &BlkPtr) -> Result<bool> {
    if first.is_hole() {
        return Ok(true);
    }
    Ok(block(disks, first)?.is_none())
}

/// One record: what kind, the transaction group it was meant for, its place in the
/// log's order, and its contents after the common 32-byte header.
#[derive(Debug, Clone)]
pub struct Record {
    pub kind: u64,
    pub txg: u64,
    pub seq: u64,
    pub body: Vec<u8>,
}

impl Record {
    /// The `i`th 64-bit word of the body.
    pub fn word(&self, i: usize) -> Result<u64> {
        self.body.get(i * 8..i * 8 + 8).map(|b| le64(b, 0)).ok_or(Error::Corrupt("intent log: a record cut short"))
    }

    /// The NUL-terminated names that follow the first `words` words (as many as asked).
    pub fn names(&self, words: usize, count: usize) -> Result<Vec<String>> {
        let mut rest = self.body.get(words * 8..).ok_or(Error::Corrupt("intent log: a record cut short"))?;
        let mut out = Vec::new();
        for _ in 0..count {
            let end = rest.iter().position(|b| *b == 0).ok_or(Error::Corrupt("intent log: a name without an end"))?;
            out.push(String::from_utf8(rest[..end].to_vec()).map_err(|_| Error::Unsupported("a file name that is not UTF-8 in the intent log".into()))?);
            rest = &rest[end + 1..];
        }
        Ok(out)
    }

    pub fn name(&self) -> &'static str {
        match self.kind {
            TX_CREATE => "create",
            TX_MKDIR => "mkdir",
            TX_SYMLINK => "symlink",
            TX_REMOVE => "remove",
            TX_RMDIR => "rmdir",
            TX_LINK => "link",
            TX_RENAME => "rename",
            TX_WRITE => "write",
            TX_TRUNCATE => "truncate",
            TX_SETATTR => "setattr",
            _ => "(a kind replay does not know)",
        }
    }
}

/// A dataset's log, read.
#[derive(Debug, Clone, Default)]
pub struct Log {
    /// The chain's blocks, and the data blocks that write records point at: all of them
    /// are space the log holds.
    pub blocks: Vec<BlkPtr>,
    /// The records still to replay, in order.
    pub records: Vec<Record>,
}

/// Read the log whose header (`zil_header_t`, from the object set) is `header`. Records
/// meant for transaction groups up to `synced` are on disk already and left out, as are
/// those the header says were replayed.
pub fn read(disks: &mut dyn Disks, header: &[u8], synced: u64) -> Result<Log> {
    if header.len() < HEADER_BYTES {
        return Err(Error::Corrupt("intent log: short header"));
    }
    let (claim_txg, replayed) = (le64(header, 0), le64(header, 8));
    let mut log = Log::default();
    let mut bp = BlkPtr::parse(&header[16..])?;
    // Where the chain's blocks are: a block that points at itself, or back at an earlier
    // one, verifies like any other and would be read again without end (review 4, L1).
    let mut seen = alloc::collections::BTreeSet::new();
    while let Some(block) = block(disks, &bp)? {
        if let Kind::Stored(dvas) = &bp.kind
            && let Some(dva) = dvas.first()
            && !seen.insert((dva.vdev, dva.offset))
        {
            return Err(Error::Corrupt("intent log: a chain that comes back to one of its blocks"));
        }
        // A log that OpenZFS claimed at an import and did not finish replaying ends at
        // the marks it left; that state is not handled here.
        if claim_txg != 0 {
            return Err(Error::Unsupported("an intent log that an interrupted import already claimed".into()));
        }
        log.blocks.push(bp.clone());
        let used = le64(&block, 136) as usize;
        let mut at = CHAIN_HEADER;
        while at + 32 <= used {
            let (kind, len, txg, seq) = (le64(&block, at), le64(&block, at + 8) as usize, le64(&block, at + 16), le64(&block, at + 24));
            if len < 32 || len % 8 != 0 || at.checked_add(len).is_none_or(|end| end > used) {
                return Err(Error::Corrupt("intent log: a record of an impossible length"));
            }
            // The top bit marks a name to be matched without regard to case.
            if kind >> 63 != 0 {
                return Err(Error::Unsupported("a case-insensitive record in the intent log".into()));
            }
            let record = Record { kind, txg, seq, body: block[at + 32..at + len].to_vec() };
            if record.kind == TX_WRITE {
                let data = BlkPtr::parse(record.body.get(32..160).ok_or(Error::Corrupt("intent log: a write record cut short"))?)?;
                if !data.is_hole() {
                    log.blocks.push(data);
                }
            }
            if seq > replayed && txg > synced {
                log.records.push(record);
            }
            at += len;
        }
        bp = BlkPtr::parse(&block[8..136])?;
        if log.blocks.len() > 1 << 20 {
            return Err(Error::Corrupt("intent log: a chain without end"));
        }
    }
    Ok(log)
}

/// A line per record, for people.
pub fn describe(record: &Record) -> String {
    let w = |i: usize| record.word(i).unwrap_or(0);
    let names = |words: usize, count: usize| record.names(words, count).map(|n| n.join(" -> ")).unwrap_or_default();
    let what = match record.kind {
        TX_CREATE | TX_MKDIR | TX_SYMLINK => format!("in {} object {} mode {:o} uid {} gid {}: {}", w(0), w(1) & 0xFFFF_FFFF_FFFF, w(2), w(3), w(4), names(9, if record.kind == TX_SYMLINK { 2 } else { 1 })),
        TX_REMOVE | TX_RMDIR => format!("in {}: {}", w(0), names(1, 1)),
        TX_LINK => format!("in {} object {}: {}", w(0), w(1), names(2, 1)),
        TX_RENAME => format!("from {} to {}: {}", w(0), w(1), names(2, 2)),
        TX_WRITE => format!("object {} offset {} length {}", w(0), w(1), w(2)),
        TX_TRUNCATE => format!("object {} offset {} length {}", w(0), w(1), w(2)),
        TX_SETATTR => format!("object {} mask {:#x}", w(0), w(1)),
        other => format!("kind {other}"),
    };
    format!("seq {} txg {} {} {what}", record.seq, record.txg, record.name())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blkptr::Dva;

    struct OneBlock(Vec<u8>, usize);

    impl Disks for OneBlock {
        fn read(&mut self, _vdev: u64, _offset: u64, buf: &mut [u8]) -> Result<()> {
            self.1 += 1;
            buf.copy_from_slice(&self.0);
            Ok(())
        }
    }

    /// A log block whose pointer to the next block is the pointer to itself: it verifies,
    /// and the chain is refused at its second visit, not read 2^20 times (review 4, L1).
    #[test]
    fn a_chain_that_points_at_itself_is_refused() {
        let salt = [7u64, 8, 9, 10];
        let bp = BlkPtr {
            kind: Kind::Stored(vec![Dva { vdev: 0, offset: 0x10000, asize: 4096, gang: false }]),
            lsize: 4096,
            psize: 4096,
            compression: blkptr::COMPRESS_OFF,
            checksum_kind: CHECKSUM_ZILOG2,
            object_type: 0,
            level: 0,
            birth: 5,
            fill: 0,
            checksum: salt,
            dedup: false,
        };
        let mut block = vec![0u8; 4096];
        block[8..136].copy_from_slice(&bp.encode().unwrap());
        block[136..144].copy_from_slice(&(CHAIN_HEADER as u64).to_le_bytes());
        block[144..152].copy_from_slice(&TAIL_MAGIC.to_le_bytes());
        for (i, w) in salt.iter().enumerate() {
            block[152 + i * 8..160 + i * 8].copy_from_slice(&w.to_le_bytes());
        }
        let sum = fletcher::fletcher4(&block);
        for (i, w) in sum.iter().enumerate() {
            block[152 + i * 8..160 + i * 8].copy_from_slice(&w.to_le_bytes());
        }
        let mut header = vec![0u8; HEADER_BYTES];
        header[16..144].copy_from_slice(&bp.encode().unwrap());
        let mut disk = OneBlock(block, 0);
        let r = read(&mut disk, &header, 0);
        assert!(matches!(r, Err(Error::Corrupt(m)) if m.contains("comes back")), "{:?}", r.map(|l| l.blocks.len()));
        assert_eq!(disk.1, 2, "the block is read twice, then the chain is refused");
    }
}
