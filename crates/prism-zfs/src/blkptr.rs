//! Block pointers (`blkptr_t`, 128 bytes): where a block is, how it is stored and what its
//! checksum must be; and reading the block a pointer names.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::{DATA_START, Disks, Error, Result, SECTOR, fletcher, le64, lz4};

pub const SIZE: usize = 128;

pub const COMPRESS_OFF: u8 = 2;
pub const COMPRESS_EMPTY: u8 = 4;
pub const COMPRESS_LZ4: u8 = 15;
pub const CHECKSUM_OFF: u8 = 2;
pub const CHECKSUM_FLETCHER4: u8 = 7;
pub const CHECKSUM_SHA256: u8 = 8;

/// One copy of a block: the top-level vdev it is on, and its byte offset in that vdev's
/// allocatable space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dva {
    pub vdev: u64,
    pub offset: u64,
    /// Bytes allocated for this copy (the stored size rounded up to the vdev's sector).
    pub asize: u64,
    pub gang: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// Nothing was ever written here: the block reads as zeros.
    Hole,
    /// The block's bytes are in the pointer itself (`embedded_data`).
    Embedded(Vec<u8>),
    /// The block is on disk: its copies (up to three).
    Stored(Vec<Dva>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlkPtr {
    pub kind: Kind,
    /// Logical (decompressed) and physical (stored) bytes.
    pub lsize: usize,
    pub psize: usize,
    pub compression: u8,
    pub checksum_kind: u8,
    /// The DMU object type the block belongs to, and its level in the object's tree
    /// (0: data, higher: block pointers).
    pub object_type: u8,
    pub level: u8,
    /// The transaction group the block was born in.
    pub birth: u64,
    /// For an indirect block, how many non-hole blocks are below it.
    pub fill: u64,
    pub checksum: [u64; 4],
    /// The block is in the dedup table (its space is not freed by its pointer alone).
    pub dedup: bool,
}

/// A gang header: three block pointers, padding, and a checksum tail.
const GANG_HEADER: usize = 512;
/// How deep gang headers are followed (OpenZFS's pieces halve at least: a 16 MiB block
/// is in single sectors long before this).
const GANG_DEPTH: u32 = 16;
const GANG_MAGIC: u64 = 0x0210_DA7A_B10C_7A11;

impl BlkPtr {
    pub fn parse(b: &[u8]) -> Result<BlkPtr> {
        if b.len() < SIZE {
            return Err(Error::Corrupt("block pointer: short"));
        }
        let w = |i: usize| le64(b, i * 8);
        let prop = w(6);
        // A hole carries no byte-order mark (OpenZFS sets only its size, type, level and
        // birth); anything stored or embedded does.
        let hole = b[..16].iter().all(|&x| x == 0) && prop >> 39 & 1 == 0;
        if prop >> 63 == 0 && !hole {
            return Err(Error::Unsupported("a big-endian pool".into()));
        }
        let (compression, object_type, level) = ((prop >> 32 & 0x7F) as u8, (prop >> 48 & 0xFF) as u8, (prop >> 56 & 0x1F) as u8);
        let (birth, fill, checksum) = (w(10), w(11), [w(12), w(13), w(14), w(15)]);
        if prop >> 39 & 1 != 0 {
            // Embedded: the payload is every word but the properties (6) and the birth (10).
            let (lsize, psize) = ((prop & 0x1FF_FFFF) as usize + 1, (prop >> 25 & 0x7F) as usize + 1);
            let mut payload = Vec::with_capacity(112);
            for i in (0..16).filter(|i| *i != 6 && *i != 10) {
                payload.extend_from_slice(&b[i * 8..i * 8 + 8]);
            }
            if psize > payload.len() {
                return Err(Error::Corrupt("block pointer: embedded payload too long"));
            }
            payload.truncate(psize);
            // For an embedded pointer `checksum_kind` holds what kind of payload it is
            // (0: data); there is no checksum.
            let parsed = BlkPtr { kind: Kind::Embedded(payload), lsize, psize, compression, checksum_kind: (prop >> 40 & 0xFF) as u8, object_type, level, birth, fill: 1, checksum, dedup: false };
            // A pointer we cannot write back bit for bit must not be rewritten by us.
            if parsed.encode().ok().as_ref().map(|e| &e[..]) != Some(&b[..SIZE]) {
                return Err(Error::Unsupported("an embedded block pointer of an unknown form".into()));
            }
            return Ok(parsed);
        }
        if prop >> 61 & 1 != 0 {
            return Err(Error::Unsupported("an encrypted block".into()));
        }
        let mut dvas = Vec::new();
        for i in 0..3 {
            let (a, o) = (w(i * 2), w(i * 2 + 1));
            if a == 0 && o == 0 {
                continue;
            }
            dvas.push(Dva { vdev: a >> 32, offset: (o & !(1 << 63)) * SECTOR, asize: (a & 0xFF_FFFF) * SECTOR, gang: o >> 63 != 0 });
        }
        let (lsize, psize) = (((prop & 0xFFFF) as usize + 1) * SECTOR as usize, ((prop >> 16 & 0xFFFF) as usize + 1) * SECTOR as usize);
        let kind = if dvas.is_empty() { Kind::Hole } else { Kind::Stored(dvas) };
        Ok(BlkPtr { kind, lsize, psize, compression, checksum_kind: (prop >> 40 & 0xFF) as u8, object_type, level, birth, fill, checksum, dedup: prop >> 62 & 1 != 0 })
    }

    /// A hole of `lsize` logical bytes born in `birth` (0: never written), as an indirect
    /// block or a dnode holds where nothing is stored.
    pub fn hole(lsize: usize, object_type: u8, level: u8, birth: u64) -> BlkPtr {
        BlkPtr { kind: Kind::Hole, lsize, psize: SECTOR as usize, compression: COMPRESS_OFF, checksum_kind: CHECKSUM_OFF, object_type, level, birth, fill: 0, checksum: [0; 4], dedup: false }
    }

    /// The pointer's 128 bytes.
    pub fn encode(&self) -> Result<[u8; SIZE]> {
        let mut b = [0u8; SIZE];
        let put = |b: &mut [u8; SIZE], i: usize, v: u64| b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        let sectors = |bytes: usize| -> Result<u64> {
            if bytes == 0 || bytes % SECTOR as usize != 0 || bytes > 0x1_0000 * SECTOR as usize {
                return Err(Error::Corrupt("block pointer: a size that is not whole sectors"));
            }
            Ok(bytes as u64 / SECTOR - 1)
        };
        let common = (self.object_type as u64) << 48 | (self.level as u64 & 0x1F) << 56 | 1 << 63;
        match &self.kind {
            Kind::Embedded(payload) => {
                if payload.len() > 112 || self.psize != payload.len() || self.lsize == 0 || self.lsize > 1 << 25 {
                    return Err(Error::Corrupt("block pointer: an impossible embedded payload"));
                }
                // The payload fills every word but the properties (6) and the birth (10).
                let mut padded = [0u8; 112];
                padded[..payload.len()].copy_from_slice(payload);
                for (n, i) in (0..16).filter(|i| *i != 6 && *i != 10).enumerate() {
                    b[i * 8..i * 8 + 8].copy_from_slice(&padded[n * 8..n * 8 + 8]);
                }
                put(&mut b, 6, (self.lsize as u64 - 1) | (self.psize as u64 - 1) << 25 | (self.compression as u64 & 0x7F) << 32 | 1 << 39 | (self.checksum_kind as u64) << 40 | common);
                put(&mut b, 10, self.birth);
            }
            Kind::Hole => {
                if self.birth == 0 {
                    return Ok(b); // never written: all zeros
                }
                // As OpenZFS writes a hole: size, type and level only.
                put(&mut b, 6, sectors(self.lsize)? | (self.object_type as u64) << 48 | (self.level as u64 & 0x1F) << 56);
                put(&mut b, 10, self.birth);
            }
            Kind::Stored(dvas) => {
                if dvas.is_empty() || dvas.len() > 3 {
                    return Err(Error::Corrupt("block pointer: one to three copies"));
                }
                for (i, d) in dvas.iter().enumerate() {
                    if d.asize == 0 || d.asize % SECTOR != 0 || d.asize / SECTOR > 0xFF_FFFF || d.offset % SECTOR != 0 || d.vdev > 0xFF_FFFF {
                        return Err(Error::Corrupt("block pointer: an impossible copy"));
                    }
                    put(&mut b, i * 2, d.vdev << 32 | d.asize / SECTOR);
                    put(&mut b, i * 2 + 1, d.offset / SECTOR | (d.gang as u64) << 63);
                }
                put(&mut b, 6, sectors(self.lsize)? | sectors(self.psize)? << 16 | (self.compression as u64 & 0x7F) << 32 | (self.checksum_kind as u64) << 40 | (self.dedup as u64) << 62 | common);
                put(&mut b, 10, self.birth);
                put(&mut b, 11, self.fill);
                for (i, c) in self.checksum.iter().enumerate() {
                    put(&mut b, 12 + i, *c);
                }
            }
        }
        Ok(b)
    }

    /// Whether the block is metadata: anything but the contents of files and volumes.
    pub fn is_metadata(&self) -> bool {
        let data = if self.object_type & 0x80 != 0 { self.object_type & 0x40 == 0 } else { matches!(self.object_type, 9 | 19 | 23 | 25 | 26) };
        self.level > 0 || !data
    }

    /// The block's size as space accounting counts "uncompressed": the logical size of
    /// data, but the stored size of metadata (so that compression ratios are the data's).
    pub fn accounted_logical(&self) -> u64 {
        if self.is_metadata() { self.psize as u64 } else { self.lsize as u64 }
    }

    /// The bytes this pointer's copies occupy on disk, all copies together.
    pub fn asize(&self) -> u64 {
        match &self.kind {
            Kind::Stored(dvas) => dvas.iter().map(|d| d.asize).sum(),
            _ => 0,
        }
    }

    pub fn is_hole(&self) -> bool {
        self.kind == Kind::Hole
    }

    fn inflate(&self, physical: &[u8]) -> Result<Vec<u8>> {
        match self.compression {
            COMPRESS_OFF => Ok(physical[..self.lsize.min(physical.len())].to_vec()),
            COMPRESS_EMPTY => Ok(vec![0; self.lsize]),
            COMPRESS_LZ4 => lz4::decompress(physical, self.lsize),
            other => Err(Error::Unsupported(format!("compression {other} (only lz4 and none are read)"))),
        }
    }

    /// The stored bytes of a copy that is a gang block: where no run of free space was long
    /// enough for the block, it was stored as up to three pieces (each possibly a gang
    /// block again), and the copy's address is that of a 512-byte header holding the
    /// pieces' pointers. The header carries its own checksum (SHA-256, as labels do); the
    /// pieces theirs.
    fn gang(&self, disks: &mut dyn Disks, dva: &Dva, depth: u32) -> Result<Vec<u8>> {
        // A piece is smaller than what it is a piece of, so the nesting ends by itself on
        // any pool OpenZFS wrote; a header that names itself, or a chain of them, does not.
        if depth >= GANG_DEPTH {
            return Err(Error::Corrupt("gang blocks nested too deep"));
        }
        let mut header = vec![0u8; GANG_HEADER];
        disks.read(dva.vdev, DATA_START + dva.offset, &mut header)?;
        // The last 40 bytes: a magic number and the checksum, which was computed with the
        // place of the block's first copy and its birth standing where it is stored (every
        // copy of the header is the same bytes).
        let tail = GANG_HEADER - 40;
        if le64(&header, tail) != GANG_MAGIC {
            return Err(Error::Corrupt("a gang header without its mark"));
        }
        let stored = [le64(&header, tail + 8), le64(&header, tail + 16), le64(&header, tail + 24), le64(&header, tail + 32)];
        let mut verified = header.clone();
        let Kind::Stored(copies) = &self.kind else { return Err(Error::Corrupt("a gang block without an address")) };
        for (i, word) in [copies[0].vdev, copies[0].offset, self.birth, 0].into_iter().enumerate() {
            verified[tail + 8 + i * 8..tail + 16 + i * 8].copy_from_slice(&word.to_le_bytes());
        }
        if crate::sha256_words(&verified) != stored {
            return Err(Error::Corrupt("a gang header fails its checksum"));
        }
        let mut physical = Vec::with_capacity(self.psize);
        for i in 0..3 {
            let piece = BlkPtr::parse(&header[i * SIZE..(i + 1) * SIZE])?;
            if !piece.is_hole() {
                if piece.lsize > self.psize.saturating_sub(physical.len()) {
                    return Err(Error::Corrupt("a gang block's pieces do not add up to the block"));
                }
                physical.extend_from_slice(&piece.read_within(disks, depth + 1)?);
            }
        }
        if physical.len() != self.psize {
            return Err(Error::Corrupt("a gang block's pieces do not add up to the block"));
        }
        Ok(physical)
    }

    /// The block's logical bytes (`lsize` of them): read from the first copy that passes
    /// its checksum, decompressed. A hole is zeros.
    pub fn read(&self, disks: &mut dyn Disks) -> Result<Vec<u8>> {
        self.read_within(disks, 0)
    }

    /// `read`, as a piece `depth` gang headers down.
    fn read_within(&self, disks: &mut dyn Disks, depth: u32) -> Result<Vec<u8>> {
        match &self.kind {
            Kind::Hole => Ok(vec![0; self.lsize]),
            Kind::Embedded(payload) => self.inflate(payload),
            Kind::Stored(dvas) => {
                let mut last = Error::Corrupt("block pointer: no copies");
                for dva in dvas {
                    let mut physical = vec![0u8; self.psize];
                    let got = if dva.gang { self.gang(disks, dva, depth).map(|pieces| physical = pieces) } else { disks.read(dva.vdev, DATA_START + dva.offset, &mut physical) };
                    if let Err(e) = got {
                        last = e;
                        continue;
                    }
                    match self.checksum_kind {
                        CHECKSUM_FLETCHER4 => {
                            if fletcher::fletcher4(&physical) != self.checksum {
                                last = Error::Corrupt("a block fails its checksum");
                                continue;
                            }
                        }
                        CHECKSUM_SHA256 => {
                            if crate::sha256_words(&physical) != self.checksum {
                                last = Error::Corrupt("a block fails its checksum");
                                continue;
                            }
                        }
                        CHECKSUM_OFF => {}
                        other => {
                            last = Error::Unsupported(format!("checksum {other} (only fletcher4 and sha256 are verified)"));
                            continue;
                        }
                    }
                    return self.inflate(&physical);
                }
                Err(last)
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A pointer to `psize` stored bytes at `offset` of vdev 0, as ZFS would write it.
    pub fn stored(offset: u64, lsize: usize, physical: &[u8], compression: u8, object_type: u8, level: u8) -> [u8; SIZE] {
        let mut b = [0u8; SIZE];
        let put = |b: &mut [u8; SIZE], i: usize, v: u64| b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        put(&mut b, 0, (physical.len() as u64) / SECTOR);
        put(&mut b, 1, offset / SECTOR);
        let prop = (lsize as u64 / SECTOR - 1) | (physical.len() as u64 / SECTOR - 1) << 16 | (compression as u64) << 32 | (CHECKSUM_FLETCHER4 as u64) << 40 | (object_type as u64) << 48 | (level as u64) << 56 | 1 << 63;
        put(&mut b, 6, prop);
        put(&mut b, 10, 7);
        put(&mut b, 11, 1);
        for (i, c) in fletcher::fletcher4(physical).iter().enumerate() {
            put(&mut b, 12 + i, *c);
        }
        b
    }

    pub struct Mem(pub Vec<u8>);

    impl Disks for Mem {
        fn read(&mut self, vdev: u64, offset: u64, buf: &mut [u8]) -> Result<()> {
            if vdev != 0 {
                return Err(Error::Io("no such vdev".into()));
            }
            let src = self.0.get(offset as usize..offset as usize + buf.len()).ok_or(Error::Io("beyond the disk".into()))?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn stored_block_is_read_and_verified() {
        let mut disk = Mem(vec![0u8; DATA_START as usize + 8192]);
        let data: Vec<u8> = (0..1024u32).map(|i| (i * 7) as u8).collect();
        disk.0[DATA_START as usize + 4096..DATA_START as usize + 5120].copy_from_slice(&data);
        let raw = stored(4096, 1024, &data, COMPRESS_OFF, 19, 0);
        let bp = BlkPtr::parse(&raw).unwrap();
        assert_eq!((bp.lsize, bp.psize, bp.object_type, bp.level, bp.birth), (1024, 1024, 19, 0, 7));
        assert_eq!(bp.read(&mut disk).unwrap(), data);
        // A flipped bit on disk is caught.
        disk.0[DATA_START as usize + 4100] ^= 1;
        assert_eq!(bp.read(&mut disk), Err(Error::Corrupt("a block fails its checksum")));
    }

    #[test]
    fn holes_and_embedded() {
        let hole = [0u8; SIZE];
        let mut raw = hole;
        raw[6 * 8..7 * 8].copy_from_slice(&(3u64 | 1 << 63).to_le_bytes());
        let bp = BlkPtr::parse(&raw).unwrap();
        assert!(bp.is_hole());
        assert_eq!(bp.read(&mut Mem(Vec::new())).unwrap(), vec![0u8; 2048]);
        // Embedded: 5 logical bytes stored as 5, uncompressed, in the first payload word.
        let mut raw = [0u8; SIZE];
        raw[0..5].copy_from_slice(b"hello");
        let prop = 4u64 | 4 << 25 | (COMPRESS_OFF as u64) << 32 | 1 << 39 | 1 << 63;
        raw[6 * 8..7 * 8].copy_from_slice(&prop.to_le_bytes());
        let bp = BlkPtr::parse(&raw).unwrap();
        assert_eq!(bp.read(&mut Mem(Vec::new())).unwrap(), b"hello");
    }

    #[test]
    fn encode_is_parse_backwards() {
        let data = [9u8; 4096];
        // The test helper builds pointers by hand: the encoder must agree with it.
        let raw = stored(1 << 20, 131072, &data, COMPRESS_LZ4, 19, 0);
        let bp = BlkPtr::parse(&raw).unwrap();
        assert_eq!(bp.encode().unwrap(), raw);
        // Three copies, sha256, an indirect level, a fill count.
        let copies = vec![Dva { vdev: 0, offset: 0x1000, asize: 0x2000, gang: false }, Dva { vdev: 1, offset: 0x40_0000_0000, asize: 0x2000, gang: false }, Dva { vdev: 1, offset: 0x7000, asize: 0x2000, gang: false }];
        let bp = BlkPtr { kind: Kind::Stored(copies), lsize: 131072, psize: 0x1E00, compression: COMPRESS_LZ4, checksum_kind: CHECKSUM_SHA256, object_type: 10, level: 2, birth: 123456, fill: 77, checksum: [1, 2, 3, u64::MAX], dedup: false };
        assert_eq!(BlkPtr::parse(&bp.encode().unwrap()).unwrap(), bp);
        assert_eq!(bp.asize(), 0x6000);
        // Holes: one never written is zeros; one with a birth keeps its size, type and level.
        assert_eq!(BlkPtr::hole(131072, 19, 0, 0).encode().unwrap(), [0u8; SIZE]);
        let hole = BlkPtr::hole(131072, 19, 1, 55);
        let back = BlkPtr::parse(&hole.encode().unwrap()).unwrap();
        assert!(back.is_hole());
        assert_eq!((back.lsize, back.object_type, back.level, back.birth), (131072, 19, 1, 55));
        // Sizes that are not whole sectors are refused, not rounded.
        let odd = BlkPtr { psize: 1000, ..bp };
        assert!(odd.encode().is_err());
    }

    #[test]
    fn refuses_what_it_does_not_read() {
        let data = [1u8; 512];
        let raw = stored(0, 512, &data, 16, 19, 0); // zstd
        let mut disk = Mem(vec![1u8; DATA_START as usize + 512]);
        assert!(matches!(BlkPtr::parse(&raw).unwrap().read(&mut disk), Err(Error::Unsupported(_))));
    }
}
