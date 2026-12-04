//! Fat ZAP objects, read by hash and written: lookup, insert, remove, and the conversion
//! of a micro ZAP that has outgrown its form.
//!
//! Block 0 is the header: counts, the salt of the name hash, and in its second half a
//! table of leaf block numbers indexed by the top bits of a name's hash. A leaf holds
//! the entries whose hashes start with its prefix, in 24-byte chunks: an entry chunk
//! (hash, sizes, where its name and value start) and array chunks carrying 21 bytes each.
//! Within a leaf a small hash table of chains finds an entry. A full leaf is split in
//! two by the next bit of the hash.
//!
//! The pointer table is used where it is (in the header block, or in blocks of its own
//! once OpenZFS moved it there); growing it is not built, and is reported as such. With
//! 16K blocks that limit lies beyond a hundred thousand entries in one folder.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::zap::hash;
use crate::{Error, Result, le64};

const BLOCK_HEADER: u64 = 1 << 63 | 1;
const BLOCK_LEAF: u64 = 1 << 63;
const HEADER_MAGIC: u64 = 0x2_F52A_B2AB;
const LEAF_MAGIC: u32 = 0x2AB1_EAF;
const CHUNK: usize = 24;
const CHUNK_ENTRY: u8 = 252;
const CHUNK_ARRAY: u8 = 251;
const CHUNK_FREE: u8 = 253;
const END: u16 = 0xFFFF;
const ARRAY_BYTES: usize = 21;
/// The block size OpenZFS gives a fat ZAP it converts a micro ZAP into.
pub const DEFAULT_BLOCK: usize = 1 << 14;

/// The blocks of a ZAP object, by number.
pub trait Blocks {
    fn get(&mut self, id: u64) -> Result<Vec<u8>>;
    fn put(&mut self, id: u64, data: &[u8]) -> Result<()>;
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// An entry as a leaf holds it: the name with its NUL, the value as raw integers of
/// `width` bytes (big-endian, as stored).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Raw {
    hash: u64,
    cd: u32,
    name: Vec<u8>,
    width: u8,
    value: Vec<u8>,
}

struct Leaf {
    b: Vec<u8>,
}

impl Leaf {
    fn new(size: usize, prefix: u64, prefix_len: u16) -> Leaf {
        let mut l = Leaf { b: vec![0u8; size] };
        put64(&mut l.b, 0, BLOCK_LEAF);
        put64(&mut l.b, 16, prefix);
        l.b[24..28].copy_from_slice(&LEAF_MAGIC.to_le_bytes());
        put16(&mut l.b, 32, prefix_len);
        let (buckets, chunks) = (l.buckets(), l.chunks());
        for i in 0..buckets {
            put16(&mut l.b, 48 + i * 2, END);
        }
        // Every chunk is free, chained in order.
        for i in 0..chunks {
            let at = l.chunk(i as u16);
            l.b[at] = CHUNK_FREE;
            put16(&mut l.b, at + 22, if i + 1 < chunks { i as u16 + 1 } else { END });
        }
        put16(&mut l.b, 28, chunks as u16);
        put16(&mut l.b, 34, 0);
        l
    }

    fn open(b: Vec<u8>) -> Result<Leaf> {
        if b.len() < 1024 || le64(&b, 0) != BLOCK_LEAF || u32::from_le_bytes(b[24..28].try_into().unwrap()) != LEAF_MAGIC {
            return Err(Error::Corrupt("zap: a leaf that is not one"));
        }
        Ok(Leaf { b })
    }

    fn buckets(&self) -> usize {
        self.b.len() >> 5
    }
    fn chunks(&self) -> usize {
        (self.b.len() - 48 - self.buckets() * 2) / CHUNK
    }
    fn chunk(&self, i: u16) -> usize {
        48 + self.buckets() * 2 + i as usize * CHUNK
    }
    fn prefix_len(&self) -> u32 {
        le16(&self.b, 32) as u32
    }
    fn free(&self) -> usize {
        le16(&self.b, 28) as usize
    }

    /// Where in the leaf's hash table the chain for `h` starts.
    fn bucket(&self, h: u64) -> usize {
        let shift = self.buckets().trailing_zeros();
        let index = (h << self.prefix_len().min(63)) >> (64 - shift);
        48 + index as usize * 2
    }

    fn checked(&self, i: u16) -> Result<usize> {
        if (i as usize) < self.chunks() { Ok(self.chunk(i)) } else { Err(Error::Corrupt("zap: a chunk number beyond the leaf")) }
    }

    fn array(&self, first: u16, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut next = first;
        while out.len() < len {
            let at = self.checked(next)?;
            if self.b[at] != CHUNK_ARRAY {
                return Err(Error::Corrupt("zap: a chunk chain leaves its arrays"));
            }
            let take = (len - out.len()).min(ARRAY_BYTES);
            out.extend_from_slice(&self.b[at + 1..at + 1 + take]);
            next = le16(&self.b, at + 22);
        }
        Ok(out)
    }

    fn entry(&self, i: u16) -> Result<Raw> {
        let at = self.checked(i)?;
        let c = &self.b[at..at + CHUNK];
        if c[0] != CHUNK_ENTRY || !matches!(c[1], 1 | 2 | 4 | 8) {
            return Err(Error::Corrupt("zap: an impossible entry"));
        }
        let name = self.array(le16(c, 4), le16(c, 6) as usize)?;
        let value = self.array(le16(c, 8), le16(c, 10) as usize * c[1] as usize)?;
        Ok(Raw { hash: le64(c, 16), cd: u32::from_le_bytes(c[12..16].try_into().unwrap()), name, width: c[1], value })
    }

    /// The chunk numbers of the entries in the chain for `h` whose hash is `h`.
    fn same_hash(&self, h: u64) -> Result<Vec<u16>> {
        let mut out = Vec::new();
        let mut next = le16(&self.b, self.bucket(h));
        let mut steps = 0;
        while next != END {
            let at = self.checked(next)?;
            if self.b[at] != CHUNK_ENTRY || steps > self.chunks() {
                return Err(Error::Corrupt("zap: a hash chain leaves its entries"));
            }
            if le64(&self.b, at + 16) == h {
                out.push(next);
            }
            next = le16(&self.b, at + 2);
            steps += 1;
        }
        Ok(out)
    }

    fn find(&self, h: u64, name: &[u8]) -> Result<Option<u16>> {
        for i in self.same_hash(h)? {
            let at = self.chunk(i);
            let len = le16(&self.b, at + 6) as usize;
            if len == name.len() + 1 && self.array(le16(&self.b, at + 4), len)?[..name.len()] == *name {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }

    fn take(&mut self) -> Result<u16> {
        let i = le16(&self.b, 34);
        let at = self.checked(i)?;
        if self.b[at] != CHUNK_FREE {
            return Err(Error::Corrupt("zap: the free list holds a used chunk"));
        }
        let next = le16(&self.b, at + 22);
        put16(&mut self.b, 34, next);
        let n = le16(&self.b, 28).checked_sub(1).ok_or(Error::Corrupt("zap: a leaf's count of free chunks is wrong"))?;
        put16(&mut self.b, 28, n);
        self.b[at..at + CHUNK].fill(0);
        Ok(i)
    }

    fn give(&mut self, i: u16) -> Result<()> {
        let at = self.checked(i)?;
        self.b[at..at + CHUNK].fill(0);
        self.b[at] = CHUNK_FREE;
        let head = le16(&self.b, 34);
        put16(&mut self.b, at + 22, head);
        put16(&mut self.b, 34, i);
        let n = le16(&self.b, 28).wrapping_add(1);
        put16(&mut self.b, 28, n);
        Ok(())
    }

    fn array_create(&mut self, bytes: &[u8]) -> Result<u16> {
        let mut first = END;
        let mut previous: Option<usize> = None;
        for piece in bytes.chunks(ARRAY_BYTES) {
            let i = self.take()?;
            let at = self.chunk(i);
            self.b[at] = CHUNK_ARRAY;
            self.b[at + 1..at + 1 + piece.len()].copy_from_slice(piece);
            put16(&mut self.b, at + 22, END);
            match previous {
                Some(p) => put16(&mut self.b, p + 22, i),
                None => first = i,
            }
            previous = Some(at);
        }
        Ok(first)
    }

    fn array_free(&mut self, first: u16, len: usize) -> Result<()> {
        let mut next = first;
        for _ in 0..len.div_ceil(ARRAY_BYTES) {
            let at = self.checked(next)?;
            if self.b[at] != CHUNK_ARRAY {
                return Err(Error::Corrupt("zap: a chunk chain leaves its arrays"));
            }
            let after = le16(&self.b, at + 22);
            self.give(next)?;
            next = after;
        }
        Ok(())
    }

    fn needs(e: &Raw) -> usize {
        1 + e.name.len().div_ceil(ARRAY_BYTES) + e.value.len().div_ceil(ARRAY_BYTES)
    }

    /// Add an entry; false if the leaf has too few free chunks.
    fn insert(&mut self, e: &Raw) -> Result<bool> {
        if self.free() < Self::needs(e) {
            return Ok(false);
        }
        let i = self.take()?;
        let name = self.array_create(&e.name)?;
        let value = self.array_create(&e.value)?;
        let at = self.chunk(i);
        self.b[at] = CHUNK_ENTRY;
        self.b[at + 1] = e.width;
        put16(&mut self.b, at + 4, name);
        put16(&mut self.b, at + 6, e.name.len() as u16);
        put16(&mut self.b, at + 8, value);
        put16(&mut self.b, at + 10, (e.value.len() / e.width as usize) as u16);
        self.b[at + 12..at + 16].copy_from_slice(&e.cd.to_le_bytes());
        put64(&mut self.b, at + 16, e.hash);
        // Into its chain, which OpenZFS keeps ordered by the entries' distinguishing
        // numbers.
        let mut link = self.bucket(e.hash);
        let mut steps = 0;
        loop {
            let next = le16(&self.b, link);
            let there = if next == END { 0 } else { self.checked(next)? };
            if next == END || u32::from_le_bytes(self.b[there + 12..there + 16].try_into().unwrap()) > e.cd {
                put16(&mut self.b, at + 2, next);
                put16(&mut self.b, link, i);
                break;
            }
            steps += 1;
            if steps > self.chunks() {
                return Err(Error::Corrupt("zap: a hash chain that does not end"));
            }
            link = there + 2;
        }
        let n = le16(&self.b, 30).wrapping_add(1);
        put16(&mut self.b, 30, n);
        Ok(true)
    }

    fn remove(&mut self, i: u16) -> Result<()> {
        let at = self.checked(i)?;
        let mut link = self.bucket(le64(&self.b, at + 16));
        let mut steps = 0;
        loop {
            let next = le16(&self.b, link);
            steps += 1;
            if next == END || steps > self.chunks() {
                return Err(Error::Corrupt("zap: an entry that is not in its chain"));
            }
            if next == i {
                let after = le16(&self.b, at + 2);
                put16(&mut self.b, link, after);
                break;
            }
            link = self.checked(next)? + 2;
        }
        let (name, name_len) = (le16(&self.b, at + 4), le16(&self.b, at + 6) as usize);
        let (value, value_len) = (le16(&self.b, at + 8), le16(&self.b, at + 10) as usize * self.b[at + 1] as usize);
        self.array_free(name, name_len)?;
        self.array_free(value, value_len)?;
        self.give(i)?;
        let n = le16(&self.b, 30).checked_sub(1).ok_or(Error::Corrupt("zap: a leaf's count of entries is wrong"))?;
        put16(&mut self.b, 30, n);
        Ok(())
    }

    fn entries(&self) -> Result<Vec<Raw>> {
        (0..self.chunks() as u16).filter(|i| self.b[self.chunk(*i)] == CHUNK_ENTRY).map(|i| self.entry(i)).collect()
    }
}

/// The header block and how to reach a leaf through the pointer table.
struct Table {
    header: Vec<u8>,
    size: usize,
}

impl Table {
    fn open(blocks: &mut dyn Blocks) -> Result<Table> {
        let header = blocks.get(0)?;
        if header.len() < 1024 || le64(&header, 0) != BLOCK_HEADER || le64(&header, 8) != HEADER_MAGIC {
            return Err(Error::Corrupt("zap: not a fat ZAP"));
        }
        if le64(&header, 96) != 0 || le64(&header, 88) != 0 {
            return Err(Error::Unsupported("a ZAP with number keys or name normalization".into()));
        }
        if le64(&header, 40) != 0 {
            return Err(Error::Unsupported("a ZAP whose pointer table is being moved".into()));
        }
        let size = header.len();
        let t = Table { header, size };
        if t.shift() > 40 || (t.external() == 0 && t.shift() != size.trailing_zeros() - 4) {
            return Err(Error::Corrupt("zap: an impossible pointer table"));
        }
        Ok(t)
    }

    fn shift(&self) -> u32 {
        le64(&self.header, 32) as u32
    }
    /// The pointer table's first block when it has blocks of its own (0: it is in the
    /// header block).
    fn external(&self) -> u64 {
        if le64(&self.header, 24) != 0 { le64(&self.header, 16) } else { 0 }
    }
    fn salt(&self) -> u64 {
        le64(&self.header, 80)
    }
    fn index(&self, h: u64) -> u64 {
        if self.shift() == 0 { 0 } else { h >> (64 - self.shift()) }
    }

    fn pointer(&self, blocks: &mut dyn Blocks, index: u64) -> Result<u64> {
        if self.external() == 0 {
            return Ok(le64(&self.header, self.size / 2 + index as usize * 8));
        }
        let per = (self.size / 8) as u64;
        Ok(le64(&blocks.get(self.external() + index / per)?, (index % per) as usize * 8))
    }

    /// Point `count` table entries from `first` at leaf `leaf`.
    fn repoint(&mut self, blocks: &mut dyn Blocks, first: u64, count: u64, leaf: u64) -> Result<()> {
        if self.external() == 0 {
            for i in first..first + count {
                let at = self.size / 2 + i as usize * 8;
                put64(&mut self.header, at, leaf);
            }
            return Ok(());
        }
        let per = (self.size / 8) as u64;
        let mut i = first;
        while i < first + count {
            let id = self.external() + i / per;
            let mut block = blocks.get(id)?;
            while i < first + count && self.external() + i / per == id {
                put64(&mut block, (i % per) as usize * 8, leaf);
                i += 1;
            }
            blocks.put(id, &block)?;
        }
        Ok(())
    }

    fn bump(&mut self, at: usize, by: i64) {
        let v = le64(&self.header, at).wrapping_add_signed(by);
        put64(&mut self.header, at, v);
    }
}

/// Every entry of a fat ZAP whose keys are 64-bit numbers (not names), as (key, first
/// number of the value). `block` gives a block of the object by number.
pub fn number_keys(max_block: u64, block: &mut dyn FnMut(u64) -> Result<Vec<u8>>) -> Result<Vec<(u64, u64)>> {
    let header = block(0)?;
    if header.len() < 1024 || le64(&header, 0) != BLOCK_HEADER || le64(&header, 8) != HEADER_MAGIC {
        return Err(Error::Corrupt("zap: not a fat ZAP"));
    }
    // Flag 2: the keys are arrays of 64-bit numbers.
    if le64(&header, 96) & 2 == 0 {
        return Err(Error::Corrupt("zap: its keys are names, not numbers"));
    }
    let mut out = Vec::new();
    for id in 1..=crate::zap::bounded(max_block)? {
        let b = block(id)?;
        if b.len() < 1024 || le64(&b, 0) != BLOCK_LEAF || u32::from_le_bytes(b[24..28].try_into().unwrap()) != LEAF_MAGIC {
            continue; // part of the pointer table, or never used
        }
        let leaf = Leaf { b };
        for i in 0..leaf.chunks() as u16 {
            let at = leaf.chunk(i);
            if leaf.b[at] != CHUNK_ENTRY {
                continue;
            }
            // A key of one number: eight bytes, big-endian like every array in a leaf.
            let (width, count) = (leaf.b[at + 1], le16(&leaf.b, at + 10));
            if le16(&leaf.b, at + 6) != 1 || !matches!((width, count), (8, 1..) | (1, 8)) {
                return Err(Error::Unsupported(alloc::format!("a number-keyed ZAP entry of an unexpected shape (key of {} numbers, value of {count} numbers of {width} bytes)", le16(&leaf.b, at + 6))));
            }
            let key = leaf.array(le16(&leaf.b, at + 4), 8)?;
            let value: [u8; 8] = leaf.array(le16(&leaf.b, at + 8), 8)?.try_into().unwrap();
            // A value stored as eight single bytes is a number as the writing machine
            // held it (little-endian here); one stored as a number is big-endian.
            let value = if width == 1 { u64::from_le_bytes(value) } else { u64::from_be_bytes(value) };
            out.push((u64::from_be_bytes(key.try_into().unwrap()), value));
        }
    }
    Ok(out)
}

/// In a fat ZAP whose keys are numbers: give `key` the value `value`, or remove it
/// (None). The entry must exist. (It is found by looking through the leaves, so this
/// does not depend on how number keys are hashed.)
pub fn number_key_set(blocks: &mut dyn Blocks, max_block: u64, key: u64, value: Option<u64>) -> Result<()> {
    let mut header = blocks.get(0)?;
    if header.len() < 1024 || le64(&header, 0) != BLOCK_HEADER || le64(&header, 8) != HEADER_MAGIC || le64(&header, 96) & 2 == 0 {
        return Err(Error::Corrupt("zap: not a fat ZAP with number keys"));
    }
    for id in 1..=crate::zap::bounded(max_block)? {
        let b = blocks.get(id)?;
        if b.len() < 1024 || le64(&b, 0) != BLOCK_LEAF || u32::from_le_bytes(b[24..28].try_into().unwrap()) != LEAF_MAGIC {
            continue;
        }
        let mut leaf = Leaf { b };
        for i in 0..leaf.chunks() as u16 {
            let at = leaf.chunk(i);
            if leaf.b[at] != CHUNK_ENTRY || le16(&leaf.b, at + 6) != 1 || leaf.array(le16(&leaf.b, at + 4), 8)? != key.to_be_bytes() {
                continue;
            }
            match value {
                Some(v) => {
                    let (width, count) = (leaf.b[at + 1], le16(&leaf.b, at + 10));
                    let bytes = match (width, count) {
                        (1, 8) => v.to_le_bytes(),
                        (8, 1) => v.to_be_bytes(),
                        _ => return Err(Error::Unsupported("a number-keyed ZAP entry of an unexpected shape".into())),
                    };
                    let chunk = leaf.checked(le16(&leaf.b, at + 8))?;
                    leaf.b[chunk + 1..chunk + 9].copy_from_slice(&bytes);
                }
                None => {
                    leaf.remove(i)?;
                    let entries = le64(&header, 72).checked_sub(1).ok_or(Error::Corrupt("zap: fewer entries than it has"))?;
                    put64(&mut header, 72, entries);
                    blocks.put(0, &header)?;
                }
            }
            return blocks.put(id, &leaf.b);
        }
    }
    Err(Error::Corrupt("zap: a number key that is not there"))
}

/// The value (its first number) of `name`, if the object has it.
pub fn lookup(blocks: &mut dyn Blocks, name: &str) -> Result<Option<u64>> {
    let table = Table::open(blocks)?;
    let h = hash(table.salt(), name.as_bytes());
    let id = table.pointer(blocks, table.index(h))?;
    let leaf = Leaf::open(blocks.get(id)?)?;
    match leaf.find(h, name.as_bytes())? {
        Some(i) => {
            let e = leaf.entry(i)?;
            Ok(Some(e.value.iter().take(e.width as usize).fold(0u64, |n, b| n << 8 | *b as u64)))
        }
        None => Ok(None),
    }
}

fn add_raw(blocks: &mut dyn Blocks, table: &mut Table, mut e: Raw, cd: Option<u32>) -> Result<()> {
    loop {
        let index = table.index(e.hash);
        let id = table.pointer(blocks, index)?;
        let mut leaf = Leaf::open(blocks.get(id)?)?;
        // Entries with one hash are told apart by a number: the given one, or the lowest
        // not in use.
        let taken: Vec<u32> = leaf.same_hash(e.hash)?.iter().map(|i| u32::from_le_bytes(leaf.b[leaf.chunk(*i) + 12..leaf.chunk(*i) + 16].try_into().unwrap())).collect();
        e.cd = cd.unwrap_or_else(|| (0u32..).find(|c| !taken.contains(c)).unwrap());
        if leaf.insert(&e)? {
            blocks.put(id, &leaf.b)?;
            table.bump(72, 1);
            return Ok(());
        }
        // Split: entries whose next hash bit is 1 move to a new leaf.
        let len = leaf.prefix_len();
        if len >= table.shift() {
            return Err(Error::Unsupported("a folder so large that its pointer table must grow".into()));
        }
        let prefix = le64(&leaf.b, 16);
        let new_id = le64(&table.header, 56);
        let mut low = Leaf::new(table.size, prefix << 1, len as u16 + 1);
        let mut high = Leaf::new(table.size, prefix << 1 | 1, len as u16 + 1);
        low.b[36] = leaf.b[36];
        high.b[36] = leaf.b[36];
        for old in leaf.entries()? {
            let target = if old.hash >> (63 - len) & 1 == 1 { &mut high } else { &mut low };
            if !target.insert(&old)? {
                return Err(Error::Corrupt("zap: a split leaf does not hold its own entries"));
            }
        }
        blocks.put(id, &low.b)?;
        blocks.put(new_id, &high.b)?;
        table.bump(56, 1);
        table.bump(64, 1);
        let span = 1u64 << (table.shift() - len - 1);
        table.repoint(blocks, (prefix << 1 | 1) * span, span, new_id)?;
    }
}

/// Add `name` = `value` (one 64-bit number). A name already there is an error.
pub fn add(blocks: &mut dyn Blocks, name: &str, value: u64) -> Result<()> {
    add_value(blocks, name, 8, &value.to_be_bytes())
}

/// Add `name` with a value of integers of `width` bytes each, given big-endian one after
/// the other. A name already there is an error.
pub fn add_value(blocks: &mut dyn Blocks, name: &str, width: u8, value: &[u8]) -> Result<()> {
    if !matches!(width, 1 | 2 | 4 | 8) || value.is_empty() || value.len() % width as usize != 0 || value.len() / width as usize > 0xFFFF {
        return Err(Error::Corrupt("zap: an impossible value"));
    }
    if name.is_empty() || name.len() > 255 || name.as_bytes().contains(&0) {
        return Err(Error::Io(String::from("not a name a ZAP holds")));
    }
    let mut table = Table::open(blocks)?;
    let h = hash(table.salt(), name.as_bytes());
    let id = table.pointer(blocks, table.index(h))?;
    let leaf = Leaf::open(blocks.get(id)?)?;
    if leaf.find(h, name.as_bytes())?.is_some() {
        return Err(Error::Io(alloc::format!("{name:?} exists already")));
    }
    let mut bytes = name.as_bytes().to_vec();
    bytes.push(0);
    add_raw(blocks, &mut table, Raw { hash: h, cd: 0, name: bytes, width, value: value.to_vec() }, None)?;
    blocks.put(0, &table.header)
}

/// Remove `name`; false if the object has no such entry.
pub fn remove(blocks: &mut dyn Blocks, name: &str) -> Result<bool> {
    let mut table = Table::open(blocks)?;
    let h = hash(table.salt(), name.as_bytes());
    let id = table.pointer(blocks, table.index(h))?;
    let mut leaf = Leaf::open(blocks.get(id)?)?;
    let Some(i) = leaf.find(h, name.as_bytes())? else { return Ok(false) };
    leaf.remove(i)?;
    blocks.put(id, &leaf.b)?;
    table.bump(72, -1);
    blocks.put(0, &table.header)?;
    Ok(true)
}

/// Turn a micro ZAP's block into a fat ZAP with blocks of `size` bytes, written to
/// `blocks` (block 0 and the leaves). Entries keep their distinguishing numbers.
pub fn upgrade(micro: &[u8], size: usize, blocks: &mut dyn Blocks) -> Result<()> {
    if !crate::zap::is_micro(micro) || !size.is_power_of_two() || !(1 << 10..=1 << 17).contains(&size) {
        return Err(Error::Corrupt("zap: not a micro ZAP to convert"));
    }
    let mut header = vec![0u8; size];
    put64(&mut header, 0, BLOCK_HEADER);
    put64(&mut header, 8, HEADER_MAGIC);
    put64(&mut header, 32, (size.trailing_zeros() - 4) as u64); // the table fills half the block
    put64(&mut header, 56, 2); // the next unused block
    put64(&mut header, 64, 1); // one leaf
    put64(&mut header, 80, le64(micro, 8)); // the same salt: the same hashes
    put64(&mut header, 88, le64(micro, 16));
    for at in (size / 2..size).step_by(8) {
        put64(&mut header, at, 1);
    }
    blocks.put(0, &header)?;
    blocks.put(1, &Leaf::new(size, 0, 0).b)?;
    let mut table = Table::open(blocks)?;
    for e in micro[64..].chunks_exact(64).filter(|e| e[14] != 0) {
        let end = e[14..64].iter().position(|&b| b == 0).unwrap_or(50);
        let mut name = e[14..14 + end].to_vec();
        let h = hash(table.salt(), &name);
        name.push(0);
        let cd = u32::from_le_bytes(e[8..12].try_into().unwrap());
        add_raw(blocks, &mut table, Raw { hash: h, cd, name, width: 8, value: le64(e, 0).to_be_bytes().to_vec() }, Some(cd))?;
    }
    blocks.put(0, &table.header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::format;

    struct Mem(BTreeMap<u64, Vec<u8>>);

    impl Blocks for Mem {
        fn get(&mut self, id: u64) -> Result<Vec<u8>> {
            self.0.get(&id).cloned().ok_or(Error::Io(format!("no block {id}")))
        }
        fn put(&mut self, id: u64, data: &[u8]) -> Result<()> {
            self.0.insert(id, data.to_vec());
            Ok(())
        }
    }

    fn micro(names: &[(&str, u64)]) -> Vec<u8> {
        let mut b = vec![0u8; 64 + 64 * names.len().max(1)];
        put64(&mut b, 0, 1 << 63 | 3);
        put64(&mut b, 8, 0x1234_5678_9ABC_DEF1);
        for (n, v) in names {
            assert!(crate::zap::micro_add(&mut b, n, *v).unwrap());
        }
        b
    }

    #[test]
    fn convert_fill_split_look_up_and_remove() {
        let mut blocks = Mem(BTreeMap::new());
        upgrade(&micro(&[("first", 11), ("second", 22)]), 1 << 12, &mut blocks).unwrap();
        assert_eq!(lookup(&mut blocks, "first").unwrap(), Some(11));
        assert_eq!(lookup(&mut blocks, "second").unwrap(), Some(22));
        assert_eq!(lookup(&mut blocks, "third").unwrap(), None);
        // Enough names (some long) to split leaves many times.
        let name = |i: u64| if i % 7 == 0 { format!("a-rather-long-file-name-that-needs-several-chunks-{i:06}.jpeg") } else { format!("f{i}") };
        for i in 0..2500u64 {
            add(&mut blocks, &name(i), 8 << 60 | i).unwrap();
        }
        assert!(add(&mut blocks, &name(77), 1).is_err());
        assert!(blocks.0.len() > 20, "leaves were split");
        for i in 0..2500u64 {
            assert_eq!(lookup(&mut blocks, &name(i)).unwrap(), Some(8 << 60 | i), "{}", name(i));
        }
        // The scanning reader (which trusts nothing but the leaves) sees the same.
        let max = *blocks.0.keys().max().unwrap();
        let all = crate::zap::entries_from(max, &mut |id| blocks.get(id)).unwrap();
        assert_eq!(all.len(), 2502);
        let salt = le64(&blocks.get(0).unwrap(), 80);
        assert!(all.iter().all(|e| e.hash == hash(salt, e.name.as_bytes())));
        assert_eq!(le64(&blocks.get(0).unwrap(), 72), 2502);
        assert_eq!(le64(&blocks.get(0).unwrap(), 64), blocks.0.len() as u64 - 1);
        // Every pointer leads to a leaf whose prefix matches its place in the table.
        let header = blocks.get(0).unwrap();
        let shift = le64(&header, 32) as u32;
        for i in 0..1u64 << shift {
            let leaf = Leaf::open(blocks.get(le64(&header, header.len() / 2 + i as usize * 8)).unwrap()).unwrap();
            assert_eq!(i >> (shift - leaf.prefix_len()), le64(&leaf.b, 16));
        }
        // Remove most; what is left is found, what is gone is not, chunks come back.
        for i in (0..2500u64).filter(|i| i % 5 != 0) {
            assert!(remove(&mut blocks, &name(i)).unwrap());
        }
        assert!(!remove(&mut blocks, &name(1)).unwrap());
        for i in 0..2500u64 {
            assert_eq!(lookup(&mut blocks, &name(i)).unwrap().is_some(), i % 5 == 0);
        }
        assert_eq!(le64(&blocks.get(0).unwrap(), 72), 502);
        for i in (0..2500u64).filter(|i| i % 5 != 0) {
            add(&mut blocks, &name(i), i).unwrap();
        }
        assert_eq!(lookup(&mut blocks, &name(1234)).unwrap(), Some(1234));
    }

    #[test]
    fn equal_hashes_get_distinct_numbers() {
        // Force collisions: a leaf of entries built by hand with one hash.
        let mut leaf = Leaf::new(1 << 12, 0, 0);
        let e = |cd: u32, name: &str| Raw { hash: 0xABC0_0000_0000_0000, cd, name: [name.as_bytes(), &[0]].concat(), width: 8, value: vec![0; 8] };
        for (cd, name) in [(2, "c"), (0, "a"), (1, "b")] {
            assert!(leaf.insert(&e(cd, name)).unwrap());
        }
        // The chain is in order of the numbers, whatever the order of insertion.
        let chain: Vec<u32> = leaf.same_hash(0xABC0_0000_0000_0000).unwrap().iter().map(|i| leaf.entry(*i).unwrap().cd).collect();
        assert_eq!(chain, [0, 1, 2]);
        let b = leaf.find(0xABC0_0000_0000_0000, b"b").unwrap().unwrap();
        leaf.remove(b).unwrap();
        assert!(leaf.find(0xABC0_0000_0000_0000, b"b").unwrap().is_none());
        assert_eq!(leaf.entries().unwrap().len(), 2);
        assert_eq!(leaf.free(), leaf.chunks() - 6);
    }
}
