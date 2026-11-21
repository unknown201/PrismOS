//! A vdev's label: the name/value list that says which pool and which vdev this disk is,
//! and the ring of uberblocks, the newest of which is the pool's root.
//!
//! A label is 256 KiB: 8 KiB blank, 8 KiB boot header, 112 KiB name/value list (XDR), then
//! 128 KiB of uberblock slots. A disk has four (two at the front, two at the end); the
//! front two are read here.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::blkptr::{self, BlkPtr};
use crate::{Error, Result, le64};

pub const LABEL_BYTES: usize = 256 << 10;
const NVLIST_AT: usize = 16 << 10;
const NVLIST_BYTES: usize = 112 << 10;
const UBERBLOCKS_AT: usize = 128 << 10;
const UBERBLOCK_MAGIC: u64 = 0x00ba_b10c;

/// A value in a name/value list (the kinds a label uses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    U64(u64),
    Str(String),
    List(Vec<(String, Value)>),
    Lists(Vec<Vec<(String, Value)>>),
    /// Present, of a kind not decoded (booleans carry no data).
    Other,
}

struct Xdr<'a> {
    b: &'a [u8],
    at: usize,
}

impl Xdr<'_> {
    fn u32(&mut self) -> Result<u32> {
        let v = self.b.get(self.at..self.at + 4).ok_or(Error::Corrupt("label: name/value list cut short"))?;
        self.at += 4;
        Ok(u32::from_be_bytes(v.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok((self.u32()? as u64) << 32 | self.u32()? as u64)
    }
    fn string(&mut self) -> Result<String> {
        let len = self.u32()? as usize;
        let v = self.b.get(self.at..self.at + len).ok_or(Error::Corrupt("label: name/value list cut short"))?;
        self.at += len.next_multiple_of(4);
        Ok(String::from_utf8_lossy(v).into_owned())
    }
    /// The pairs of one list: after its version and flags, until the zero pair.
    fn list(&mut self, depth: u32) -> Result<Vec<(String, Value)>> {
        if depth > 8 {
            return Err(Error::Corrupt("label: name/value lists nested too deep"));
        }
        self.u32()?;
        self.u32()?;
        let mut pairs = Vec::new();
        loop {
            let start = self.at;
            let (encoded, decoded) = (self.u32()? as usize, self.u32()?);
            if encoded == 0 && decoded == 0 {
                return Ok(pairs);
            }
            let name = self.string()?;
            let (kind, count) = (self.u32()?, self.u32()?);
            let value = match kind {
                8 => Value::U64(self.u64()?),
                9 => Value::Str(self.string()?),
                19 => Value::List(self.list(depth + 1)?),
                20 => {
                    let mut lists = Vec::new();
                    for _ in 0..count {
                        lists.push(self.list(depth + 1)?);
                    }
                    Value::Lists(lists)
                }
                _ => Value::Other,
            };
            // Nested lists carry their own length; everything else ends where its pair does.
            if !matches!(kind, 19 | 20) {
                self.at = start + encoded;
            }
            pairs.push((name, value));
        }
    }
}

/// Decode a packed name/value list (XDR encoding, as labels hold).
pub fn nvlist(b: &[u8]) -> Result<Vec<(String, Value)>> {
    if b.len() < 4 || b[0] != 1 {
        return Err(Error::Corrupt("label: not an XDR name/value list"));
    }
    Xdr { b, at: 4 }.list(0)
}

fn find<'a>(list: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
    list.iter().find(|(n, _)| n == name).map(|(_, v)| v)
}

fn number(list: &[(String, Value)], name: &'static str) -> Result<u64> {
    match find(list, name) {
        Some(Value::U64(v)) => Ok(*v),
        _ => Err(Error::Corrupt("label: a number is missing")),
    }
}

/// What a label says about its disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    pub pool: String,
    pub pool_guid: u64,
    /// This disk's place among the pool's top-level vdevs, and how many there are.
    pub vdev_id: u64,
    pub vdev_children: u64,
    pub ashift: u32,
    /// The transaction group the label was written in.
    pub txg: u64,
    /// Features the pool needs to be read at all.
    pub features_for_read: Vec<String>,
}

/// An uberblock: the pool's root at one transaction group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uberblock {
    pub txg: u64,
    pub timestamp: u64,
    pub version: u64,
    /// The pointer to the pool's meta object set.
    pub root: BlkPtr,
}

impl Label {
    /// Decode a label (its 256 KiB). A disk that is one side of a mirror or part of a raidz
    /// is refused: this reader handles single-disk top-level vdevs.
    pub fn parse(label: &[u8]) -> Result<Label> {
        if label.len() < LABEL_BYTES {
            return Err(Error::Corrupt("label: short"));
        }
        let list = nvlist(&label[NVLIST_AT..NVLIST_AT + NVLIST_BYTES])?;
        let pool = match find(&list, "name") {
            Some(Value::Str(s)) => s.clone(),
            _ => return Err(Error::Corrupt("label: no pool name")),
        };
        let Some(Value::List(tree)) = find(&list, "vdev_tree") else { return Err(Error::Corrupt("label: no vdev tree")) };
        match find(tree, "type") {
            Some(Value::Str(t)) if t == "disk" || t == "file" => {}
            Some(Value::Str(t)) => return Err(Error::Unsupported(format!("a {t} vdev (only single-disk vdevs are read)"))),
            _ => return Err(Error::Corrupt("label: no vdev type")),
        }
        let features_for_read = match find(&list, "features_for_read") {
            Some(Value::List(f)) => f.iter().map(|(n, _)| n.clone()).collect(),
            _ => Vec::new(),
        };
        Ok(Label {
            pool,
            pool_guid: number(&list, "pool_guid")?,
            vdev_id: number(tree, "id")?,
            vdev_children: number(&list, "vdev_children")?,
            ashift: number(tree, "ashift")? as u32,
            txg: number(&list, "txg")?,
            features_for_read,
        })
    }

    /// The label's uberblocks, newest first. Their own checksums are not verified here:
    /// the reader takes the newest whose root block passes its checksum.
    pub fn uberblocks(&self, label: &[u8]) -> Vec<Uberblock> {
        let slot = 1usize << self.ashift.clamp(10, 13);
        let mut found = Vec::new();
        for raw in label[UBERBLOCKS_AT..LABEL_BYTES].chunks_exact(slot) {
            if le64(raw, 0) != UBERBLOCK_MAGIC {
                continue;
            }
            if let Ok(root) = BlkPtr::parse(&raw[40..40 + blkptr::SIZE]) {
                found.push(Uberblock { version: le64(raw, 8), txg: le64(raw, 16), timestamp: le64(raw, 32), root });
            }
        }
        found.sort_by(|a, b| b.txg.cmp(&a.txg));
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn string(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
        out.resize(out.len().next_multiple_of(4), 0);
    }

    fn pair(out: &mut Vec<u8>, name: &str, kind: u32, count: u32, value: &[u8]) {
        let mut p = Vec::new();
        string(&mut p, name);
        p.extend_from_slice(&kind.to_be_bytes());
        p.extend_from_slice(&count.to_be_bytes());
        p.extend_from_slice(value);
        // The encoded size covers the pair's two size words; nested lists are sized too
        // (the decoder does not rely on it for them).
        out.extend_from_slice(&(p.len() as u32 + 8).to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&p);
    }

    fn u64v(v: u64) -> Vec<u8> {
        v.to_be_bytes().to_vec()
    }

    fn strv(s: &str) -> Vec<u8> {
        let mut o = Vec::new();
        string(&mut o, s);
        o
    }

    fn list(pairs: &[u8]) -> Vec<u8> {
        let mut o = vec![0, 0, 0, 0, 0, 0, 0, 1];
        o.extend_from_slice(pairs);
        o.extend_from_slice(&[0; 8]);
        o
    }

    fn label(kind: &str) -> Vec<u8> {
        let mut tree = Vec::new();
        pair(&mut tree, "type", 9, 1, &strv(kind));
        pair(&mut tree, "id", 8, 1, &u64v(1));
        pair(&mut tree, "guid", 8, 1, &u64v(77));
        pair(&mut tree, "ashift", 8, 1, &u64v(12));
        let mut features = Vec::new();
        pair(&mut features, "org.zfsonlinux:large_dnode", 1, 0, &[]);
        let mut top = Vec::new();
        pair(&mut top, "version", 8, 1, &u64v(5000));
        pair(&mut top, "name", 9, 1, &strv("cloud-store"));
        pair(&mut top, "txg", 8, 1, &u64v(4242));
        pair(&mut top, "pool_guid", 8, 1, &u64v(0xDEAD_BEEF_0000_0001));
        pair(&mut top, "vdev_children", 8, 1, &u64v(2));
        pair(&mut top, "vdev_tree", 19, 1, &list(&tree));
        pair(&mut top, "features_for_read", 19, 1, &list(&features));
        let mut packed = vec![1, 1, 0, 0];
        packed.extend_from_slice(&list(&top));
        let mut l = vec![0u8; LABEL_BYTES];
        l[NVLIST_AT..NVLIST_AT + packed.len()].copy_from_slice(&packed);
        l
    }

    #[test]
    fn label_names_the_pool_and_the_vdev() {
        let l = Label::parse(&label("disk")).unwrap();
        assert_eq!((l.pool.as_str(), l.pool_guid, l.vdev_id, l.vdev_children, l.ashift, l.txg), ("cloud-store", 0xDEAD_BEEF_0000_0001, 1, 2, 12, 4242));
        assert_eq!(l.features_for_read, ["org.zfsonlinux:large_dnode"]);
        assert!(matches!(Label::parse(&label("mirror")), Err(Error::Unsupported(_))));
        assert!(Label::parse(&vec![0u8; LABEL_BYTES]).is_err());
    }

    #[test]
    fn newest_uberblock_first() {
        let mut raw = label("disk");
        let l = Label::parse(&raw).unwrap();
        for (slot, txg) in [(0usize, 10u64), (5, 30), (9, 20)] {
            let at = UBERBLOCKS_AT + slot * 4096;
            raw[at..at + 8].copy_from_slice(&UBERBLOCK_MAGIC.to_le_bytes());
            raw[at + 8..at + 16].copy_from_slice(&5000u64.to_le_bytes());
            raw[at + 16..at + 24].copy_from_slice(&txg.to_le_bytes());
            let data = [3u8; 512];
            raw[at + 40..at + 168].copy_from_slice(&crate::blkptr::tests::stored(8192, 512, &data, crate::blkptr::COMPRESS_OFF, 11, 0));
        }
        let ubs = l.uberblocks(&raw);
        assert_eq!(ubs.iter().map(|u| u.txg).collect::<Vec<_>>(), [30, 20, 10]);
        assert_eq!(ubs[0].version, 5000);
        assert!(!ubs[0].root.is_hole());
    }
}
