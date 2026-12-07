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
/// The magic of a checksum kept in a block's own tail (`zio_eck_t`: magic, four words).
const TAIL_MAGIC: u64 = 0x0210_da7a_b10c_7a11;
const TAIL_BYTES: usize = 40;
/// Label state: the pool is in use by the host the label names, or was exported.
pub const STATE_ACTIVE: u64 = 0;
pub const STATE_EXPORTED: u64 = 1;

/// The SHA-256 of a block whose checksum is in its own tail (labels, uberblocks): taken
/// with the tail's checksum words set to the block's byte offset on its disk, so a block
/// copied to the wrong place does not pass.
fn tail_checksum(block: &[u8], disk_offset: u64) -> [u64; 4] {
    let mut copy = block.to_vec();
    let at = copy.len() - 32;
    copy[at..].fill(0);
    copy[at..at + 8].copy_from_slice(&disk_offset.to_le_bytes());
    crate::sha256_words(&copy)
}

/// Whether `block` (which lies at `disk_offset`) carries a valid checksum in its tail.
pub fn tail_verifies(block: &[u8], disk_offset: u64) -> bool {
    if block.len() < TAIL_BYTES {
        return false;
    }
    let at = block.len() - TAIL_BYTES;
    le64(block, at) == TAIL_MAGIC && (0..4).all(|i| le64(block, at + 8 + i * 8) == tail_checksum(block, disk_offset)[i])
}

/// Put the tail checksum on `block` for `disk_offset`.
pub fn tail_seal(block: &mut [u8], disk_offset: u64) {
    let at = block.len() - TAIL_BYTES;
    block[at..at + 8].copy_from_slice(&TAIL_MAGIC.to_le_bytes());
    let sum = tail_checksum(block, disk_offset);
    for (i, w) in sum.iter().enumerate() {
        block[at + 8 + i * 8..at + 16 + i * 8].copy_from_slice(&w.to_le_bytes());
    }
}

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

/// More pairs than any list of a label has (a list of a wide pool's children is the
/// longest): a label that claims more is not read further.
const MAX_PAIRS: usize = 4096;

impl Xdr<'_> {
    /// A pair that began at `start` and says it is `encoded` bytes long ends there: not
    /// before what was already read of it (a pair of length zero would be read forever),
    /// and not beyond the region.
    fn end_pair(&mut self, start: usize, encoded: usize) -> Result<()> {
        let end = start.checked_add(encoded).filter(|end| *end >= self.at && *end <= self.b.len());
        self.at = end.ok_or(Error::Corrupt("label: a name/value pair of an impossible length"))?;
        Ok(())
    }
    fn u32(&mut self) -> Result<u32> {
        let v = self.b.get(self.at..).and_then(|b| b.get(..4)).ok_or(Error::Corrupt("label: name/value list cut short"))?;
        self.at += 4;
        Ok(u32::from_be_bytes(v.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok((self.u32()? as u64) << 32 | self.u32()? as u64)
    }
    fn string(&mut self) -> Result<String> {
        let len = self.u32()? as usize;
        let v = self.b.get(self.at..).and_then(|b| b.get(..len)).ok_or(Error::Corrupt("label: name/value list cut short"))?;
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
                self.end_pair(start, encoded)?;
            }
            if pairs.len() >= MAX_PAIRS {
                return Err(Error::Corrupt("label: a name/value list with too many pairs"));
            }
            pairs.push((name, value));
        }
    }
}

/// Where a label's configuration (its name/value list with a checksum in its tail) lies
/// in the label, and how long it is.
pub const CONFIG_AT: usize = NVLIST_AT;
pub const CONFIG_BYTES: usize = NVLIST_BYTES;

/// A new value for a top-level entry of a label's configuration.
pub enum NewValue<'a> {
    Number(u64),
    Text(&'a str),
}

/// A label's configuration with some top-level entries changed (or added): the pool's
/// state, the host that has it, the transaction group of the change. Everything else is
/// carried over byte for byte. The tail's checksum is left for the caller to seal
/// (`tail_seal`), since it depends on where the label lies.
pub fn edit_config(region: &[u8], edits: &[(&str, NewValue)]) -> Result<Vec<u8>> {
    if region.len() != CONFIG_BYTES || region[0] != 1 {
        return Err(Error::Corrupt("label: not an XDR name/value list"));
    }
    let pad = |out: &mut Vec<u8>| out.resize(out.len().next_multiple_of(4), 0);
    let pair = |name: &str, value: &NewValue| -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(name.len() as u32).to_be_bytes());
        body.extend_from_slice(name.as_bytes());
        pad(&mut body);
        // In memory an entry is a 16-byte header, its name with a NUL, and its value,
        // each rounded up to 8: that size travels with the entry.
        let unpacked = (16 + name.len() + 1).next_multiple_of(8)
            + match value {
                NewValue::Number(v) => {
                    body.extend_from_slice(&8u32.to_be_bytes());
                    body.extend_from_slice(&1u32.to_be_bytes());
                    body.extend_from_slice(&v.to_be_bytes());
                    8
                }
                NewValue::Text(t) => {
                    body.extend_from_slice(&9u32.to_be_bytes());
                    body.extend_from_slice(&1u32.to_be_bytes());
                    body.extend_from_slice(&(t.len() as u32).to_be_bytes());
                    body.extend_from_slice(t.as_bytes());
                    pad(&mut body);
                    (t.len() + 1).next_multiple_of(8)
                }
            };
        let mut out = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&(unpacked as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out
    };
    // The top-level entries, each with the bytes it spans (nested lists included).
    let mut x = Xdr { b: region, at: 12 };
    let mut out = region[..12].to_vec();
    let mut done = alloc::vec![false; edits.len()];
    let mut pairs = 0;
    loop {
        let start = x.at;
        let (encoded, decoded) = (x.u32()? as usize, x.u32()?);
        if encoded == 0 && decoded == 0 {
            break;
        }
        let name = x.string()?;
        let (kind, count) = (x.u32()?, x.u32()?);
        match kind {
            19 => drop(x.list(1)?),
            20 => {
                for _ in 0..count {
                    x.list(1)?;
                }
            }
            _ => x.end_pair(start, encoded)?,
        }
        pairs += 1;
        if pairs > MAX_PAIRS {
            return Err(Error::Corrupt("label: a name/value list with too many pairs"));
        }
        match edits.iter().position(|e| e.0 == name) {
            Some(i) => {
                done[i] = true;
                out.extend_from_slice(&pair(&name, &edits[i].1));
            }
            None => out.extend_from_slice(region.get(start..x.at).ok_or(Error::Corrupt("label: name/value list cut short"))?),
        }
    }
    for (i, e) in edits.iter().enumerate() {
        if !done[i] {
            out.extend_from_slice(&pair(e.0, &e.1));
        }
    }
    out.extend_from_slice(&[0; 8]);
    if out.len() > CONFIG_BYTES - TAIL_BYTES {
        return Err(Error::Unsupported("a label configuration that no longer fits".into()));
    }
    out.resize(CONFIG_BYTES, 0);
    Ok(out)
}

/// Decode a packed name/value list (XDR encoding, as labels hold).
pub fn nvlist(b: &[u8]) -> Result<Vec<(String, Value)>> {
    if b.len() < 4 || b[0] != 1 {
        return Err(Error::Corrupt("label: not an XDR name/value list"));
    }
    Xdr { b, at: 4 }.list(0)
}

pub fn find<'a>(list: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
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
    /// This disk's own id (0: the label does not say).
    pub guid: u64,
    /// This disk's place among the pool's top-level vdevs, and how many there are.
    pub vdev_id: u64,
    pub vdev_children: u64,
    pub ashift: u32,
    /// The transaction group the label was written in.
    pub txg: u64,
    /// Features the pool needs to be read at all.
    pub features_for_read: Vec<String>,
    /// `STATE_ACTIVE` or `STATE_EXPORTED` (other values: destroyed, a spare, a cache).
    pub state: u64,
    /// The host that last had the pool imported: its name and its 32-bit id.
    pub hostname: String,
    pub hostid: u64,
    /// Bytes of allocatable space, and how it is cut into metaslabs: `1 << metaslab_shift`
    /// bytes each, their space maps listed in MOS object `metaslab_array`.
    pub asize: u64,
    pub metaslab_shift: u32,
    pub metaslab_array: u64,
    /// The vdev's own table in the MOS (0: none).
    pub top_zap: u64,
    /// Present when the vdev is being removed or is a log, spare or cache device: such a
    /// pool is read but not written.
    pub special: Option<&'static str>,
}

/// An uberblock: the pool's root at one transaction group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uberblock {
    pub txg: u64,
    pub timestamp: u64,
    pub version: u64,
    /// The pointer to the pool's meta object set.
    pub root: BlkPtr,
    /// The slot as read, for writing the next one from it.
    pub raw: Vec<u8>,
}

impl Uberblock {
    /// The slot of the uberblock after this one: the same pool, transaction group `txg`,
    /// `root` as its meta object set. The caller seals it per label (`tail_seal`).
    pub fn next(&self, txg: u64, timestamp: u64, root: &BlkPtr) -> Result<Vec<u8>> {
        let mut slot = self.raw.clone();
        slot[16..24].copy_from_slice(&txg.to_le_bytes());
        slot[32..40].copy_from_slice(&timestamp.to_le_bytes());
        slot[40..40 + blkptr::SIZE].copy_from_slice(&root.encode()?);
        Ok(slot)
    }

    /// The slot of its ring that transaction group `txg` is written to.
    pub fn slot_of(txg: u64, slot_bytes: usize) -> usize {
        (txg % ((LABEL_BYTES - UBERBLOCKS_AT) / slot_bytes) as u64) as usize
    }

    /// Byte offset of slot `slot` in a label.
    pub fn slot_offset(slot: usize, slot_bytes: usize) -> usize {
        UBERBLOCKS_AT + slot * slot_bytes
    }
}

/// Byte offsets of a disk's four labels: two at the front, two at the end of the disk
/// rounded down to a whole label.
pub fn label_offsets(disk_bytes: u64) -> [u64; 4] {
    let end = disk_bytes / LABEL_BYTES as u64 * LABEL_BYTES as u64;
    [0, LABEL_BYTES as u64, end - 2 * LABEL_BYTES as u64, end - LABEL_BYTES as u64]
}

impl Label {
    /// Decode a label (its 256 KiB). A disk that is one side of a mirror or part of a raidz
    /// is refused: this reader handles single-disk top-level vdevs.
    /// `parse`, for a label read from a disk nobody has vouched for: only when its
    /// configuration carries its own checksum (`disk_offset`: where the label lies).
    pub fn parse_checked(label: &[u8], disk_offset: u64) -> Result<Label> {
        let config = label.get(CONFIG_AT..CONFIG_AT + CONFIG_BYTES).ok_or(Error::Corrupt("label: short"))?;
        if !tail_verifies(config, disk_offset + CONFIG_AT as u64) {
            return Err(Error::Corrupt("label: its checksum does not hold"));
        }
        Label::parse(label)
    }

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
        let text = |name: &str| match find(&list, name) {
            Some(Value::Str(s)) => s.clone(),
            _ => String::new(),
        };
        let optional = |list: &[(String, Value)], name: &str| match find(list, name) {
            Some(Value::U64(v)) => *v,
            _ => 0,
        };
        let special = if optional(tree, "is_log") != 0 {
            Some("a log device")
        } else if optional(tree, "removing") != 0 || find(tree, "com.delphix:indirect_object").is_some() {
            Some("a device that is being or was removed")
        } else {
            None
        };
        Ok(Label {
            state: optional(&list, "state"),
            hostname: text("hostname"),
            hostid: optional(&list, "hostid"),
            asize: optional(tree, "asize"),
            metaslab_shift: optional(tree, "metaslab_shift") as u32,
            metaslab_array: optional(tree, "metaslab_array"),
            top_zap: optional(tree, "com.delphix:vdev_zap_top"),
            special,
            pool,
            pool_guid: number(&list, "pool_guid")?,
            guid: optional(&list, "guid"),
            vdev_id: number(tree, "id")?,
            vdev_children: number(&list, "vdev_children")?,
            ashift: number(tree, "ashift")? as u32,
            txg: number(&list, "txg")?,
            features_for_read,
        })
    }

    /// Bytes of one uberblock slot on this vdev.
    pub fn slot_bytes(&self) -> usize {
        1usize << self.ashift.clamp(10, 13)
    }

    /// The label's uberblocks that pass their checksum, newest first. `label_offset` is
    /// where on its disk the label lies (the checksum depends on it).
    pub fn uberblocks(&self, label: &[u8], label_offset: u64) -> Vec<Uberblock> {
        let slot = self.slot_bytes();
        let mut found = Vec::new();
        for (i, raw) in label[UBERBLOCKS_AT..LABEL_BYTES].chunks_exact(slot).enumerate() {
            if le64(raw, 0) != UBERBLOCK_MAGIC || !tail_verifies(raw, label_offset + (UBERBLOCKS_AT + i * slot) as u64) {
                continue;
            }
            if let Ok(root) = BlkPtr::parse(&raw[40..40 + blkptr::SIZE]) {
                found.push(Uberblock { version: le64(raw, 8), txg: le64(raw, 16), timestamp: le64(raw, 32), root, raw: raw.to_vec() });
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

    /// A label whose list holds a pair that claims a length it cannot have: refused, not
    /// read forever (a pair of length zero used to be read again and again).
    #[test]
    fn a_pair_of_an_impossible_length_is_refused() {
        for encoded in [0u32, 4, 8, 1 << 30, u32::MAX] {
            let mut top = Vec::new();
            pair(&mut top, "version", 8, 1, &u64v(5000));
            let at = top.len();
            pair(&mut top, "name", 9, 1, &strv("tank"));
            top[at..at + 4].copy_from_slice(&encoded.to_be_bytes());
            let mut packed = vec![1, 1, 0, 0];
            packed.extend_from_slice(&list(&top));
            let mut l = vec![0u8; LABEL_BYTES];
            l[NVLIST_AT..NVLIST_AT + packed.len()].copy_from_slice(&packed);
            assert!(matches!(Label::parse(&l), Err(Error::Corrupt(_))), "a pair said to be {encoded} bytes");
            assert!(edit_config(&l[CONFIG_AT..CONFIG_AT + CONFIG_BYTES], &[("txg", NewValue::Number(1))]).is_err());
        }
        // A label is taken from an unknown disk only with its checksum.
        let mut l = label("disk");
        assert!(Label::parse_checked(&l, 0).is_err());
        let region = &mut l[CONFIG_AT..CONFIG_AT + CONFIG_BYTES];
        tail_seal(region, CONFIG_AT as u64);
        assert!(Label::parse_checked(&l, 0).is_ok());
        assert!(Label::parse_checked(&l, LABEL_BYTES as u64).is_err());
    }

    fn label(kind: &str) -> Vec<u8> {
        let mut tree = Vec::new();
        pair(&mut tree, "type", 9, 1, &strv(kind));
        pair(&mut tree, "id", 8, 1, &u64v(1));
        pair(&mut tree, "guid", 8, 1, &u64v(77));
        pair(&mut tree, "ashift", 8, 1, &u64v(12));
        pair(&mut tree, "asize", 8, 1, &u64v(1 << 40));
        pair(&mut tree, "metaslab_shift", 8, 1, &u64v(33));
        pair(&mut tree, "metaslab_array", 8, 1, &u64v(256));
        pair(&mut tree, "com.delphix:vdev_zap_top", 8, 1, &u64v(130));
        let mut features = Vec::new();
        pair(&mut features, "org.zfsonlinux:large_dnode", 1, 0, &[]);
        let mut top = Vec::new();
        pair(&mut top, "version", 8, 1, &u64v(5000));
        pair(&mut top, "name", 9, 1, &strv("cloud-store"));
        pair(&mut top, "txg", 8, 1, &u64v(4242));
        pair(&mut top, "state", 8, 1, &u64v(STATE_EXPORTED));
        pair(&mut top, "hostname", 9, 1, &strv("pve"));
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
        assert_eq!((l.state, l.hostname.as_str(), l.asize, l.metaslab_shift, l.metaslab_array, l.top_zap, l.special), (STATE_EXPORTED, "pve", 1 << 40, 33, 256, 130, None));
        // Editing: the state and the host change, a host id is added, the rest stays.
        let region = &label("disk")[CONFIG_AT..CONFIG_AT + CONFIG_BYTES];
        let edited = edit_config(region, &[("state", NewValue::Number(STATE_ACTIVE)), ("hostname", NewValue::Text("prismos")), ("hostid", NewValue::Number(77))]).unwrap();
        let mut whole = label("disk");
        whole[CONFIG_AT..CONFIG_AT + CONFIG_BYTES].copy_from_slice(&edited);
        let l = Label::parse(&whole).unwrap();
        assert_eq!((l.state, l.hostname.as_str(), l.hostid, l.pool.as_str(), l.txg, l.vdev_id, l.top_zap), (STATE_ACTIVE, "prismos", 77, "cloud-store", 4242, 1, 130));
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
            // This label lies 256 KiB into its disk (it is label 1).
            tail_seal(&mut raw[at..at + 4096], (LABEL_BYTES + at) as u64);
        }
        let ubs = l.uberblocks(&raw, LABEL_BYTES as u64);
        assert_eq!(ubs.iter().map(|u| u.txg).collect::<Vec<_>>(), [30, 20, 10]);
        assert_eq!(ubs[0].version, 5000);
        assert!(!ubs[0].root.is_hole());
        // Read as if it lay elsewhere, or with a flipped bit, a slot does not count.
        assert!(l.uberblocks(&raw, 0).is_empty());
        raw[UBERBLOCKS_AT + 5 * 4096 + 100] ^= 1;
        assert_eq!(l.uberblocks(&raw, LABEL_BYTES as u64).iter().map(|u| u.txg).collect::<Vec<_>>(), [20, 10]);
        // The next uberblock: same pool, new txg and root, in the slot its txg names.
        let root = BlkPtr::parse(&crate::blkptr::tests::stored(16384, 512, &[4u8; 512], crate::blkptr::COMPRESS_OFF, 11, 0)).unwrap();
        let mut next = ubs[0].next(21, 1_800_000_000, &root).unwrap();
        let slot = Uberblock::slot_of(21, 4096);
        assert_eq!((slot, Uberblock::slot_offset(slot, 4096)), (21, UBERBLOCKS_AT + 21 * 4096));
        tail_seal(&mut next, (LABEL_BYTES + Uberblock::slot_offset(slot, 4096)) as u64);
        raw[Uberblock::slot_offset(slot, 4096)..][..4096].copy_from_slice(&next);
        let ubs = l.uberblocks(&raw, LABEL_BYTES as u64);
        assert_eq!(ubs.iter().map(|u| u.txg).collect::<Vec<_>>(), [21, 20, 10]);
        assert_eq!((ubs[0].timestamp, ubs[0].version, &ubs[0].root), (1_800_000_000, 5000, &root));
        assert_eq!(label_offsets((10 << 30) + 12345), [0, 256 << 10, (10 << 30) - (512 << 10), (10 << 30) - (256 << 10)]);
    }
}
