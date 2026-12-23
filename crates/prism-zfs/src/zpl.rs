//! Writing files: the POSIX layer of a file system dataset on top of the writer's
//! objects. What is made here is what OpenZFS makes for the same request: a dnode with
//! its system attributes in the bonus area (in a layout the dataset already registered),
//! the ACL OpenZFS derives from the mode, a directory entry, and the space and object
//! counts of the owner, group and project.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::dmu::{self, Dnode};
use crate::pool::Fs;
use crate::txg::{Object, Set, Sync, Usage, Writer, zap_add, zap_add_array, zap_get, zap_remove};
use crate::{Disks, DisksMut, Error, Result, le64, zap};

const SA_MAGIC: u32 = 0x2F_505A;
/// What an object is charged to its owner beyond its blocks: its dnode's 512 bytes.
const DNODE_CHARGE: u64 = 512;
/// Dnode flags: the object's space and the object itself are in the accounting objects.
const DNODE_ACCOUNTED: u8 = 0x2 | 0x8;
// File flags (ZPL_FLAGS), as OpenZFS sets them on what it creates.
const FLAG_ACL_TRIVIAL: u64 = 0x4;
const FLAG_ACL_AUTO_INHERIT: u64 = 0x40;
const FLAG_NO_EXECS_DENIED: u64 = 0x100;
const FLAG_ARCHIVE: u64 = 0x8_0000_0000;
const FLAG_AV_MODIFIED: u64 = 0x400_0000_0000;
const FLAG_PROJID: u64 = 0x8000_0000_0000;
const S_IFREG: u64 = 0o100000;
const S_IFDIR: u64 = 0o040000;
const S_IFLNK: u64 = 0o120000;
/// The largest record this writer makes (the pool's default `recordsize`).
const RECORD_MAX: usize = 1 << 17;
/// How much file data is held in memory before it is written out.
const FLUSH_BYTES: usize = 8 << 20;

/// A point in time: seconds since 1970 and nanoseconds.
pub type Time = (u64, u64);

/// What `Writer::set_attributes` changes; None leaves a thing as it is.
#[derive(Debug, Clone, Copy, Default)]
pub struct Change {
    /// Permission bits (the file's kind stays).
    pub mode: Option<u32>,
    pub uid: Option<u64>,
    pub gid: Option<u64>,
    pub atime: Option<Time>,
    pub mtime: Option<Time>,
}

/// A file system dataset open for writing.
pub(crate) struct OpenFs {
    pub path: String,
    /// The dataset object, and its directory object followed by every parent's up to the
    /// root's (space is charged along that chain).
    pub dataset: u64,
    pub dirs: Vec<u64>,
    pub set: Set,
    info: Fs,
    pub usage: Usage,
    compress: bool,
    record: usize,
    /// The transaction group of the dataset's newest snapshot.
    held_until: u64,
    /// Objects deleted since the last commit.
    gone: Vec<u64>,
    /// Bytes of file contents written since they were last flushed to disk.
    unflushed: usize,
    /// Objects touched since the last commit, as they were then: bytes used and the
    /// owner, group and project they were charged to (None: did not exist).
    before: BTreeMap<u64, Option<(u64, [u64; 3])>>,
}

fn refuse(what: &str) -> Error {
    Error::Unsupported(format!("this dataset is not written: {what}"))
}

/// The ACL OpenZFS gives a file of this mode: three entries allowing the owner, the
/// group and everyone what the mode says (8 bytes each: type, who, access mask).
/// Modes that give the group or others more than the owner, or others more than the
/// group, need deny entries as well; those are refused for now.
pub fn trivial_acl(mode: u64, dir: bool) -> Result<Vec<u8>> {
    let (owner, group, other) = (mode >> 6 & 7, mode >> 3 & 7, mode & 7);
    if group & !owner != 0 || other & !owner != 0 || other & !group != 0 {
        return Err(Error::Unsupported(format!("mode {mode:o} (its ACL needs deny entries)")));
    }
    let access = |bits: u64, base: u32| {
        let mut mask = base;
        if bits & 4 != 0 {
            mask |= 0x1; // read data
        }
        if bits & 2 != 0 {
            mask |= 0x2 | 0x4 | if dir { 0x40 } else { 0 }; // write, append, delete child
        }
        if bits & 1 != 0 {
            mask |= 0x20; // execute
        }
        mask
    };
    // Everyone may read attributes and the ACL; the owner may also change them.
    const ANYONE: u32 = 0x12_0088;
    const OWNER: u32 = 0x1E_0198;
    let mut out = Vec::with_capacity(24);
    for (who, mask) in [(0x1000u16, access(owner, OWNER)), (0x2040, access(group, ANYONE)), (0x4000, access(other, ANYONE))] {
        out.extend_from_slice(&0u16.to_le_bytes()); // allow
        out.extend_from_slice(&who.to_le_bytes());
        out.extend_from_slice(&mask.to_le_bytes());
    }
    Ok(out)
}

/// Compare a file system's accounting objects (bytes and object counts per user, group
/// and project) with its files; returns what differs.
pub fn check_owners(fs: &Fs, disks: &mut dyn Disks) -> Result<Vec<String>> {
    let attr = |name: &str| fs.registry.iter().find(|r| r.0 == name).map(|r| r.1);
    let (Some(uid), Some(gid)) = (attr("ZPL_UID"), attr("ZPL_GID")) else { return Ok(Vec::new()) };
    let project = attr("ZPL_PROJID");
    // What the files add up to: per table, name -> number.
    let mut found: [BTreeMap<String, u64>; 3] = Default::default();
    // Dnode block by dnode block (a hole is a block of free object numbers).
    for block in 0..=fs.os.meta.max_block {
        if fs.os.meta.pointer(disks, 0, block)?.is_hole() {
            continue;
        }
        for raw in fs.os.meta.block(disks, block)?.chunks_exact(dmu::DNODE_BYTES) {
            let Ok(Some(dnode)) = Dnode::parse(raw) else { continue };
            if dnode.bonus_type != dmu::OT_SA {
                continue;
            }
            let number = |a: u16| fs.attribute_range(&dnode.bonus, a).ok().flatten().and_then(|r| dnode.bonus.get(r)).map_or(0, |b| le64(b, 0));
            let ids = [number(uid), number(gid), project.map_or(0, number)];
            for which in 0..3 {
                *found[which].entry(format!("{:x}", ids[which])).or_default() += dnode.used + DNODE_CHARGE;
                *found[which].entry(format!("obj-{:x}", ids[which])).or_default() += 1;
            }
        }
    }
    let mut out = Vec::new();
    for (which, what) in ["user", "group", "project"].iter().enumerate() {
        let Some(table) = fs.accounting(which)? else { continue };
        let mut recorded: BTreeMap<String, u64> = zap::entries(disks, &table)?.into_iter().map(|e| (e.name.clone(), e.number())).collect();
        // The table keeps no entry for zero.
        found[which].retain(|_, v| *v != 0);
        recorded.retain(|_, v| *v != 0);
        if recorded != found[which] {
            out.push(format!("the {what} accounting says {recorded:?}, the files add up to {:?}", found[which]));
        }
    }
    Ok(out)
}

/// Extended attributes as OpenZFS packs them into one system attribute: a name/value
/// list (XDR) whose values are byte arrays.
pub fn pack_xattrs(list: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![1, 1, 0, 0]; // XDR, written on a little-endian machine
    out.extend_from_slice(&0u32.to_be_bytes()); // version
    out.extend_from_slice(&1u32.to_be_bytes()); // names are unique
    for (name, value) in list {
        let (name_padded, value_padded) = (name.len().next_multiple_of(4), value.len().next_multiple_of(4));
        // The pair's size here, and in memory once unpacked (a 16-byte header, the name
        // with its NUL, the value; each rounded up to 8).
        out.extend_from_slice(&((20 + name_padded + value_padded) as u32).to_be_bytes());
        out.extend_from_slice(&(((16 + name.len() + 1).next_multiple_of(8) + value.len().next_multiple_of(8)) as u32).to_be_bytes());
        out.extend_from_slice(&(name.len() as u32).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.resize(out.len() + name_padded - name.len(), 0);
        out.extend_from_slice(&10u32.to_be_bytes()); // a byte array
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
        out.resize(out.len() + value_padded - value.len(), 0);
    }
    out.extend_from_slice(&[0; 8]);
    out
}

/// The reverse of `pack_xattrs`.
pub fn unpack_xattrs(packed: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let short = Error::Corrupt("extended attributes: cut short");
    let word = |at: usize| packed.get(at..at + 4).map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize).ok_or(short.clone());
    if packed.len() < 12 || packed[0] != 1 {
        return Err(Error::Corrupt("extended attributes: not an XDR name/value list"));
    }
    let (mut at, mut out) = (12, Vec::new());
    loop {
        let size = word(at)?;
        if size == 0 {
            return Ok(out);
        }
        let name_len = word(at + 8)?;
        let name = packed.get(at + 12..at + 12 + name_len).ok_or(short.clone())?;
        let value_at = at + 12 + name_len.next_multiple_of(4);
        let (kind, len) = (word(value_at)?, word(value_at + 4)?);
        if kind != 10 {
            return Err(Error::Unsupported("an extended attribute that is not a byte array".into()));
        }
        let value = packed.get(value_at + 8..value_at + 8 + len).ok_or(short.clone())?;
        out.push((String::from_utf8_lossy(name).into_owned(), value.to_vec()));
        if size < 20 || out.len() > 4096 {
            return Err(Error::Corrupt("extended attributes: an impossible entry"));
        }
        at += size;
    }
}

impl OpenFs {
    /// Change the extended attributes of `object`: `value` None removes `name`.
    fn change_xattr(&mut self, disks: &mut dyn Disks, object: u64, name: &str, value: Option<&[u8]>, now: Time) -> Result<()> {
        if name.is_empty() || name.len() > 255 || name.contains('\0') || !name.contains('.') {
            return Err(Error::Io(format!("{name:?} is not an extended attribute's name (it needs a namespace, as in user.note)")));
        }
        let dx = self.attr("ZPL_DXATTR")?;
        let file = self.object(disks, object)?;
        let (bonus, spill) = (file.dnode.bonus.clone(), file.read_spill(disks)?);
        if self.range(&bonus, "ZPL_XATTR")?.is_some_and(|r| le64(&bonus[r], 0) != 0) {
            return Err(Error::Unsupported("a file whose extended attributes are kept in a hidden folder (the older form)".into()));
        }
        let take = |area: &[u8], info: &Fs| -> Result<Vec<(u16, Vec<u8>)>> { Ok(info.attribute_lengths(area)?.into_iter().map(|(n, r)| (n, area[r].to_vec())).collect()) };
        let mut in_bonus = take(&bonus, &self.info)?;
        let in_spill = match &spill {
            Some(block) => take(block, &self.info)?,
            None => Vec::new(),
        };
        if in_spill.iter().any(|a| a.0 != dx) {
            return Err(Error::Unsupported("a file with other attributes than extended ones in its spill block".into()));
        }
        let packed = in_bonus.iter().chain(in_spill.iter()).find(|a| a.0 == dx).map(|a| a.1.clone());
        let mut list = match &packed {
            Some(p) => unpack_xattrs(p)?,
            None => Vec::new(),
        };
        let had = list.iter().position(|e| e.0 == name);
        match (value, had) {
            (Some(v), Some(i)) => list[i].1 = v.to_vec(),
            (Some(v), None) => list.push((name.to_string(), v.to_vec())),
            (None, Some(i)) => drop(list.remove(i)),
            (None, None) => return Err(Error::Io(format!("no extended attribute {name:?}"))),
        }
        in_bonus.retain(|a| a.0 != dx);
        let packed = pack_xattrs(&list);
        if packed.len() > 60_000 {
            return Err(Error::Unsupported("more than 60 KB of extended attributes on one file".into()));
        }
        // With the other attributes in the dnode while they fit (and no spill block
        // exists); in a spill block of their own otherwise.
        let mut new_spill = None;
        let new_bonus = if list.is_empty() {
            self.build_numbered(disks, &in_bonus)?
        } else {
            let mut with = in_bonus.clone();
            with.push((dx, packed.clone()));
            let together = self.build_numbered(disks, &with)?;
            if spill.is_none() && together.len() <= 320 {
                together
            } else {
                let mut block = self.build_numbered(disks, &[(dx, packed)])?;
                block.resize(block.len().next_multiple_of(512), 0);
                new_spill = Some(block);
                self.build_numbered(disks, &in_bonus)?
            }
        };
        if new_spill.is_some() && new_bonus.len() > 192 {
            return Err(Error::Unsupported("a file whose other attributes do not fit beside a spill block".into()));
        }
        let mut new_bonus = new_bonus;
        self.set_words(&mut new_bonus, "ZPL_CTIME", &[now.0, now.1])?;
        let file = self.set.object(disks, object)?;
        if new_spill.is_some() || spill.is_some() {
            file.set_spill(new_spill);
        }
        file.dnode.bonus = new_bonus;
        Ok(())
    }

    fn attr(&self, name: &str) -> Result<u16> {
        self.info.registry.iter().find(|r| r.0 == name).map(|r| r.1).ok_or(Error::Corrupt("file system: an attribute is not registered"))
    }

    /// Where attribute `name` lies in a bonus area, if its layout has it.
    fn range(&self, bonus: &[u8], name: &str) -> Result<Option<core::ops::Range<usize>>> {
        self.info.attribute_range(bonus, self.attr(name)?)
    }

    fn get(&self, bonus: &[u8], name: &str) -> Result<u64> {
        let range = self.range(bonus, name)?.ok_or(Error::Corrupt("file: an attribute is missing"))?;
        Ok(le64(bonus.get(range).ok_or(Error::Corrupt("file: attributes beyond the bonus area"))?, 0))
    }

    fn set_words(&self, bonus: &mut [u8], name: &str, words: &[u64]) -> Result<()> {
        let range = self.range(bonus, name)?.ok_or(Error::Corrupt("file: an attribute is missing"))?;
        let slot = bonus.get_mut(range).filter(|s| s.len() >= words.len() * 8).ok_or(Error::Corrupt("file: attributes beyond the bonus area"))?;
        for (i, w) in words.iter().enumerate() {
            slot[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        Ok(())
    }

    /// The owner, group and project a file's space is charged to.
    fn ids(&self, bonus: &[u8]) -> Result<[u64; 3]> {
        let project = match self.range(bonus, "ZPL_PROJID") {
            Ok(Some(r)) => le64(&bonus[r], 0),
            _ => 0,
        };
        Ok([self.get(bonus, "ZPL_UID")?, self.get(bonus, "ZPL_GID")?, project])
    }

    /// Object `id`, remembered as it was before this transaction group touched it.
    fn object(&mut self, disks: &mut dyn Disks, id: u64) -> Result<&mut Object> {
        if !self.before.contains_key(&id) {
            let dnode = self.set.object(disks, id)?.dnode.clone();
            if dnode.bonus_type != dmu::OT_SA {
                return Err(Error::Unsupported("a file without system attributes".into()));
            }
            self.before.insert(id, Some((dnode.used, self.ids(&dnode.bonus)?)));
        }
        self.set.object(disks, id)
    }

    /// A bonus area holding `values` (attribute name, bytes) in a layout the dataset has;
    /// a set of attributes it has no layout for yet gets one, in the order given.
    fn build(&mut self, disks: &mut dyn Disks, values: &[(&str, Vec<u8>)]) -> Result<Vec<u8>> {
        let mut numbered: Vec<(u16, Vec<u8>)> = Vec::new();
        for (name, value) in values {
            numbered.push((self.attr(name)?, value.clone()));
        }
        self.build_numbered(disks, &numbered)
    }

    /// As `build`, with the attributes given by number.
    fn build_numbered(&mut self, disks: &mut dyn Disks, values: &[(u16, Vec<u8>)]) -> Result<Vec<u8>> {
        let wanted: Vec<(u16, &Vec<u8>)> = values.iter().map(|v| (v.0, &v.1)).collect();
        let fits = |layout: &(u64, Vec<(u16, u16)>)| layout.1.len() == wanted.len() && layout.1.iter().all(|a| wanted.iter().any(|w| w.0 == a.0));
        if !self.info.layouts.iter().any(fits) {
            // Register it: the next number, with the attributes' numbers as its value.
            // (0 and 1 are the fixed layouts of file systems before system attributes.)
            let number = self.info.layouts.iter().map(|l| l.0).max().unwrap_or(1).max(1) + 1;
            if number > 0x3FF || self.info.layouts_object == 0 {
                return Err(refuse("it cannot take another attribute layout"));
            }
            let value: Vec<u8> = wanted.iter().flat_map(|w| w.0.to_be_bytes()).collect();
            let table = self.set.object(disks, self.info.layouts_object)?;
            zap_add_array(table, disks, &format!("{number}"), 2, &value)?;
            let lengths: Vec<(u16, u16)> = wanted.iter().map(|w| (w.0, self.info.registry.iter().find(|r| r.1 == w.0).map_or(0, |r| r.2))).collect();
            self.info.layouts.push((number, lengths));
        }
        let (number, attrs) = self.info.layouts.iter().find(|l| fits(l)).unwrap();
        let variable: Vec<&Vec<u8>> = attrs.iter().filter(|a| a.1 == 0).map(|a| wanted.iter().find(|w| w.0 == a.0).unwrap().1).collect();
        let header = (6 + variable.len() * 2).next_multiple_of(8);
        let mut out = Vec::new();
        out.extend_from_slice(&SA_MAGIC.to_le_bytes());
        out.extend_from_slice(&((*number as u16 & 0x3FF) | ((header / 8) as u16) << 10).to_le_bytes());
        for v in &variable {
            out.extend_from_slice(&(v.len() as u16).to_le_bytes());
        }
        out.resize(header, 0);
        for (attr, fixed) in attrs {
            let value = wanted.iter().find(|w| w.0 == *attr).unwrap().1;
            if *fixed != 0 && value.len() != *fixed as usize {
                return Err(Error::Corrupt("file: an attribute of the wrong length"));
            }
            out.extend_from_slice(value);
            out.resize(out.len().next_multiple_of(8), 0);
        }
        Ok(out)
    }

    /// The object number `name` has in folder `dir` (None: no such entry), with the
    /// entry's kind bits.
    fn entry(&mut self, disks: &mut dyn Disks, dir: u64, name: &str) -> Result<Option<u64>> {
        // (Looking is not changing: the folder is not noted as touched.)
        let folder = self.set.object(disks, dir)?;
        if folder.dnode.object_type != dmu::OT_DIRECTORY {
            return Err(Error::Io("not a folder".into()));
        }
        zap_get(folder, disks, name)
    }

    /// Add `name` = `value` to folder `dir`, and bring the folder's size and times along.
    fn link(&mut self, disks: &mut dyn Disks, dir: u64, name: &str, value: u64, now: Time) -> Result<()> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') || name.len() > 255 {
            return Err(Error::Io(format!("{name:?} is not a file name")));
        }
        if self.entry(disks, dir, name)?.is_some() {
            return Err(Error::Io(format!("{name:?} exists already")));
        }
        let folder = self.object(disks, dir)?;
        zap_add(folder, disks, name, value)?;
        let mut bonus = folder.dnode.bonus.clone();
        let entries = self.get(&bonus, "ZPL_SIZE")?;
        self.set_words(&mut bonus, "ZPL_SIZE", &[entries + 1])?;
        if value >> 60 == 4 {
            let links = self.get(&bonus, "ZPL_LINKS")?;
            self.set_words(&mut bonus, "ZPL_LINKS", &[links + 1])?;
        }
        self.set_words(&mut bonus, "ZPL_MTIME", &[now.0, now.1])?;
        self.set_words(&mut bonus, "ZPL_CTIME", &[now.0, now.1])?;
        self.set.object(disks, dir)?.dnode.bonus = bonus;
        Ok(())
    }

    /// Remove `name` from folder `dir`, and bring the folder's size and times along.
    /// Returns the entry's value.
    fn unlink(&mut self, disks: &mut dyn Disks, dir: u64, name: &str, now: Time) -> Result<u64> {
        let value = self.entry(disks, dir, name)?.ok_or(Error::Io(format!("no {name:?}")))?;
        let folder = self.object(disks, dir)?;
        if !zap_remove(folder, disks, name)? {
            return Err(Error::Corrupt("zap: an entry found and then not found"));
        }
        let mut bonus = folder.dnode.bonus.clone();
        let entries = self.get(&bonus, "ZPL_SIZE")?;
        self.set_words(&mut bonus, "ZPL_SIZE", &[entries.saturating_sub(1)])?;
        if value >> 60 == 4 {
            let links = self.get(&bonus, "ZPL_LINKS")?;
            self.set_words(&mut bonus, "ZPL_LINKS", &[links.saturating_sub(1)])?;
        }
        self.set_words(&mut bonus, "ZPL_MTIME", &[now.0, now.1])?;
        self.set_words(&mut bonus, "ZPL_CTIME", &[now.0, now.1])?;
        self.set.object(disks, dir)?.dnode.bonus = bonus;
        Ok(value)
    }

    /// A new file or folder object with its attributes; returns its number.
    fn make(&mut self, disks: &mut dyn Disks, txg: u64, parent: u64, dir: bool, mode: u64, uid: u64, gid: u64, now: Time, symlink: Option<&[u8]>) -> Result<u64> {
        self.make_as(disks, txg, parent, dir, mode, uid, gid, now, symlink, None)
    }

    /// As `make`; `as_logged` gives the object number, generation and creation time an
    /// intent log record names for it.
    fn make_as(&mut self, disks: &mut dyn Disks, txg: u64, parent: u64, dir: bool, mode: u64, uid: u64, gid: u64, now: Time, symlink: Option<&[u8]>, as_logged: Option<(u64, u64, Time)>) -> Result<u64> {
        let parent_bonus = self.object(disks, parent)?.dnode.bonus.clone();
        if self.ids(&parent_bonus)?[2] != 0 {
            return Err(refuse("the folder belongs to a project (project inheritance is not built)"));
        }
        let mode = mode & 0o7777;
        let acl = trivial_acl(mode, dir)?;
        let word = |v: u64| v.to_le_bytes().to_vec();
        let time: Vec<u8> = [now.0.to_le_bytes(), now.1.to_le_bytes()].concat();
        // Files and folders carry a project where the dataset counts by project;
        // symbolic links never do.
        let with_project = symlink.is_none() && self.info.layouts.iter().any(|l| l.1.iter().any(|a| Some(a.0) == self.attr("ZPL_PROJID").ok()) && l.1.iter().all(|a| Some(a.0) != self.attr("ZPL_SYMLINK").ok()));
        let mut flags = FLAG_ACL_TRIVIAL | FLAG_ARCHIVE | FLAG_AV_MODIFIED;
        if dir {
            flags |= FLAG_ACL_AUTO_INHERIT;
        }
        if mode & 0o111 == 0o111 {
            flags |= FLAG_NO_EXECS_DENIED;
        }
        if with_project {
            flags |= FLAG_PROJID;
        }
        let mut values = vec![
            ("ZPL_MODE", word(mode | if dir { S_IFDIR } else if symlink.is_some() { S_IFLNK } else { S_IFREG })),
            ("ZPL_SIZE", word(if dir { 2 } else { symlink.map_or(0, |t| t.len() as u64) })),
            ("ZPL_GEN", word(as_logged.map_or(txg, |l| l.1))),
            ("ZPL_UID", word(uid)),
            ("ZPL_GID", word(gid)),
            ("ZPL_PARENT", word(parent)),
            ("ZPL_FLAGS", word(flags)),
            ("ZPL_ATIME", time.clone()),
            ("ZPL_MTIME", time.clone()),
            ("ZPL_CTIME", time.clone()),
            ("ZPL_CRTIME", as_logged.map_or(time, |l| [l.2.0.to_le_bytes(), l.2.1.to_le_bytes()].concat())),
            ("ZPL_LINKS", word(if dir { 2 } else { 1 })),
        ];
        // (The order is OpenZFS's for a new file, which a new layout then records.)
        if with_project {
            values.push(("ZPL_PROJID", word(0)));
        }
        values.push(("ZPL_DACL_COUNT", word(3)));
        values.push(("ZPL_DACL_ACES", acl));
        if let Some(target) = symlink {
            // The target is an attribute like the others, in the bonus area.
            values.push(("ZPL_SYMLINK", target.to_vec()));
        }
        let bonus = self.build(disks, &values)?;
        if bonus.len() > 320 {
            return Err(Error::Unsupported("a link target too long for the dnode".into()));
        }
        let mut dnode = Dnode::new(if dir { dmu::OT_DIRECTORY } else { dmu::OT_PLAIN_FILE }, 512, dmu::OT_SA, bonus, 1)?;
        dnode.set_flags(dnode.flags() | DNODE_ACCOUNTED);
        let id = match as_logged {
            Some((id, _, _)) => {
                self.set.create_at(disks, id, dnode)?;
                id
            }
            None => self.set.create(disks, dnode)?,
        };
        self.before.insert(id, None);
        if dir {
            // An empty folder is a micro ZAP of one 512-byte block: its kind, a salt for
            // the name hash (any number; OpenZFS takes an odd one), no entries.
            let mut block = vec![0u8; 512];
            block[0..8].copy_from_slice(&(1u64 << 63 | 3).to_le_bytes());
            block[8..16].copy_from_slice(&((txg.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ id << 1) | 1).to_le_bytes());
            self.set.object(disks, id)?.write(disks, 0, &block)?;
        }
        Ok(id)
    }

    /// Write the dataset's changed objects, then the accounting they imply, then the
    /// object set; returns the pointer to the new object-set block.
    pub fn sync(&mut self, ctx: &mut Sync) -> Result<crate::blkptr::BlkPtr> {
        self.set.sync_objects(ctx)?;
        // Per accounting object (user, group, project): name -> change.
        let mut changes: [BTreeMap<String, i64>; 3] = Default::default();
        let gone = core::mem::take(&mut self.gone);
        for (id, was) in core::mem::take(&mut self.before) {
            if gone.contains(&id) {
                // What it used and its count leave the tables (nothing, if it was made
                // in this same group).
                if let Some((used, ids)) = was {
                    for which in 0..3 {
                        *changes[which].entry(format!("{:x}", ids[which])).or_default() -= (used + DNODE_CHARGE) as i64;
                        *changes[which].entry(format!("obj-{:x}", ids[which])).or_default() -= 1;
                    }
                }
                continue;
            }
            let dnode = self.set.object(&mut *ctx.disks, id)?.dnode.clone();
            let now = (dnode.used, self.ids(&dnode.bonus)?);
            // An object counts, with its blocks and the 512 bytes of its dnode, for
            // whoever owns it now; and no longer for whoever owned it before.
            for which in 0..3 {
                if let Some((used, ids)) = was {
                    *changes[which].entry(format!("{:x}", ids[which])).or_default() -= (used + DNODE_CHARGE) as i64;
                    *changes[which].entry(format!("obj-{:x}", ids[which])).or_default() -= 1;
                }
                *changes[which].entry(format!("{:x}", now.1[which])).or_default() += (now.0 + DNODE_CHARGE) as i64;
                *changes[which].entry(format!("obj-{:x}", now.1[which])).or_default() += 1;
            }
        }
        for (which, changes) in changes.iter().enumerate() {
            if changes.values().all(|c| *c == 0) {
                continue;
            }
            let table = self.set.special(which).ok_or(refuse("it lacks an accounting object"))?;
            for (name, change) in changes.iter().filter(|c| *c.1 != 0) {
                let old = zap_get(table, &mut *ctx.disks, name)?;
                let value = old.unwrap_or(0).checked_add_signed(*change).ok_or(Error::Corrupt("accounting below zero"))?;
                // The table keeps no entry for nothing.
                if old.is_some() {
                    zap_remove(table, &mut *ctx.disks, name)?;
                }
                if value != 0 {
                    zap_add(table, &mut *ctx.disks, name, value)?;
                }
            }
        }
        self.set.sync(ctx)
    }
}

/// Everything that keeps dataset `path` from being written, beyond what keeps the whole
/// pool from it (empty: nothing does). Only reads.
pub fn dataset_obstacles(pool: &crate::pool::Pool, disks: &mut dyn Disks, path: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let (dirs, dataset) = pool.dsl_chain(disks, path)?;
    let info = match pool.filesystem(disks, path) {
        Ok(info) => info,
        Err(Error::Unsupported(what)) => return Ok(vec![what]),
        Err(e) => return Err(e),
    };
    if le64(&pool.mos_object(disks, dataset)?.bonus, 16) > 1 {
        out.push("it has snapshots: blocks they hold cannot be freed yet (new files can be written, old ones not changed)".into());
    }
    for dir in &dirs {
        let bonus = pool.mos_object(disks, *dir)?.bonus;
        if le64(&bonus, 64) != 0 || le64(&bonus, 72) != 0 {
            out.push("it or a parent has a quota or a reservation".into());
            break;
        }
    }
    for (name, allowed, what) in [("checksum", &[1u64, 7][..], "a checksum other than fletcher4"), ("copies", &[1][..], "more than one copy of data"), ("dnodesize", &[0][..], "large dnodes"), ("redundant_metadata", &[0][..], "redundant_metadata other than all"), ("encryption", &[0][..], "encryption"), ("refquota", &[0][..], "a quota"), ("refreservation", &[0][..], "a reservation")] {
        if let Some(v) = pool.property(disks, &dirs, name)? {
            if !allowed.contains(&v) {
                out.push(what.into());
            }
        }
    }
    let record = pool.property(disks, &dirs, "recordsize")?.unwrap_or(RECORD_MAX as u64) as usize;
    if !record.is_power_of_two() || !(512..=RECORD_MAX).contains(&record) {
        out.push("a record size above 128K".into());
    }
    if info.registry.is_empty() {
        out.push("a file system older than system attributes".into());
    }
    for which in 0..3 {
        if info.accounting(which)?.is_none() {
            out.push("it lacks an accounting object".into());
        }
    }
    out.dedup();
    Ok(out)
}

impl Writer {
    /// Open file system dataset `path` ("" is the root dataset) for writing, or say why
    /// it is not written. Returns a handle for the calls below.
    pub fn open_fs(&mut self, disks: &mut dyn DisksMut, path: &str) -> Result<usize> {
        if let Some(i) = self.filesystems.iter().position(|f| f.path == path) {
            return Ok(i);
        }
        if !self.logs.is_empty() {
            return Err(refuse("the pool's intent logs are to be replayed first"));
        }
        let disks: &mut dyn Disks = &mut *disks;
        if let Some(obstacle) = dataset_obstacles(&self.pool, disks, path)?.first() {
            return Err(refuse(obstacle));
        }
        let (dirs, dataset) = self.pool.dsl_chain(disks, path)?;
        let info = self.pool.filesystem(disks, path)?;
        // Every dataset descends from the pool's origin snapshot (transaction group 1);
        // a later one is a real snapshot, whose blocks must not be freed.
        let held_until = le64(&self.pool.mos_object(disks, dataset)?.bonus, 16);
        let record = self.pool.property(disks, &dirs, "recordsize")?.unwrap_or(RECORD_MAX as u64) as usize;
        // Compression 2 is "off"; whatever else is asked for, we store lz4 (any reader
        // reads it, the pointer says what was done).
        let compress = self.pool.property(disks, &dirs, "compression")? != Some(2);
        let set = Set::open(&info.os);
        self.filesystems.push(OpenFs { path: path.to_string(), dataset, dirs, set, info, usage: Usage::default(), compress, record, held_until, gone: Vec::new(), unflushed: 0, before: BTreeMap::new() });
        Ok(self.filesystems.len() - 1)
    }

    fn fs(&mut self, fs: usize) -> Result<&mut OpenFs> {
        self.filesystems.get_mut(fs).ok_or(Error::Io("no such open file system".into()))
    }

    /// The object `path` names in open file system `fs`, as changed so far.
    pub fn lookup(&mut self, disks: &mut dyn DisksMut, fs: usize, path: &str) -> Result<u64> {
        let fs = self.fs(fs)?;
        let mut object = fs.info.root;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            object = fs.entry(&mut *disks, object, part)?.ok_or(Error::Io(format!("no {part:?} in {path:?}")))? & 0xFFFF_FFFF_FFFF;
        }
        Ok(object)
    }

    /// The attributes of `object` as changed so far (what a mount answers `stat` with
    /// while a transaction group is open: a reader of the pool on disk would not see
    /// what is not committed yet).
    pub fn stat(&mut self, disks: &mut dyn DisksMut, fs: usize, object: u64) -> Result<crate::pool::Stat> {
        use crate::pool::{Kind, Stat};
        let fs = self.fs(fs)?;
        let bonus = fs.set.object(&mut *disks, object)?.dnode.bonus.clone();
        let mode = fs.get(&bonus, "ZPL_MODE")?;
        let kind = match mode & 0o170000 {
            S_IFREG => Kind::File,
            S_IFDIR => Kind::Dir,
            S_IFLNK => Kind::Symlink,
            _ => Kind::Other,
        };
        let mtime = fs.range(&bonus, "ZPL_MTIME")?.map_or((0, 0), |r| (le64(&bonus[r.clone()], 0), le64(&bonus[r], 8)));
        Ok(Stat { object, kind, size: fs.get(&bonus, "ZPL_SIZE")?, mode: (mode & 0o7777) as u32, mtime, links: fs.get(&bonus, "ZPL_LINKS")? })
    }

    /// Who owns `object`: user and group id.
    pub fn owner(&mut self, disks: &mut dyn DisksMut, fs: usize, object: u64) -> Result<(u64, u64)> {
        let fs = self.fs(fs)?;
        let bonus = fs.set.object(&mut *disks, object)?.dnode.bonus.clone();
        Ok((fs.get(&bonus, "ZPL_UID")?, fs.get(&bonus, "ZPL_GID")?))
    }

    /// Whether anything was changed since the last commit.
    pub fn changed(&self) -> bool {
        self.filesystems.iter().any(|f| !f.before.is_empty() || !f.gone.is_empty() || f.unflushed != 0)
    }

    /// Let go of what reads have brought into memory, when nothing was changed since the
    /// last commit (a mount that is only read for a long time would otherwise keep every
    /// object it ever looked at). Returns whether it did.
    pub fn forget_reads(&mut self, disks: &mut dyn DisksMut) -> Result<bool> {
        if self.changed() {
            return Ok(false);
        }
        self.reopen_filesystems(disks)?;
        Ok(true)
    }

    /// The entries of folder `object` as changed so far.
    pub fn read_dir(&mut self, disks: &mut dyn DisksMut, fs: usize, object: u64) -> Result<Vec<crate::pool::DirEntry>> {
        use crate::pool::{DirEntry, Kind};
        let fs = self.fs(fs)?;
        let folder = fs.set.object(&mut *disks, object)?;
        if folder.dnode.object_type != dmu::OT_DIRECTORY {
            return Err(Error::Io("not a folder".into()));
        }
        let (size, max) = (folder.dnode.block_size, folder.dnode.max_block);
        let entries = zap::entries_from(max, &mut |id| folder.read(&mut *disks, id * size as u64, size))?;
        Ok(entries
            .into_iter()
            .map(|e| {
                let kind = match e.number() >> 60 {
                    8 => Kind::File,
                    4 => Kind::Dir,
                    10 => Kind::Symlink,
                    _ => Kind::Other,
                };
                DirEntry { object: e.number() & 0xFFFF_FFFF_FFFF, name: e.name, kind }
            })
            .collect())
    }

    /// Up to `len` bytes of file `object` from `offset`, as changed so far (fewer at its
    /// end).
    pub fn read_file(&mut self, disks: &mut dyn DisksMut, fs: usize, object: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        let fs = self.fs(fs)?;
        let file = fs.set.object(&mut *disks, object)?;
        if file.dnode.object_type != dmu::OT_PLAIN_FILE || file.dnode.bonus_type != dmu::OT_SA {
            return Err(Error::Io("not a file".into()));
        }
        let bonus = file.dnode.bonus.clone();
        let size = fs.get(&bonus, "ZPL_SIZE")?;
        let len = (len as u64).min(size.saturating_sub(offset)) as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        let file = fs.set.object(&mut *disks, object)?;
        let data = file.read(&mut *disks, offset, len)?;
        file.forget_clean_data();
        Ok(data)
    }

    /// Where symbolic link `object` points.
    pub fn read_link(&mut self, disks: &mut dyn DisksMut, fs: usize, object: u64) -> Result<String> {
        let fs = self.fs(fs)?;
        let bonus = fs.set.object(&mut *disks, object)?.dnode.bonus.clone();
        let target = fs.range(&bonus, "ZPL_SYMLINK")?.ok_or(Error::Io("not a symbolic link".into()))?;
        Ok(String::from_utf8_lossy(&bonus[target]).into_owned())
    }

    /// Create an empty file `name` in folder `parent`; returns its object number.
    pub fn create_file(&mut self, disks: &mut dyn DisksMut, fs: usize, parent: u64, name: &str, mode: u32, uid: u64, gid: u64, now: Time) -> Result<u64> {
        let txg = self.txg;
        let fs = self.fs(fs)?;
        if fs.entry(&mut *disks, parent, name)?.is_some() {
            return Err(Error::Io(format!("{name:?} exists already")));
        }
        let id = fs.make(&mut *disks, txg, parent, false, mode as u64, uid, gid, now, None)?;
        fs.link(&mut *disks, parent, name, 8 << 60 | id, now)?;
        Ok(id)
    }

    /// Create the symbolic link `name` in folder `parent`, pointing at `target`.
    pub fn symlink(&mut self, disks: &mut dyn DisksMut, fs: usize, parent: u64, name: &str, target: &str, uid: u64, gid: u64, now: Time) -> Result<u64> {
        let txg = self.txg;
        let fs = self.fs(fs)?;
        if target.is_empty() || target.contains('\0') {
            return Err(Error::Io("not a link target".into()));
        }
        if fs.entry(&mut *disks, parent, name)?.is_some() {
            return Err(Error::Io(format!("{name:?} exists already")));
        }
        let id = fs.make(&mut *disks, txg, parent, false, 0o777, uid, gid, now, Some(target.as_bytes()))?;
        fs.link(&mut *disks, parent, name, 10 << 60 | id, now)?;
        Ok(id)
    }

    /// Give file `object` one more name: `name` in folder `parent` (a hard link).
    pub fn hard_link(&mut self, disks: &mut dyn DisksMut, fs: usize, object: u64, parent: u64, name: &str, now: Time) -> Result<()> {
        let fs = self.fs(fs)?;
        let mut bonus = fs.object(&mut *disks, object)?.dnode.bonus.clone();
        let kind = match fs.get(&bonus, "ZPL_MODE")? & 0o170000 {
            S_IFREG => 8u64,
            S_IFLNK => 10,
            S_IFDIR => return Err(Error::Io("a folder has one name only".into())),
            _ => return Err(Error::Unsupported("linking this kind of file".into())),
        };
        fs.link(&mut *disks, parent, name, kind << 60 | object, now)?;
        let links = fs.get(&bonus, "ZPL_LINKS")?;
        fs.set_words(&mut bonus, "ZPL_LINKS", &[links + 1])?;
        fs.set_words(&mut bonus, "ZPL_PARENT", &[parent])?;
        fs.set_words(&mut bonus, "ZPL_CTIME", &[now.0, now.1])?;
        fs.set.object(&mut *disks, object)?.dnode.bonus = bonus;
        Ok(())
    }

    /// Change `object`'s permission bits, owner, group or times. Only files and folders
    /// whose access list is the plain one that follows from the mode are changed here.
    pub fn set_attributes(&mut self, disks: &mut dyn DisksMut, fs: usize, object: u64, change: Change, now: Time) -> Result<()> {
        let fs = self.fs(fs)?;
        let file = fs.object(&mut *disks, object)?;
        let has_spill = file.has_spill();
        let mut bonus = file.dnode.bonus.clone();
        if let Some(mode) = change.mode {
            let (old, flags) = (fs.get(&bonus, "ZPL_MODE")?, fs.get(&bonus, "ZPL_FLAGS")?);
            let aces = fs.range(&bonus, "ZPL_DACL_ACES")?.ok_or(Error::Unsupported("a file without an access list in its attributes".into()))?;
            // (An access list set by hand, or POSIX ACLs kept as extended attributes,
            // would have to follow the mode: not built.)
            if flags & FLAG_ACL_TRIVIAL == 0 || fs.get(&bonus, "ZPL_DACL_COUNT")? != 3 || aces.len() != 24 {
                return Err(Error::Unsupported("changing the mode of a file with an access list of its own".into()));
            }
            if has_spill || fs.range(&bonus, "ZPL_XATTR")?.is_some_and(|r| le64(&bonus[r], 0) != 0) || fs.range(&bonus, "ZPL_DXATTR")?.is_some() {
                return Err(Error::Unsupported("changing the mode of a file with extended attributes (it may carry a POSIX ACL)".into()));
            }
            let mode = mode as u64 & 0o7777;
            bonus[aces].copy_from_slice(&trivial_acl(mode, old & 0o170000 == S_IFDIR)?);
            fs.set_words(&mut bonus, "ZPL_MODE", &[old & 0o170000 | mode])?;
            let flags = if mode & 0o111 == 0o111 { flags | FLAG_NO_EXECS_DENIED } else { flags & !FLAG_NO_EXECS_DENIED };
            fs.set_words(&mut bonus, "ZPL_FLAGS", &[flags])?;
        }
        for (name, id) in [("ZPL_UID", change.uid), ("ZPL_GID", change.gid)] {
            if let Some(id) = id {
                // Ids above 32 bits are another domain's (kept in a table we do not write).
                if id > u32::MAX as u64 {
                    return Err(Error::Unsupported("an owner from another identity domain".into()));
                }
                fs.set_words(&mut bonus, name, &[id])?;
            }
        }
        for (name, time) in [("ZPL_ATIME", change.atime), ("ZPL_MTIME", change.mtime)] {
            if let Some(time) = time {
                fs.set_words(&mut bonus, name, &[time.0, time.1])?;
            }
        }
        fs.set_words(&mut bonus, "ZPL_CTIME", &[now.0, now.1])?;
        fs.set.object(&mut *disks, object)?.dnode.bonus = bonus;
        Ok(())
    }

    /// Write `data` at byte `offset` of file `object`, growing it as needed.
    pub fn write_file(&mut self, disks: &mut dyn DisksMut, fs: usize, object: u64, offset: u64, data: &[u8], now: Time) -> Result<()> {
        let index = fs;
        let fs = self.fs(fs)?;
        let record = fs.record;
        let file = fs.object(&mut *disks, object)?;
        if file.dnode.object_type != dmu::OT_PLAIN_FILE || file.dnode.bonus_type != dmu::OT_SA {
            return Err(Error::Io("not a file".into()));
        }
        let mut bonus = file.dnode.bonus.clone();
        let size = fs.get(&bonus, "ZPL_SIZE")?;
        let end = offset.checked_add(data.len() as u64).ok_or(Error::Io("beyond any file size".into()))?.max(size);
        // A file of one block has a block just large enough (in 512s) until it outgrows a
        // record; from then on every block is a record.
        let file = fs.set.object(&mut *disks, object)?;
        if file.dnode.max_block == 0 && file.dnode.block_size < record {
            let wanted = if end as usize > record { record } else { (end as usize).next_multiple_of(512).max(512) };
            if wanted > file.dnode.block_size {
                file.set_block_size(&mut *disks, wanted)?;
            }
        }
        file.write(&mut *disks, offset, data)?;
        fs.set_words(&mut bonus, "ZPL_SIZE", &[end])?;
        fs.set_words(&mut bonus, "ZPL_MTIME", &[now.0, now.1])?;
        fs.set_words(&mut bonus, "ZPL_CTIME", &[now.0, now.1])?;
        let flags = fs.get(&bonus, "ZPL_FLAGS")?;
        fs.set_words(&mut bonus, "ZPL_FLAGS", &[flags | FLAG_ARCHIVE | FLAG_AV_MODIFIED])?;
        fs.set.object(&mut *disks, object)?.dnode.bonus = bonus;
        // File contents go to disk as they arrive, a few megabytes at a time.
        fs.unflushed += data.len();
        if fs.unflushed >= FLUSH_BYTES {
            self.flush_data(disks, index)?;
        }
        Ok(())
    }

    /// Write the file contents changed so far in file system `fs` to disk (into free
    /// space: they belong to the pool only once the transaction group commits).
    pub fn flush_data(&mut self, disks: &mut dyn DisksMut, fs: usize) -> Result<()> {
        let fs = self.filesystems.get_mut(fs).ok_or(Error::Io("no such open file system".into()))?;
        let mut ctx = Sync { disks: &mut *disks, pool: &self.pool, alloc: &mut self.alloc, txg: self.txg, mos: false, lz4: self.lz4, compress_data: fs.compress, raw: false, held_until: fs.held_until, clones: &mut self.clones, unshared: &mut self.unshared, usage: fs.usage };
        fs.set.flush_file_data(&mut ctx)?;
        fs.usage = ctx.usage;
        fs.unflushed = 0;
        Ok(())
    }

    /// Bytes of blocks held in memory for file system `fs` (for tests of the bound).
    #[doc(hidden)]
    pub fn cached_bytes(&self, fs: usize) -> usize {
        self.filesystems.get(fs).map_or(0, |f| f.set.cached_bytes())
    }

    /// Create an empty folder `name` in folder `parent`; returns its object number.
    pub fn mkdir(&mut self, disks: &mut dyn DisksMut, fs: usize, parent: u64, name: &str, mode: u32, uid: u64, gid: u64, now: Time) -> Result<u64> {
        let txg = self.txg;
        let fs = self.fs(fs)?;
        if fs.entry(&mut *disks, parent, name)?.is_some() {
            return Err(Error::Io(format!("{name:?} exists already")));
        }
        let id = fs.make(&mut *disks, txg, parent, true, mode as u64, uid, gid, now, None)?;
        fs.link(&mut *disks, parent, name, 4 << 60 | id, now)?;
        Ok(id)
    }

    /// Remove file `name` from folder `parent`. The file's space is freed when its last
    /// name goes.
    pub fn remove_file(&mut self, disks: &mut dyn DisksMut, fs: usize, parent: u64, name: &str, now: Time) -> Result<()> {
        let txg = self.txg;
        let fs = self.fs(fs)?;
        let value = fs.entry(&mut *disks, parent, name)?.ok_or(Error::Io(format!("no {name:?}")))?;
        if value >> 60 == 4 {
            return Err(Error::Io(format!("{name:?} is a folder")));
        }
        let id = value & 0xFFFF_FFFF_FFFF;
        let file = fs.object(&mut *disks, id)?;
        let mut bonus = file.dnode.bonus.clone();
        if fs.range(&bonus, "ZPL_XATTR")?.is_some_and(|r| le64(&bonus[r], 0) != 0) {
            return Err(Error::Unsupported("removing a file with extended attributes".into()));
        }
        let links = fs.get(&bonus, "ZPL_LINKS")?;
        fs.unlink(&mut *disks, parent, name, now)?;
        if links > 1 {
            fs.set_words(&mut bonus, "ZPL_LINKS", &[links - 1])?;
            fs.set_words(&mut bonus, "ZPL_CTIME", &[now.0, now.1])?;
            fs.set.object(&mut *disks, id)?.dnode.bonus = bonus;
        } else {
            fs.set.delete(&mut *disks, id, txg)?;
            fs.gone.push(id);
        }
        Ok(())
    }

    /// Remove the empty folder `name` from folder `parent`.
    pub fn rmdir(&mut self, disks: &mut dyn DisksMut, fs: usize, parent: u64, name: &str, now: Time) -> Result<()> {
        let txg = self.txg;
        let fs = self.fs(fs)?;
        let value = fs.entry(&mut *disks, parent, name)?.ok_or(Error::Io(format!("no {name:?}")))?;
        if value >> 60 != 4 {
            return Err(Error::Io(format!("{name:?} is not a folder")));
        }
        let id = value & 0xFFFF_FFFF_FFFF;
        let folder = fs.object(&mut *disks, id)?;
        let bonus = folder.dnode.bonus.clone();
        if folder.dnode.object_type != dmu::OT_DIRECTORY {
            return Err(Error::Unsupported("removing this kind of folder".into()));
        }
        if fs.get(&bonus, "ZPL_SIZE")? > 2 {
            return Err(Error::Io(format!("{name:?} is not empty")));
        }
        if fs.range(&bonus, "ZPL_XATTR")?.is_some_and(|r| le64(&bonus[r], 0) != 0) {
            return Err(Error::Unsupported("removing a folder with extended attributes".into()));
        }
        fs.unlink(&mut *disks, parent, name, now)?;
        fs.set.delete(&mut *disks, id, txg)?;
        fs.gone.push(id);
        Ok(())
    }

    /// Move `name` of folder `parent` to `new_name` in folder `new_parent` (the same
    /// folder to only rename). A name that exists there already is an error: nothing is
    /// replaced.
    pub fn rename(&mut self, disks: &mut dyn DisksMut, fs: usize, parent: u64, name: &str, new_parent: u64, new_name: &str, now: Time) -> Result<()> {
        let fs = self.fs(fs)?;
        let value = fs.entry(&mut *disks, parent, name)?.ok_or(Error::Io(format!("no {name:?}")))?;
        if fs.entry(&mut *disks, new_parent, new_name)?.is_some() {
            return Err(Error::Io(format!("{new_name:?} exists already")));
        }
        let id = value & 0xFFFF_FFFF_FFFF;
        if value >> 60 == 4 && new_parent != parent {
            // A folder cannot move into itself or anything below itself.
            let mut up = new_parent;
            for _ in 0..4096 {
                if up == id {
                    return Err(Error::Io(format!("{name:?} cannot move into itself")));
                }
                let bonus = fs.object(&mut *disks, up)?.dnode.bonus.clone();
                let above = fs.get(&bonus, "ZPL_PARENT")?;
                if above == up {
                    break;
                }
                up = above;
            }
        }
        fs.unlink(&mut *disks, parent, name, now)?;
        fs.link(&mut *disks, new_parent, new_name, value, now)?;
        let mut bonus = fs.object(&mut *disks, id)?.dnode.bonus.clone();
        fs.set_words(&mut bonus, "ZPL_PARENT", &[new_parent])?;
        fs.set_words(&mut bonus, "ZPL_CTIME", &[now.0, now.1])?;
        fs.set.object(&mut *disks, id)?.dnode.bonus = bonus;
        Ok(())
    }

    /// Set extended attribute `name` (with its namespace, as in `user.note`) of `object`.
    pub fn set_xattr(&mut self, disks: &mut dyn DisksMut, fs: usize, object: u64, name: &str, value: &[u8], now: Time) -> Result<()> {
        self.fs(fs)?.change_xattr(&mut *disks, object, name, Some(value), now)
    }

    /// Remove extended attribute `name` of `object`.
    pub fn remove_xattr(&mut self, disks: &mut dyn DisksMut, fs: usize, object: u64, name: &str, now: Time) -> Result<()> {
        self.fs(fs)?.change_xattr(&mut *disks, object, name, None, now)
    }

    /// Set file `object`'s size: cut it, or let it end in a hole.
    pub fn truncate(&mut self, disks: &mut dyn DisksMut, fs: usize, object: u64, size: u64, now: Time) -> Result<()> {
        let txg = self.txg;
        let fs = self.fs(fs)?;
        let record = fs.record;
        let file = fs.object(&mut *disks, object)?;
        if file.dnode.object_type != dmu::OT_PLAIN_FILE {
            return Err(Error::Io("not a file".into()));
        }
        let mut bonus = file.dnode.bonus.clone();
        // A file of one block that is not a full record cannot be longer than that
        // block (OpenZFS refuses to read beyond it): growing the file grows the block.
        if file.dnode.max_block == 0 && file.dnode.block_size < record {
            let wanted = if size as usize > record { record } else { (size as usize).next_multiple_of(512).max(512) };
            if wanted > file.dnode.block_size {
                file.set_block_size(&mut *disks, wanted)?;
            }
        }
        let block = file.dnode.block_size as u64;
        if size < fs.get(&bonus, "ZPL_SIZE")? {
            let file = fs.set.object(&mut *disks, object)?;
            file.truncate(&mut *disks, size.div_ceil(block), txg)?;
            // What is left of the last block beyond the new end reads as zeros.
            if size % block != 0 && size / block <= file.dnode.max_block {
                file.write(&mut *disks, size, &vec![0u8; (block - size % block) as usize])?;
            }
        }
        fs.set_words(&mut bonus, "ZPL_SIZE", &[size])?;
        fs.set_words(&mut bonus, "ZPL_MTIME", &[now.0, now.1])?;
        fs.set_words(&mut bonus, "ZPL_CTIME", &[now.0, now.1])?;
        fs.set.object(&mut *disks, object)?.dnode.bonus = bonus;
        Ok(())
    }

    /// Replay the intent logs of a pool opened with `open_crashed`: every change that
    /// was promised durable (fsync, synchronous writes) before the machine stopped is
    /// made, in order, as OpenZFS makes it at its next mount; the logs are then empty and
    /// their blocks free. Nothing is on disk until the next `commit`. Returns the number
    /// of records replayed. A record of a kind that is not handled fails the whole
    /// replay: the pool is then left for OpenZFS.
    pub fn replay_logs(&mut self, disks: &mut dyn DisksMut, now: Time) -> Result<usize> {
        let mut done = 0;
        for (name, log, allocated) in core::mem::take(&mut self.logs) {
            let fs = self.open_fs(disks, &name)?;
            for record in &log.records {
                self.replay(disks, fs, record, now).map_err(|e| match e {
                    Error::Unsupported(what) => Error::Unsupported(format!("replaying {name:?}'s intent log ({}): {what}", crate::zil::describe(record))),
                    other => other,
                })?;
                done += 1;
            }
            // The log is spent: its header empties, and what the space maps held of its
            // blocks is freed (the rest was only kept from being handed out meanwhile).
            self.fs(fs)?.set.clear_intent_log();
            for dva in &allocated {
                self.alloc.free(&self.pool, &mut *disks, dva, false)?;
            }
        }
        Ok(done)
    }

    fn replay(&mut self, disks: &mut dyn DisksMut, fs: usize, record: &crate::zil::Record, now: Time) -> Result<()> {
        use crate::zil::*;
        let w = |i: usize| record.word(i);
        match record.kind {
            TX_CREATE | TX_MKDIR | TX_SYMLINK => {
                let (parent, object, mode) = (w(0)?, w(1)? & 0xFFFF_FFFF_FFFF, w(2)?);
                if w(1)? >> 56 != 0 {
                    return Err(Error::Unsupported("a large dnode".into()));
                }
                let kind = match (record.kind, mode & 0o170000) {
                    (TX_CREATE, S_IFREG) => 8u64,
                    (TX_MKDIR, S_IFDIR) => 4,
                    (TX_SYMLINK, S_IFLNK) => 10,
                    _ => return Err(Error::Unsupported(format!("creating a file of mode {mode:o}"))),
                };
                let names = record.names(9, if kind == 10 { 2 } else { 1 })?;
                let txg = self.txg;
                let fs = self.fs(fs)?;
                if fs.entry(&mut *disks, parent, &names[0])?.is_some() {
                    return Err(Error::Corrupt("intent log: a file to create exists already"));
                }
                let logged = Some((object, w(5)?, (w(6)?, w(7)?)));
                let id = fs.make_as(&mut *disks, txg, parent, kind == 4, mode, w(3)?, w(4)?, now, names.get(1).map(|t| t.as_bytes()), logged)?;
                fs.link(&mut *disks, parent, &names[0], kind << 60 | id, now)
            }
            TX_REMOVE => self.remove_file(disks, fs, w(0)?, &record.names(1, 1)?[0], now),
            TX_RMDIR => self.rmdir(disks, fs, w(0)?, &record.names(1, 1)?[0], now),
            TX_LINK => self.hard_link(disks, fs, w(1)?, w(0)?, &record.names(2, 1)?[0], now),
            TX_RENAME => {
                let names = record.names(2, 2)?;
                // A rename replaces what has the new name.
                if let Some(old) = self.fs(fs)?.entry(&mut *disks, w(1)?, &names[1])? {
                    match old >> 60 {
                        4 => self.rmdir(disks, fs, w(1)?, &names[1], now)?,
                        _ => self.remove_file(disks, fs, w(1)?, &names[1], now)?,
                    }
                }
                self.rename(disks, fs, w(0)?, &names[0], w(1)?, &names[1], now)
            }
            TX_WRITE => {
                let (object, offset, length) = (w(0)?, w(1)?, w(2)? as usize);
                let pointer = crate::blkptr::BlkPtr::parse(record.body.get(32..160).ok_or(Error::Corrupt("intent log: a write record cut short"))?)?;
                // The data is in the record, or (a large write) in a block of its own.
                let data = if pointer.is_hole() { 160usize.checked_add(length).and_then(|end| record.body.get(160..end)).ok_or(Error::Corrupt("intent log: a write without its data"))?.to_vec() } else { pointer.read(&mut *disks)? };
                if data.len() < length {
                    return Err(Error::Corrupt("intent log: a write longer than its data"));
                }
                self.write_file(disks, fs, object, offset, &data[..length], now)
            }
            TX_TRUNCATE => {
                if w(2)? != 0 {
                    return Err(Error::Unsupported("freeing a range inside a file".into()));
                }
                self.truncate(disks, fs, w(0)?, w(1)?, now)
            }
            TX_SETATTR => {
                // The mask's bits: mode 1, owner 2, group 4, size 8, access time 16,
                // modification time 32 (and, ignored here, "the times were given").
                let mask = w(1)?;
                if mask >> 31 & 1 != 0 || mask & !0xFFFF != 0 {
                    return Err(Error::Unsupported("setting optional attributes".into()));
                }
                if mask & 8 != 0 {
                    self.truncate(disks, fs, w(0)?, w(5)?, now)?;
                }
                let change = Change {
                    mode: (mask & 1 != 0).then_some(w(2)? as u32),
                    uid: (mask & 2 != 0).then_some(w(3)?),
                    gid: (mask & 4 != 0).then_some(w(4)?),
                    atime: (mask & 16 != 0).then_some((w(6)?, w(7)?)),
                    mtime: (mask & 32 != 0).then_some((w(8)?, w(9)?)),
                };
                self.set_attributes(disks, fs, w(0)?, change, now)
            }
            other => Err(Error::Unsupported(format!("record kind {other}"))),
        }
    }

    /// Write every open file system's changes and hang the new object sets into the
    /// pool's dataset records (part of a commit, before the meta object set is written).
    pub(crate) fn sync_filesystems(&mut self, disks: &mut dyn DisksMut) -> Result<()> {
        for i in 0..self.filesystems.len() {
            let fs = &mut self.filesystems[i];
            let mut ctx = Sync { disks: &mut *disks, pool: &self.pool, alloc: &mut self.alloc, txg: self.txg, mos: false, lz4: self.lz4, compress_data: fs.compress, raw: false, held_until: fs.held_until, clones: &mut self.clones, unshared: &mut self.unshared, usage: fs.usage };
            let root = fs.sync(&mut ctx)?;
            fs.usage = ctx.usage;
            let (dataset, usage) = (fs.dataset, fs.usage);
            // The dataset record: the new root, and the space it now refers to (all of
            // it unique to the dataset: it has no snapshot).
            let mut bonus = self.pool.mos_object(&mut *disks, dataset)?.bonus;
            bonus[128..256].copy_from_slice(&root.encode()?);
            for (at, delta) in [(72, usage.used), (80, usage.compressed), (88, usage.uncompressed), (96, usage.used)] {
                let v = (le64(&bonus, at) as i64 + delta).max(0) as u64;
                bonus[at..at + 8].copy_from_slice(&v.to_le_bytes());
            }
            self.mos.object(&mut *disks, dataset)?.dnode.bonus = bonus;
        }
        Ok(())
    }

    /// After a commit: every open file system continues from what is on disk.
    pub(crate) fn reopen_filesystems(&mut self, disks: &mut dyn DisksMut) -> Result<()> {
        for fs in self.filesystems.iter_mut() {
            fs.info = self.pool.filesystem(&mut *disks, &fs.path)?;
            fs.set = fs.set.reopened(&fs.info.os);
            fs.usage = Usage::default();
            fs.before.clear();
            fs.gone.clear();
            fs.unflushed = 0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acl_matches_what_openzfs_writes() {
        // Bytes read from files OpenZFS made (tools/fixtures/zfs-base.sh): a file after
        // chmod 640, a file made 0666, a folder made 0777, a folder made 0755.
        let hex = |s: &str| (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect::<Vec<u8>>();
        assert_eq!(trivial_acl(0o640, false).unwrap(), hex("000000109f011e0000004020890012000000004088001200"));
        assert_eq!(trivial_acl(0o666, false).unwrap(), hex("000000109f011e00000040208f001200000000408f001200"));
        assert_eq!(trivial_acl(0o777, true).unwrap(), hex("00000010ff011e0000004020ef00120000000040ef001200"));
        assert_eq!(trivial_acl(0o755, true).unwrap(), hex("00000010ff011e0000004020a900120000000040a9001200"));
        // The group or others above the owner would need deny entries.
        assert!(trivial_acl(0o077, false).is_err());
        assert!(trivial_acl(0o604, false).is_err());
    }
}

#[cfg(test)]
mod xattr_tests {
    use super::*;

    #[test]
    fn xattrs_pack_as_openzfs_packs_them() {
        // Bytes read from files OpenZFS set attributes on (setfattr): one, two, and a
        // one-byte value under a name of eight letters.
        let hex = |s: &str| (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect::<Vec<u8>>();
        let one = hex("010100000000000000000001000000280000002800000009757365722e6e6f74650000000000000a0000000568656c6c6f0000000000000000000000");
        let two = hex("010100000000000000000001000000280000002800000009757365722e6e6f74650000000000000a0000000568656c6c6f00000000000028000000280000000b757365722e7365636f6e64000000000a0000000501020304050000000000000000000000");
        let dir = hex("010100000000000000000001000000200000002800000008757365722e6469720000000a00000001760000000000000000000000");
        let note = ("user.note".to_string(), b"hello".to_vec());
        assert_eq!(pack_xattrs(&[note.clone()]), one);
        assert_eq!(pack_xattrs(&[note.clone(), ("user.second".to_string(), vec![1, 2, 3, 4, 5])]), two);
        assert_eq!(pack_xattrs(&[("user.dir".to_string(), b"v".to_vec())]), dir);
        assert_eq!(unpack_xattrs(&two).unwrap(), [note, ("user.second".to_string(), vec![1, 2, 3, 4, 5])]);
        assert_eq!(unpack_xattrs(&pack_xattrs(&[])).unwrap(), []);
        assert!(unpack_xattrs(&two[..50]).is_err());
    }
}
