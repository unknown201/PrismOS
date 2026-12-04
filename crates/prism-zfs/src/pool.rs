//! A pool opened for reading: its newest consistent root, its datasets by name, and a
//! dataset's files and folders (the ZFS POSIX layer).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::blkptr::BlkPtr;
use crate::dmu::{self, Dnode, ObjSet};
use crate::label::{LABEL_BYTES, Label, Uberblock, Value, find, nvlist};
use crate::{Disks, Error, Result, le64, zap};

/// Features a pool may need "for read" that this reader handles.
const READABLE: [&str; 3] = ["com.delphix:hole_birth", "com.delphix:embedded_data", "com.klarasystems:vdev_zaps_v2"];
const SA_MAGIC: u32 = 0x2F_505A;

pub struct Pool {
    pub name: String,
    pub guid: u64,
    /// The transaction group of the root in use.
    pub txg: u64,
    /// The uberblock in use, and every disk's label (by vdev id).
    pub uberblock: Uberblock,
    pub labels: Vec<Label>,
    pub(crate) mos: ObjSet,
}

/// What a directory entry or a path names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub object: u64,
    pub kind: Kind,
}

/// A file's or folder's attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    pub object: u64,
    pub kind: Kind,
    pub size: u64,
    pub mode: u32,
    /// Modification time: seconds and nanoseconds since 1970.
    pub mtime: (u64, u64),
    pub links: u64,
}

/// A file system dataset.
pub struct Fs {
    pub(crate) os: ObjSet,
    pub root: u64,
    /// System-attribute numbers of the ones read here: mode, size, mtime, links, symlink
    /// target (None for a file system older than system attributes).
    pub(crate) attrs: [Option<u16>; 5],
    /// Every registered attribute: name, number, length (0: variable).
    pub registry: Vec<(String, u16, u16)>,
    /// Layout number -> the attributes of the layout, in order, with their lengths
    /// (0: variable).
    pub layouts: Vec<(u64, Vec<(u16, u16)>)>,
    /// The object holding the layouts (0: a file system without system attributes).
    pub layouts_object: u64,
}

impl Pool {
    /// Open the pool whose vdev 0 `disks` serves: every disk's label must name the same
    /// pool, and the root is the newest uberblock whose block passes its checksum.
    /// A vdev's label: the first of its two front labels whose configuration passes its
    /// checksum (labels are rewritten one pair after the other, so a crash can tear one
    /// of the two), with the label's bytes and where on the disk it lies.
    fn front_label(disks: &mut dyn Disks, vdev: u64) -> Result<(Label, Vec<u8>, u64)> {
        let mut last = Error::Corrupt("label: neither front label is whole");
        for at in [0, LABEL_BYTES as u64] {
            let mut raw = vec![0u8; LABEL_BYTES];
            disks.read(vdev, at, &mut raw)?;
            if !crate::label::tail_verifies(&raw[crate::label::CONFIG_AT..crate::label::CONFIG_AT + crate::label::CONFIG_BYTES], at + crate::label::CONFIG_AT as u64) {
                continue;
            }
            match Label::parse(&raw) {
                Ok(label) => return Ok((label, raw, at)),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    pub fn open(disks: &mut dyn Disks) -> Result<Pool> {
        let (label, raw, at) = Pool::front_label(disks, 0)?;
        if label.vdev_id != 0 {
            return Err(Error::Corrupt("the first disk is not the pool's vdev 0"));
        }
        for f in &label.features_for_read {
            if !READABLE.contains(&f.as_str()) {
                return Err(Error::Unsupported(format!("the pool needs {f} to be read")));
            }
        }
        let mut uberblocks = label.uberblocks(&raw, at);
        let mut labels = alloc::vec![label.clone()];
        for vdev in 1..label.vdev_children {
            let (l, other, at) = Pool::front_label(disks, vdev)?;
            if l.pool_guid != label.pool_guid || l.vdev_id != vdev {
                return Err(Error::Corrupt("a disk belongs to another pool, or is in the wrong place"));
            }
            uberblocks.extend(l.uberblocks(&other, at));
            labels.push(l);
        }
        uberblocks.sort_by(|a, b| b.txg.cmp(&a.txg));
        uberblocks.dedup_by_key(|u| u.txg);
        let mut last = Error::Corrupt("no uberblock");
        for ub in uberblocks.iter().take(8) {
            match ObjSet::open(disks, &ub.root) {
                Ok(mos) => {
                    let mut pool = Pool { name: label.pool, guid: label.pool_guid, txg: ub.txg, uberblock: ub.clone(), labels, mos };
                    pool.read_config(disks)?;
                    return Ok(pool);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// The pool's configuration as the MOS holds it (the labels carry a copy of most of
    /// it): a packed name/value list in object `config`.
    pub fn config(&self, disks: &mut dyn Disks) -> Result<Vec<(String, Value)>> {
        let object = self.number(disks, 1, "config")?.ok_or(Error::Corrupt("the pool has no configuration object"))?;
        let dnode = self.mos.object(disks, object)?;
        let size = le64(dnode.bonus.get(..8).ok_or(Error::Corrupt("configuration: no size"))?, 0) as usize;
        if size > 1 << 24 {
            return Err(Error::Corrupt("configuration: an impossible size"));
        }
        nvlist(&dnode.read(disks, 0, size)?)
    }

    /// Check the labels against the MOS configuration, and take from it what labels do
    /// not carry (each vdev's own table).
    fn read_config(&mut self, disks: &mut dyn Disks) -> Result<()> {
        let config = self.config(disks)?;
        let Some(Value::List(tree)) = find(&config, "vdev_tree") else { return Err(Error::Corrupt("configuration: no vdev tree")) };
        let Some(Value::Lists(children)) = find(tree, "children") else { return Err(Error::Corrupt("configuration: no vdevs")) };
        if children.len() != self.labels.len() {
            return Err(Error::Corrupt("configuration: the labels name a different number of vdevs"));
        }
        let number = |list: &[(String, Value)], name: &str| match find(list, name) {
            Some(Value::U64(v)) => *v,
            _ => 0,
        };
        for child in children {
            let label = self.labels.get_mut(number(child, "id") as usize).ok_or(Error::Corrupt("configuration: a vdev the labels do not have"))?;
            if number(child, "metaslab_array") != label.metaslab_array || number(child, "metaslab_shift") != label.metaslab_shift as u64 || number(child, "ashift") != label.ashift as u64 {
                return Err(Error::Corrupt("configuration: a label disagrees with the pool about its vdev"));
            }
            // A vdev can have grown since its label was written; the MOS is the newer.
            label.asize = number(child, "asize");
            label.top_zap = number(child, "com.delphix:vdev_zap_top");
        }
        Ok(())
    }

    /// Object `id` of the pool's meta object set.
    pub fn mos_object(&self, disks: &mut dyn Disks, id: u64) -> Result<Dnode> {
        self.mos.object(disks, id)
    }

    /// The entries of the MOS table (ZAP) object `id`; object 1 is the pool's directory.
    pub fn table(&self, disks: &mut dyn Disks, id: u64) -> Result<Vec<zap::Entry>> {
        let dnode = self.mos.object(disks, id)?;
        zap::entries(disks, &dnode)
    }

    /// The pool's features that are in use (reference count above zero), by the table
    /// they are in: needed to read the pool at all, or only to write it.
    pub fn active_features(&self, disks: &mut dyn Disks) -> Result<(Vec<String>, Vec<String>)> {
        let mut out = (Vec::new(), Vec::new());
        for (name, into) in [("features_for_read", &mut out.0), ("features_for_write", &mut out.1)] {
            if let Some(object) = self.number(disks, 1, name)? {
                into.extend(self.table(disks, object)?.into_iter().filter(|e| e.number() > 0).map(|e| e.name));
            }
        }
        Ok(out)
    }

    fn number(&self, disks: &mut dyn Disks, zap_object: u64, name: &str) -> Result<Option<u64>> {
        let dnode = self.mos.object(disks, zap_object)?;
        Ok(zap::lookup(disks, &dnode, name)?.map(|e| e.number()))
    }

    /// The DSL directory object of dataset `path` ("" is the pool's root dataset,
    /// "skydrive" its child of that name, "a/b" a grandchild).
    fn dsl_dir(&self, disks: &mut dyn Disks, path: &str) -> Result<Dnode> {
        let mut object = self.number(disks, 1, "root_dataset")?.ok_or(Error::Corrupt("the pool has no root dataset"))?;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            let dir = self.mos.object(disks, object)?;
            let children = le64(dir.bonus.get(32..40).ok_or(Error::Corrupt("dataset directory: short"))?, 0);
            object = self.number(disks, children, part)?.ok_or(Error::Io(format!("no dataset {part:?}")))?;
        }
        let dir = self.mos.object(disks, object)?;
        if dir.bonus_type != dmu::OT_DSL_DIR || dir.bonus.len() < 40 {
            return Err(Error::Corrupt("not a dataset directory"));
        }
        Ok(dir)
    }

    /// The directory objects from dataset `path`'s own up to the root dataset's, and its
    /// dataset object.
    pub fn dsl_chain(&self, disks: &mut dyn Disks, path: &str) -> Result<(Vec<u64>, u64)> {
        let mut object = self.number(disks, 1, "root_dataset")?.ok_or(Error::Corrupt("the pool has no root dataset"))?;
        let mut chain = vec![object];
        for part in path.split('/').filter(|p| !p.is_empty()) {
            let dir = self.mos.object(disks, object)?;
            let children = le64(dir.bonus.get(32..40).ok_or(Error::Corrupt("dataset directory: short"))?, 0);
            object = self.number(disks, children, part)?.ok_or(Error::Io(format!("no dataset {part:?}")))?;
            chain.push(object);
        }
        chain.reverse();
        let dir = self.mos.object(disks, chain[0])?;
        if dir.bonus_type != dmu::OT_DSL_DIR || dir.bonus.len() < 144 {
            return Err(Error::Corrupt("not a dataset directory"));
        }
        Ok((chain, le64(&dir.bonus, 8)))
    }

    /// The pool's size and what is used of it, in bytes: the allocatable space of its
    /// top-level vdevs, and what the root dataset directory accounts for (every dataset,
    /// snapshot and the pool's own metadata).
    pub fn space(&self, disks: &mut dyn Disks) -> Result<(u64, u64)> {
        let total = self.labels.iter().map(|l| l.asize).sum();
        let (chain, _) = self.dsl_chain(disks, "")?;
        let root = self.mos.object(disks, chain[0])?;
        Ok((total, le64(&root.bonus, 40)))
    }

    /// The value of numeric property `name` as it applies to the dataset whose directory
    /// chain (own first, root last) is `dirs`: the nearest one set, None if none is.
    pub fn property(&self, disks: &mut dyn Disks, dirs: &[u64], name: &str) -> Result<Option<u64>> {
        for dir in dirs {
            let bonus = self.mos.object(disks, *dir)?.bonus;
            let props = le64(bonus.get(80..88).ok_or(Error::Corrupt("dataset directory: short"))?, 0);
            if props != 0 {
                if let Some(e) = self.table(disks, props)?.into_iter().find(|e| e.name == name && e.width == 8) {
                    return Ok(Some(e.number()));
                }
            }
        }
        Ok(None)
    }

    /// Every dataset of the pool at its current (head) state: its name ("" is the root
    /// dataset), its directory object and its dataset object.
    pub fn head_datasets(&self, disks: &mut dyn Disks) -> Result<Vec<(String, u64, u64)>> {
        let root = self.number(disks, 1, "root_dataset")?.ok_or(Error::Corrupt("the pool has no root dataset"))?;
        let mut out = Vec::new();
        let mut todo = vec![(String::new(), root)];
        while let Some((name, object)) = todo.pop() {
            let dir = self.mos.object(disks, object)?;
            if dir.bonus_type != dmu::OT_DSL_DIR || dir.bonus.len() < 40 {
                return Err(Error::Corrupt("not a dataset directory"));
            }
            if le64(&dir.bonus, 8) != 0 {
                out.push((name.clone(), object, le64(&dir.bonus, 8)));
            }
            for child in self.table(disks, le64(&dir.bonus, 32))? {
                if !child.name.starts_with('$') {
                    let path = if name.is_empty() { child.name.clone() } else { format!("{name}/{}", child.name) };
                    todo.push((path, child.number()));
                }
            }
            if out.len() + todo.len() > 100_000 {
                return Err(Error::Corrupt("dataset directories loop"));
            }
        }
        Ok(out)
    }

    /// The object set of dataset object `dataset` (a file system's or a volume's).
    pub fn dataset_objset(&self, disks: &mut dyn Disks, dataset: u64) -> Result<ObjSet> {
        let dataset = self.mos.object(disks, dataset)?;
        if dataset.bonus_type != dmu::OT_DSL_DATASET || dataset.bonus.len() < 256 {
            return Err(Error::Corrupt("not a dataset"));
        }
        ObjSet::open(disks, &BlkPtr::parse(&dataset.bonus[128..])?)
    }

    /// The names of the datasets directly under `path`.
    pub fn datasets(&self, disks: &mut dyn Disks, path: &str) -> Result<Vec<String>> {
        let dir = self.dsl_dir(disks, path)?;
        let children = self.mos.object(disks, le64(&dir.bonus, 32))?;
        Ok(zap::entries(disks, &children)?.into_iter().map(|e| e.name).filter(|n| !n.starts_with('$')).collect())
    }

    /// Open the file system dataset `path` at its current (head) state.
    pub fn filesystem(&self, disks: &mut dyn Disks, path: &str) -> Result<Fs> {
        let dir = self.dsl_dir(disks, path)?;
        let dataset = self.mos.object(disks, le64(&dir.bonus, 8))?;
        if dataset.bonus_type != dmu::OT_DSL_DATASET || dataset.bonus.len() < 256 {
            return Err(Error::Corrupt("not a dataset"));
        }
        let os = ObjSet::open(disks, &BlkPtr::parse(&dataset.bonus[128..])?)?;
        if os.kind != 2 {
            return Err(Error::Unsupported(format!("dataset {path:?} is not a file system (a volume?)")));
        }
        Fs::open(disks, os)
    }
}

impl Fs {
    fn open(disks: &mut dyn Disks, os: ObjSet) -> Result<Fs> {
        let master = os.object(disks, 1)?;
        let entries = zap::entries(disks, &master)?;
        let find = |name: &str| entries.iter().find(|e| e.name == name).map(|e| e.number());
        let root = find("ROOT").ok_or(Error::Corrupt("file system: no root folder"))?;
        let mut fs = Fs { os, root, attrs: [None; 5], registry: Vec::new(), layouts: Vec::new(), layouts_object: 0 };
        if let Some(sa) = find("SA_ATTRS") {
            let sa = fs.os.object(disks, sa)?;
            let sa_entries = zap::entries(disks, &sa)?;
            let object = |name: &str| sa_entries.iter().find(|e| e.name == name).map(|e| e.number()).ok_or(Error::Corrupt("file system: attribute tables missing"));
            // The registry: name -> number (low 16 bits), length (bits 24..40).
            let registry_dnode = fs.os.object(disks, object("REGISTRY")?)?;
            let registry = zap::entries(disks, &registry_dnode)?;
            let lengths: Vec<(u16, u16)> = registry.iter().map(|e| (e.number() as u16, (e.number() >> 24) as u16)).collect();
            for (slot, name) in ["ZPL_MODE", "ZPL_SIZE", "ZPL_MTIME", "ZPL_LINKS", "ZPL_SYMLINK"].iter().enumerate() {
                fs.attrs[slot] = registry.iter().find(|e| e.name == *name).map(|e| e.number() as u16);
            }
            fs.registry = registry.iter().map(|e| (e.name.clone(), e.number() as u16, (e.number() >> 24) as u16)).collect();
            // The layouts: number -> attribute numbers in order.
            fs.layouts_object = object("LAYOUTS")?;
            let layouts_dnode = fs.os.object(disks, fs.layouts_object)?;
            for e in zap::entries(disks, &layouts_dnode)? {
                let Ok(number) = e.name.parse::<u64>() else { continue };
                let attrs = e.values.iter().map(|a| (*a as u16, lengths.iter().find(|l| l.0 == *a as u16).map_or(0, |l| l.1))).collect();
                fs.layouts.push((number, attrs));
            }
        }
        Ok(fs)
    }

    /// The bytes of system attribute `attr` in a dnode's bonus area.
    fn attribute<'a>(&self, bonus: &'a [u8], attr: u16) -> Result<Option<&'a [u8]>> {
        Ok(self.attribute_range(bonus, attr)?.and_then(|r| bonus.get(r)))
    }

    /// Where system attribute `attr` lies in a bonus area (None: its layout lacks it).
    pub(crate) fn attribute_range(&self, bonus: &[u8], attr: u16) -> Result<Option<core::ops::Range<usize>>> {
        if bonus.len() < 8 || u32::from_le_bytes(bonus[0..4].try_into().unwrap()) != SA_MAGIC {
            return Err(Error::Corrupt("file: no attributes"));
        }
        let info = u16::from_le_bytes([bonus[4], bonus[5]]);
        let (layout, header) = ((info & 0x3FF) as u64, (info >> 10) as usize * 8);
        let attrs = &self.layouts.iter().find(|l| l.0 == layout).ok_or(Error::Corrupt("file: unknown attribute layout"))?.1;
        // Variable-length attributes take their lengths from the header, in order.
        let (mut at, mut variable) = (header, 0);
        for &(number, fixed) in attrs {
            let len = if fixed != 0 {
                fixed as usize
            } else {
                let l = bonus.get(6 + variable * 2..8 + variable * 2).ok_or(Error::Corrupt("file: attribute lengths short"))?;
                variable += 1;
                (u16::from_le_bytes([l[0], l[1]]) as usize).next_multiple_of(8)
            };
            if number == attr {
                return Ok(Some(at..at + len));
            }
            at += len;
        }
        Ok(None)
    }

    /// The attributes of object `object`.
    pub fn stat(&self, disks: &mut dyn Disks, object: u64) -> Result<Stat> {
        let dnode = self.os.object(disks, object)?;
        self.stat_of(object, &dnode)
    }

    fn stat_of(&self, object: u64, dnode: &Dnode) -> Result<Stat> {
        let (mode, size, mtime, links) = if dnode.bonus_type == dmu::OT_ZNODE {
            // The fixed layout of file systems older than system attributes.
            let b = dnode.bonus.get(..104).ok_or(Error::Corrupt("file: short attributes"))?;
            (le64(b, 72), le64(b, 80), (le64(b, 16), le64(b, 24)), le64(b, 96))
        } else if dnode.bonus_type == dmu::OT_SA {
            let number = |slot: usize, at: usize| -> Result<u64> {
                let Some(attr) = self.attrs[slot] else { return Ok(0) };
                Ok(self.attribute(&dnode.bonus, attr)?.and_then(|b| b.get(at..at + 8)).map_or(0, |b| le64(b, 0)))
            };
            (number(0, 0)?, number(1, 0)?, (number(2, 0)?, number(2, 8)?), number(3, 0)?)
        } else {
            return Err(Error::Corrupt("not a file or folder"));
        };
        let kind = match mode & 0o170000 {
            0o100000 => Kind::File,
            0o040000 => Kind::Dir,
            0o120000 => Kind::Symlink,
            _ => Kind::Other,
        };
        Ok(Stat { object, kind, size, mode: (mode & 0o7777) as u32, mtime, links })
    }

    /// Where symbolic link `object` points.
    pub fn readlink(&self, disks: &mut dyn Disks, object: u64) -> Result<String> {
        let dnode = self.os.object(disks, object)?;
        let st = self.stat_of(object, &dnode)?;
        if st.kind != Kind::Symlink {
            return Err(Error::Io("not a symbolic link".into()));
        }
        let len = st.size as usize;
        let target = if dnode.bonus_type == dmu::OT_SA {
            // The target is a variable-length attribute beside the others; one too long
            // for the dnode lives in a spill block, which is not read.
            let attr = self.attrs[4].ok_or(Error::Corrupt("file system: no symlink attribute"))?;
            // By its start and the link's length: the attribute's padding to 8 bytes may
            // lie past the bonus area's recorded length.
            match self.attribute_range(&dnode.bonus, attr)?.and_then(|r| dnode.bonus.get(r.start..r.start + len)) {
                Some(b) => b.to_vec(),
                None => return Err(Error::Unsupported("a symbolic link whose target is in a spill block".into())),
            }
        } else {
            // Before system attributes: after the fixed attributes when it fits, else the
            // link's first data block.
            match dnode.bonus.get(264..264 + len) {
                Some(b) => b.to_vec(),
                None => dnode.read(disks, 0, len)?,
            }
        };
        Ok(String::from_utf8_lossy(&target).into_owned())
    }

    /// The entries of folder `object`.
    pub fn read_dir(&self, disks: &mut dyn Disks, object: u64) -> Result<Vec<DirEntry>> {
        let dnode = self.os.object(disks, object)?;
        if dnode.object_type != dmu::OT_DIRECTORY {
            return Err(Error::Io("not a folder".into()));
        }
        Ok(zap::entries(disks, &dnode)?
            .into_iter()
            .map(|e| {
                // The value's top four bits are the entry's type (as in d_type).
                let kind = match e.number() >> 60 {
                    8 => Kind::File,
                    4 => Kind::Dir,
                    10 => Kind::Symlink,
                    _ => Kind::Other,
                };
                let object = e.number() & 0xFFFF_FFFF_FFFF;
                DirEntry { name: e.name, object, kind }
            })
            .collect())
    }

    /// Object `object` as it is on disk (for inspection).
    pub fn dnode(&self, disks: &mut dyn Disks, object: u64) -> Result<Dnode> {
        self.os.object(disks, object)
    }

    /// The extended attributes of `object` that are kept with its system attributes
    /// (`xattr=sa`), by name. Those kept as files in a hidden folder (`xattr=dir`, the
    /// older form) are not read here.
    pub fn xattrs(&self, disks: &mut dyn Disks, object: u64) -> Result<Vec<(String, Vec<u8>)>> {
        let dnode = self.os.object(disks, object)?;
        let Some(attr) = self.registry.iter().find(|r| r.0 == "ZPL_DXATTR").map(|r| r.1) else { return Ok(Vec::new()) };
        if dnode.bonus_type != dmu::OT_SA {
            return Ok(Vec::new());
        }
        if let Some(packed) = self.attribute(&dnode.bonus, attr)? {
            return crate::zpl::unpack_xattrs(packed);
        }
        // Attributes that do not fit the dnode are in its spill block.
        if let Some(spill) = dnode.spill()? {
            let block = spill.read(disks)?;
            if let Some(range) = self.attribute_lengths(&block)?.into_iter().find(|a| a.0 == attr).map(|a| a.1) {
                return crate::zpl::unpack_xattrs(&block[range]);
            }
        }
        Ok(Vec::new())
    }

    /// Every attribute of a system-attribute area (a bonus area or a spill block): its
    /// number and where its bytes are (exactly, without padding).
    pub(crate) fn attribute_lengths(&self, area: &[u8]) -> Result<Vec<(u16, core::ops::Range<usize>)>> {
        if area.len() < 8 || u32::from_le_bytes(area[0..4].try_into().unwrap()) != SA_MAGIC {
            return Err(Error::Corrupt("file: no attributes"));
        }
        let info = u16::from_le_bytes([area[4], area[5]]);
        let (layout, header) = ((info & 0x3FF) as u64, (info >> 10) as usize * 8);
        let attrs = &self.layouts.iter().find(|l| l.0 == layout).ok_or(Error::Corrupt("file: unknown attribute layout"))?.1;
        let (mut at, mut variable, mut out) = (header, 0, Vec::new());
        for &(number, fixed) in attrs {
            let len = if fixed != 0 {
                fixed as usize
            } else {
                let l = area.get(6 + variable * 2..8 + variable * 2).ok_or(Error::Corrupt("file: attribute lengths short"))?;
                variable += 1;
                u16::from_le_bytes([l[0], l[1]]) as usize
            };
            if at + len > area.len() {
                return Err(Error::Corrupt("file: attributes beyond their area"));
            }
            out.push((number, at..at + len));
            at += len.next_multiple_of(8);
        }
        Ok(out)
    }

    /// Every system attribute in an object's bonus area, by its registered name, with
    /// its bytes (for inspection and surveys).
    pub fn attributes(&self, bonus: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
        Ok(self.attribute_lengths(bonus)?.into_iter().map(|(number, range)| (self.registry.iter().find(|r| r.1 == number).map_or(format!("#{number}"), |r| r.0.clone()), bonus[range].to_vec())).collect())
    }

    /// One more than the highest object number the dataset can have.
    pub fn object_count(&self) -> u64 {
        self.os.meta.max_block.saturating_add(1).saturating_mul((self.os.meta.block_size / dmu::DNODE_BYTES) as u64)
    }

    /// The dataset's accounting object `which` (0: space and objects per user, 1: per
    /// group, 2: per project), if the object set has it.
    pub fn accounting(&self, which: usize) -> Result<Option<Dnode>> {
        match self.os.phys.get(1024 + which * 512..1536 + which * 512) {
            Some(raw) if which < 3 => Dnode::parse(raw),
            _ => Ok(None),
        }
    }

    /// The object `path` names, from the root ("" or "/" is the root itself).
    pub fn lookup(&self, disks: &mut dyn Disks, path: &str) -> Result<u64> {
        let mut object = self.root;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            object = self.read_dir(disks, object)?.into_iter().find(|e| e.name == part).ok_or(Error::Io(format!("no {part:?} in {path:?}")))?.object;
        }
        Ok(object)
    }

    /// Up to `len` bytes of file `object` from byte `offset` (fewer at its end).
    pub fn read(&self, disks: &mut dyn Disks, object: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        let dnode = self.os.object(disks, object)?;
        let size = self.stat_of(object, &dnode)?.size;
        if dnode.object_type != dmu::OT_PLAIN_FILE {
            return Err(Error::Io("not a file".into()));
        }
        let len = (len as u64).min(size.saturating_sub(offset)) as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        dnode.read(disks, offset, len)
    }
}
