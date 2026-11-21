//! A pool opened for reading: its newest consistent root, its datasets by name, and a
//! dataset's files and folders (the ZFS POSIX layer).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::blkptr::BlkPtr;
use crate::dmu::{self, Dnode, ObjSet};
use crate::label::{LABEL_BYTES, Label};
use crate::{Disks, Error, Result, le64, zap};

/// Features a pool may need "for read" that this reader handles.
const READABLE: [&str; 3] = ["com.delphix:hole_birth", "com.delphix:embedded_data", "com.klarasystems:vdev_zaps_v2"];
const SA_MAGIC: u32 = 0x2F_505A;

pub struct Pool {
    pub name: String,
    pub guid: u64,
    /// The transaction group of the root in use.
    pub txg: u64,
    mos: ObjSet,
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
    os: ObjSet,
    pub root: u64,
    /// System-attribute numbers of the ones read here: mode, size, mtime, links
    /// (None for a file system older than system attributes).
    attrs: [Option<u16>; 4],
    /// Layout number -> the attributes of the layout, in order, with their lengths
    /// (0: variable).
    layouts: Vec<(u64, Vec<(u16, u16)>)>,
}

impl Pool {
    /// Open the pool whose vdev 0 `disks` serves: every disk's label must name the same
    /// pool, and the root is the newest uberblock whose block passes its checksum.
    pub fn open(disks: &mut dyn Disks) -> Result<Pool> {
        let mut raw = vec![0u8; LABEL_BYTES];
        disks.read(0, 0, &mut raw)?;
        let label = Label::parse(&raw)?;
        if label.vdev_id != 0 {
            return Err(Error::Corrupt("the first disk is not the pool's vdev 0"));
        }
        for f in &label.features_for_read {
            if !READABLE.contains(&f.as_str()) {
                return Err(Error::Unsupported(format!("the pool needs {f} to be read")));
            }
        }
        let mut uberblocks = label.uberblocks(&raw);
        for vdev in 1..label.vdev_children {
            let mut other = vec![0u8; LABEL_BYTES];
            disks.read(vdev, 0, &mut other)?;
            let l = Label::parse(&other)?;
            if l.pool_guid != label.pool_guid || l.vdev_id != vdev {
                return Err(Error::Corrupt("a disk belongs to another pool, or is in the wrong place"));
            }
            uberblocks.extend(l.uberblocks(&other));
        }
        uberblocks.sort_by(|a, b| b.txg.cmp(&a.txg));
        uberblocks.dedup_by_key(|u| u.txg);
        let mut last = Error::Corrupt("no uberblock");
        for ub in uberblocks.iter().take(8) {
            match ObjSet::open(disks, &ub.root) {
                Ok(mos) => return Ok(Pool { name: label.pool, guid: label.pool_guid, txg: ub.txg, mos }),
                Err(e) => last = e,
            }
        }
        Err(last)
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
        let mut fs = Fs { os, root, attrs: [None; 4], layouts: Vec::new() };
        if let Some(sa) = find("SA_ATTRS") {
            let sa = fs.os.object(disks, sa)?;
            let sa_entries = zap::entries(disks, &sa)?;
            let object = |name: &str| sa_entries.iter().find(|e| e.name == name).map(|e| e.number()).ok_or(Error::Corrupt("file system: attribute tables missing"));
            // The registry: name -> number (low 16 bits), length (bits 24..40).
            let registry_dnode = fs.os.object(disks, object("REGISTRY")?)?;
            let registry = zap::entries(disks, &registry_dnode)?;
            let lengths: Vec<(u16, u16)> = registry.iter().map(|e| (e.number() as u16, (e.number() >> 24) as u16)).collect();
            for (slot, name) in ["ZPL_MODE", "ZPL_SIZE", "ZPL_MTIME", "ZPL_LINKS"].iter().enumerate() {
                fs.attrs[slot] = registry.iter().find(|e| e.name == *name).map(|e| e.number() as u16);
            }
            // The layouts: number -> attribute numbers in order.
            let layouts_dnode = fs.os.object(disks, object("LAYOUTS")?)?;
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
                return Ok(bonus.get(at..at + len));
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
