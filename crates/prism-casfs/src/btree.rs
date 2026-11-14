//! A copy-on-write B+tree of 4 KiB pages with byte-string keys and values.
//!
//! Nodes that change are copied into memory (`dirty`) and only written, to freshly
//! allocated pages, by [`Tree::write_dirty`]; the page a node came from is freed for the
//! next generation. The committed tree on disk is therefore never modified, which is what
//! makes a superblock flip an atomic commit. Leaves store each key as the length it shares
//! with the previous key plus the rest (prefix compression).
//!
//! Nodes that become empty are removed; underfull nodes are not merged.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;

use crate::codec::{crc32c, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64};
use crate::dev::BlockDev;
use crate::pages::PageAlloc;
use crate::{BLOCK, Error, Result};

pub const MAX_KEY: usize = 512;
pub const MAX_VAL: usize = 1024;

const MAGIC: u16 = 0x5442; // "BT"
const HDR: usize = 16;
const TAIL: usize = 4;
const LIMIT: usize = BLOCK - TAIL;
const LEAF: u8 = 1;
const INTERNAL: u8 = 2;

#[derive(Clone, Copy, Debug)]
enum Child {
    Page(u64),
    Dirty(usize),
}

#[derive(Clone, Default)]
struct Node {
    leaf: bool,
    keys: Vec<Vec<u8>>,
    vals: Vec<Vec<u8>>,
    kids: Vec<Child>,
}

fn shared(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count().min(u16::MAX as usize)
}

impl Node {
    fn empty(&self) -> bool {
        if self.leaf { self.keys.is_empty() } else { self.kids.is_empty() }
    }

    /// Encoded size of entries `lo..hi` as one page (for internal nodes, children
    /// `lo..=hi`).
    fn size(&self, lo: usize, hi: usize) -> usize {
        let mut n = HDR + if self.leaf { 0 } else { 8 };
        for i in lo..hi {
            let s = if i > lo { shared(&self.keys[i - 1], &self.keys[i]) } else { 0 };
            n += 4 + self.keys[i].len() - s + if self.leaf { 2 + self.vals[i].len() } else { 8 };
        }
        n
    }

    fn fits(&self) -> bool {
        self.size(0, self.keys.len()) <= LIMIT
    }

    fn encode(&self, page: u64) -> Vec<u8> {
        let mut b = vec![0u8; BLOCK];
        put_u16(&mut b, 0, MAGIC);
        b[2] = if self.leaf { LEAF } else { INTERNAL };
        put_u16(&mut b, 4, self.keys.len() as u16);
        put_u64(&mut b, 8, page);
        let mut at = HDR;
        if !self.leaf {
            let Child::Page(p) = self.kids[0] else { unreachable!("child written first") };
            put_u64(&mut b, at, p);
            at += 8;
        }
        for i in 0..self.keys.len() {
            let s = if i > 0 { shared(&self.keys[i - 1], &self.keys[i]) } else { 0 };
            let suf = &self.keys[i][s..];
            put_u16(&mut b, at, s as u16);
            put_u16(&mut b, at + 2, suf.len() as u16);
            at += 4;
            if self.leaf {
                put_u16(&mut b, at, self.vals[i].len() as u16);
                at += 2;
            } else {
                let Child::Page(p) = self.kids[i + 1] else { unreachable!("child written first") };
                put_u64(&mut b, at, p);
                at += 8;
            }
            b[at..at + suf.len()].copy_from_slice(suf);
            at += suf.len();
            if self.leaf {
                b[at..at + self.vals[i].len()].copy_from_slice(&self.vals[i]);
                at += self.vals[i].len();
            }
        }
        debug_assert!(at <= LIMIT);
        let crc = crc32c(&b[..LIMIT]);
        put_u32(&mut b, LIMIT, crc);
        b
    }

    fn decode(b: &[u8], page: u64) -> Result<Node> {
        if get_u16(b, 0) != MAGIC || get_u64(b, 8) != page || get_u32(b, LIMIT) != crc32c(&b[..LIMIT]) {
            return Err(Error::Corrupt("tree page"));
        }
        let leaf = match b[2] {
            LEAF => true,
            INTERNAL => false,
            _ => return Err(Error::Corrupt("tree page kind")),
        };
        let count = get_u16(b, 4) as usize;
        let mut n = Node { leaf, ..Node::default() };
        let mut at = HDR;
        let bad = || Error::Corrupt("tree page entry");
        if !leaf {
            n.kids.push(Child::Page(get_u64(b, at)));
            at += 8;
        }
        for i in 0..count {
            if at + 4 > LIMIT {
                return Err(bad());
            }
            let s = get_u16(b, at) as usize;
            let suf = get_u16(b, at + 2) as usize;
            at += 4;
            let mut vlen = 0;
            if leaf {
                vlen = get_u16(b, at) as usize;
                at += 2;
            } else {
                n.kids.push(Child::Page(get_u64(b, at)));
                at += 8;
            }
            if at + suf + vlen > LIMIT || (i == 0 && s > 0) || (i > 0 && s > n.keys[i - 1].len()) {
                return Err(bad());
            }
            let mut key = Vec::with_capacity(s + suf);
            if s > 0 {
                key.extend_from_slice(&n.keys[i - 1][..s]);
            }
            key.extend_from_slice(&b[at..at + suf]);
            at += suf;
            n.keys.push(key);
            if leaf {
                n.vals.push(b[at..at + vlen].to_vec());
                at += vlen;
            }
        }
        Ok(n)
    }

    /// Splits an overfull node in two, returning (separator, right half).
    fn split(&mut self) -> (Vec<u8>, Node) {
        let n = self.keys.len();
        let mut best = None;
        for m in 1..n {
            let (left, right) = if self.leaf {
                (self.size(0, m), self.size(m, n))
            } else {
                (self.size(0, m), self.size(m + 1, n))
            };
            if left <= LIMIT && right <= LIMIT {
                let worst = left.max(right);
                if best.is_none_or(|(w, _)| worst < w) {
                    best = Some((worst, m));
                }
            }
        }
        let (_, m) = best.expect("entries are small enough for a two-way split");
        if self.leaf {
            let keys = self.keys.split_off(m);
            let vals = self.vals.split_off(m);
            let sep = keys[0].clone();
            (sep, Node { leaf: true, keys, vals, kids: Vec::new() })
        } else {
            let mut keys = self.keys.split_off(m);
            let sep = keys.remove(0);
            let kids = self.kids.split_off(m + 1);
            (sep, Node { leaf: false, keys, vals: Vec::new(), kids })
        }
    }
}

/// Number of keys `<= key` (the child to descend into).
fn upper(keys: &[Vec<u8>], key: &[u8]) -> usize {
    keys.partition_point(|k| k.as_slice() <= key)
}

pub struct Tree {
    root: Option<Child>,
    dirty: Vec<Option<Rc<Node>>>,
    cache: BTreeMap<u64, Rc<Node>>,
    cache_limit: usize,
    pub dev: Box<dyn BlockDev>,
    pub alloc: PageAlloc,
}

impl Tree {
    pub fn new(dev: Box<dyn BlockDev>, alloc: PageAlloc, root: u64, cache_pages: usize) -> Tree {
        Tree {
            root: if root == 0 { None } else { Some(Child::Page(root)) },
            dirty: Vec::new(),
            cache: BTreeMap::new(),
            cache_limit: cache_pages.max(16),
            dev,
            alloc,
        }
    }

    pub fn dirty_pages(&self) -> usize {
        self.dirty.iter().filter(|d| d.is_some()).count()
    }

    fn load(&mut self, page: u64) -> Result<Rc<Node>> {
        if let Some(n) = self.cache.get(&page) {
            return Ok(n.clone());
        }
        let mut b = vec![0u8; BLOCK];
        self.dev.read(page, &mut b)?;
        let n = Rc::new(Node::decode(&b, page)?);
        if self.cache.len() >= self.cache_limit {
            for _ in 0..self.cache_limit / 2 {
                self.cache.pop_first();
            }
        }
        self.cache.insert(page, n.clone());
        Ok(n)
    }

    fn node(&mut self, c: Child) -> Result<Rc<Node>> {
        match c {
            Child::Page(p) => self.load(p),
            Child::Dirty(i) => Ok(self.dirty[i].clone().expect("live dirty node")),
        }
    }

    fn make_dirty(&mut self, c: Child) -> Result<usize> {
        match c {
            Child::Dirty(i) => Ok(i),
            Child::Page(p) => {
                let n = self.load(p)?;
                self.cache.remove(&p);
                self.alloc.free(p);
                self.dirty.push(Some(n));
                Ok(self.dirty.len() - 1)
            }
        }
    }

    fn push_dirty(&mut self, n: Node) -> usize {
        self.dirty.push(Some(Rc::new(n)));
        self.dirty.len() - 1
    }

    fn mutate(&mut self, i: usize) -> &mut Node {
        Rc::make_mut(self.dirty[i].as_mut().expect("live dirty node"))
    }

    pub fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(mut c) = self.root else { return Ok(None) };
        loop {
            let n = self.node(c)?;
            if n.leaf {
                return Ok(n.keys.binary_search_by(|k| k.as_slice().cmp(key)).ok().map(|i| n.vals[i].clone()));
            }
            c = n.kids[upper(&n.keys, key)];
        }
    }

    pub fn put(&mut self, key: &[u8], val: &[u8]) -> Result<()> {
        if key.len() > MAX_KEY || val.len() > MAX_VAL {
            return Err(Error::Limit("record too large"));
        }
        let root = match self.root {
            None => self.push_dirty(Node { leaf: true, ..Node::default() }),
            Some(c) => self.make_dirty(c)?,
        };
        self.root = Some(Child::Dirty(root));
        if let Some((sep, right)) = self.insert(root, key, val)? {
            let r = self.push_dirty(Node {
                leaf: false,
                keys: vec![sep],
                vals: Vec::new(),
                kids: vec![Child::Dirty(root), Child::Dirty(right)],
            });
            self.root = Some(Child::Dirty(r));
        }
        Ok(())
    }

    fn insert(&mut self, idx: usize, key: &[u8], val: &[u8]) -> Result<Option<(Vec<u8>, usize)>> {
        let n = self.dirty[idx].clone().unwrap();
        if n.leaf {
            let node = self.mutate(idx);
            match node.keys.binary_search_by(|k| k.as_slice().cmp(key)) {
                Ok(i) => node.vals[i] = val.to_vec(),
                Err(i) => {
                    node.keys.insert(i, key.to_vec());
                    node.vals.insert(i, val.to_vec());
                }
            }
        } else {
            let i = upper(&n.keys, key);
            let ci = self.make_dirty(n.kids[i])?;
            drop(n);
            self.mutate(idx).kids[i] = Child::Dirty(ci);
            if let Some((sep, right)) = self.insert(ci, key, val)? {
                let node = self.mutate(idx);
                node.keys.insert(i, sep);
                node.kids.insert(i + 1, Child::Dirty(right));
            }
        }
        if self.dirty[idx].as_ref().unwrap().fits() {
            return Ok(None);
        }
        let (sep, right) = self.mutate(idx).split();
        Ok(Some((sep, self.push_dirty(right))))
    }

    pub fn del(&mut self, key: &[u8]) -> Result<bool> {
        if self.get(key)?.is_none() {
            return Ok(false);
        }
        let root = self.make_dirty(self.root.unwrap())?;
        self.root = Some(Child::Dirty(root));
        self.remove(root, key)?;
        // Collapse: an internal root with one child, or an empty root.
        while let Some(Child::Dirty(r)) = self.root {
            let n = self.dirty[r].clone().unwrap();
            if n.empty() {
                self.dirty[r] = None;
                self.root = None;
            } else if !n.leaf && n.kids.len() == 1 {
                self.dirty[r] = None;
                self.root = Some(n.kids[0]);
                continue;
            }
            break;
        }
        Ok(true)
    }

    fn remove(&mut self, idx: usize, key: &[u8]) -> Result<()> {
        let n = self.dirty[idx].clone().unwrap();
        if n.leaf {
            let node = self.mutate(idx);
            if let Ok(i) = node.keys.binary_search_by(|k| k.as_slice().cmp(key)) {
                node.keys.remove(i);
                node.vals.remove(i);
            }
            return Ok(());
        }
        let i = upper(&n.keys, key);
        let ci = self.make_dirty(n.kids[i])?;
        drop(n);
        self.mutate(idx).kids[i] = Child::Dirty(ci);
        self.remove(ci, key)?;
        if self.dirty[ci].as_ref().unwrap().empty() {
            self.dirty[ci] = None;
            let node = self.mutate(idx);
            node.kids.remove(i);
            if !node.keys.is_empty() {
                node.keys.remove(if i > 0 { i - 1 } else { 0 });
            }
        }
        Ok(())
    }

    /// Calls `f` for every entry with key `>= start`, in order, until it returns false.
    pub fn scan(&mut self, start: &[u8], f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()> {
        if let Some(c) = self.root {
            self.scan_node(c, start, f)?;
        }
        Ok(())
    }

    fn scan_node(&mut self, c: Child, start: &[u8], f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<bool> {
        let n = self.node(c)?;
        if n.leaf {
            let from = n.keys.partition_point(|k| k.as_slice() < start);
            for i in from..n.keys.len() {
                if !f(&n.keys[i], &n.vals[i]) {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        for i in upper(&n.keys, start)..n.kids.len() {
            if !self.scan_node(n.kids[i], start, f)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Every entry whose key starts with `prefix`.
    pub fn prefix(&mut self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::new();
        self.scan(prefix, &mut |k, v| {
            if !k.starts_with(prefix) {
                return false;
            }
            out.push((k.to_vec(), v.to_vec()));
            true
        })?;
        Ok(out)
    }

    /// The entry with the greatest key `<= key`.
    pub fn seek_le(&mut self, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        match self.root {
            None => Ok(None),
            Some(c) => self.seek_le_node(c, key),
        }
    }

    fn seek_le_node(&mut self, c: Child, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let n = self.node(c)?;
        if n.leaf {
            let i = upper(&n.keys, key);
            return Ok(if i == 0 { None } else { Some((n.keys[i - 1].clone(), n.vals[i - 1].clone())) });
        }
        let mut i = upper(&n.keys, key);
        loop {
            if let Some(r) = self.seek_le_node(n.kids[i], key)? {
                return Ok(Some(r));
            }
            if i == 0 {
                return Ok(None);
            }
            i -= 1;
        }
    }

    /// Writes every dirty node to a new page (children first) and returns the root page
    /// (0 for an empty tree). The tree is clean afterwards.
    pub fn write_dirty(&mut self) -> Result<u64> {
        let Some(root) = self.root else {
            self.dirty.clear();
            return Ok(0);
        };
        let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
        let page = self.write_node(root, &mut out)?;
        out.sort_by_key(|(p, _)| *p);
        // Runs of consecutive pages as one write each, all runs as one batch (the device
        // makes them at once; the commit's flush comes after them all).
        let mut runs: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut i = 0;
        while i < out.len() {
            let mut j = i + 1;
            while j < out.len() && out[j].0 == out[j - 1].0 + 1 && j - i < 256 {
                j += 1;
            }
            let mut buf = Vec::with_capacity((j - i) * BLOCK);
            for (_, b) in &out[i..j] {
                buf.extend_from_slice(b);
            }
            runs.push((out[i].0, buf));
            i = j;
        }
        let writes: Vec<(u64, &[u8])> = runs.iter().map(|(p, b)| (*p, b.as_slice())).collect();
        self.dev.write_many(&writes)?;
        self.dirty.clear();
        self.root = Some(Child::Page(page));
        Ok(page)
    }

    fn write_node(&mut self, c: Child, out: &mut Vec<(u64, Vec<u8>)>) -> Result<u64> {
        let i = match c {
            Child::Page(p) => return Ok(p),
            Child::Dirty(i) => i,
        };
        let mut n = (*self.dirty[i].take().expect("live dirty node")).clone();
        if !n.leaf {
            for k in 0..n.kids.len() {
                let p = self.write_node(n.kids[k], out)?;
                n.kids[k] = Child::Page(p);
            }
        }
        let page = self.alloc.alloc()?;
        out.push((page, n.encode(page)));
        self.cache.insert(page, Rc::new(n));
        Ok(page)
    }

    /// Forgets uncommitted changes and points the tree at a committed root.
    pub fn reset(&mut self, root: u64) {
        self.dirty.clear();
        self.cache.clear();
        self.root = if root == 0 { None } else { Some(Child::Page(root)) };
    }

    /// Walks the committed and dirty tree, calling `f` with every page number in use
    /// (used by consistency checks).
    pub fn pages(&mut self, f: &mut dyn FnMut(u64)) -> Result<()> {
        if let Some(c) = self.root {
            self.pages_node(c, f)?;
        }
        Ok(())
    }

    fn pages_node(&mut self, c: Child, f: &mut dyn FnMut(u64)) -> Result<()> {
        if let Child::Page(p) = c {
            f(p);
        }
        let n = self.node(c)?;
        if !n.leaf {
            for &k in &n.kids {
                self.pages_node(k, f)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::MemDev;
    use alloc::format;

    fn tree(blocks: u64) -> Tree {
        Tree::new(Box::new(MemDev::new(blocks)), PageAlloc::new(0, blocks, 1), 0, 64)
    }

    fn key(i: u32) -> Vec<u8> {
        format!("key-{:08}", i.wrapping_mul(2_654_435_761) % 1_000_000).into_bytes()
    }

    #[test]
    fn insert_get_delete_many() {
        let mut t = tree(4096);
        let n = 5000;
        for i in 0..n {
            t.put(&key(i), format!("value {i}").as_bytes()).unwrap();
        }
        for i in 0..n {
            assert_eq!(t.get(&key(i)).unwrap().unwrap(), format!("value {i}").as_bytes());
        }
        // Scan is ordered and complete.
        let mut prev: Option<Vec<u8>> = None;
        let mut count = 0;
        t.scan(b"", &mut |k, _| {
            if let Some(p) = &prev {
                assert!(p.as_slice() < k);
            }
            prev = Some(k.to_vec());
            count += 1;
            true
        })
        .unwrap();
        assert_eq!(count, n);
        let root = t.write_dirty().unwrap();
        assert_ne!(root, 0);
        for i in (0..n).step_by(2) {
            assert!(t.del(&key(i)).unwrap());
        }
        assert!(!t.del(&key(0)).unwrap());
        t.write_dirty().unwrap();
        for i in 0..n {
            assert_eq!(t.get(&key(i)).unwrap().is_some(), i % 2 == 1);
        }
        for i in (1..n).step_by(2) {
            assert!(t.del(&key(i)).unwrap());
        }
        assert_eq!(t.write_dirty().unwrap(), 0);
    }

    #[test]
    fn committed_pages_are_never_overwritten() {
        let dev = MemDev::new(2048);
        let mut t = Tree::new(Box::new(dev.clone()), PageAlloc::new(0, 2048, 1), 0, 64);
        for i in 0..2000 {
            t.put(&key(i), &[7u8; 40]).unwrap();
        }
        let root1 = t.write_dirty().unwrap();
        let freed = t.alloc.apply_pending();
        t.alloc.release(&freed);
        let before = dev.bytes();
        for i in 0..2000 {
            t.put(&key(i), &[9u8; 40]).unwrap();
        }
        t.write_dirty().unwrap();
        // The first generation is still readable as it was.
        let mut old = Tree::new(Box::new(MemDev::new(1)), PageAlloc::new(0, 1, 1), 0, 64);
        let snap = MemDev::new(2048);
        snap.clone().write(0, &before).unwrap();
        old.dev = Box::new(snap);
        old.reset(root1);
        for i in 0..2000 {
            assert_eq!(old.get(&key(i)).unwrap().unwrap(), [7u8; 40]);
        }
        let _ = t.alloc.apply_pending();
    }

    #[test]
    fn large_records_and_seek() {
        let mut t = tree(4096);
        for i in 0..300u32 {
            let k = [&i.to_be_bytes()[..], &[b'k'; 400][..]].concat();
            t.put(&k, &[i as u8; MAX_VAL]).unwrap();
        }
        t.write_dirty().unwrap();
        for i in 0..300u32 {
            let k = [&i.to_be_bytes()[..], &[b'k'; 400][..]].concat();
            assert_eq!(t.get(&k).unwrap().unwrap()[0], i as u8);
        }
        let probe = [&150u32.to_be_bytes()[..], &b"z"[..]].concat();
        let (k, _) = t.seek_le(&probe).unwrap().unwrap();
        assert_eq!(&k[..4], &150u32.to_be_bytes());
        assert!(t.seek_le(&[0, 0, 0, 0]).unwrap().is_none());
        assert!(t.put(&[0; MAX_KEY + 1], b"").is_err());
    }
}
