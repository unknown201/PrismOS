//! The on-disk format and a write-through block cache over `blkd`.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, blk};
use prism_rt::{ipc, mem};

/// Whole blocks per bulk write to blkd (64 KiB).
const BOUNCE_BLOCKS: usize = blk::MAX_FRAME_SECTORS / SECTORS_PER_BLOCK as usize;

pub const BLOCK: usize = 4096;
const SECTORS_PER_BLOCK: u64 = (BLOCK / blk::SECTOR) as u64;
pub const INODES: u64 = 1024;
const INODE_SIZE: usize = 128;
const INODES_PER_BLOCK: u64 = (BLOCK / INODE_SIZE) as u64;
pub const ROOT_INO: u64 = 1;
pub const KIND_FILE: u32 = 1;
pub const KIND_DIR: u32 = 2;
const DIRECT: usize = 9; // 32 + 9 * 8 = 104; indirect at 104, double at 112, triple at 120
const PTRS_PER_BLOCK: u64 = (BLOCK / 8) as u64;
const DIRENT: usize = 64;
/// An entry holds 56 bytes of name; a longer name (an object's 62-digit digest) sets the
/// LONG bit in the kind byte and continues into the next 64-byte entry. Directories written
/// before long names existed read exactly as before.
const NAME_SHORT: usize = 56;
pub const NAME_MAX: usize = NAME_SHORT + DIRENT;
const LONG: u8 = 0x80;
/// (name, inode, kind, entry index, entries used)
type DirEntry = (String, u64, u32, usize, usize);
const MAGIC: &[u8; 8] = b"PRSMFS02";
/// Blocks kept in memory (write-through, so eviction never loses data).
const CACHE_BLOCKS: usize = 1024;

#[derive(Clone, Default)]
pub struct Inode {
    pub kind: u32,
    pub mode: u32,
    pub size: u64,
    pub mtime: u64,
    pub nlink: u32,
    pub direct: [u64; DIRECT],
    pub indirect: u64,
    pub dindirect: u64,
    pub tindirect: u64,
}

impl Inode {
    fn from_bytes(b: &[u8]) -> Inode {
        let w = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let mut i = Inode {
            kind: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            mode: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            size: w(8),
            mtime: w(16),
            nlink: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            ..Inode::default()
        };
        for (k, d) in i.direct.iter_mut().enumerate() {
            *d = w(32 + k * 8);
        }
        i.indirect = w(32 + DIRECT * 8);
        i.dindirect = w(40 + DIRECT * 8);
        i.tindirect = w(48 + DIRECT * 8);
        i
    }

    fn to_bytes(&self) -> [u8; INODE_SIZE] {
        let mut b = [0u8; INODE_SIZE];
        b[0..4].copy_from_slice(&self.kind.to_le_bytes());
        b[4..8].copy_from_slice(&self.mode.to_le_bytes());
        b[8..16].copy_from_slice(&self.size.to_le_bytes());
        b[16..24].copy_from_slice(&self.mtime.to_le_bytes());
        b[24..28].copy_from_slice(&self.nlink.to_le_bytes());
        for (k, d) in self.direct.iter().enumerate() {
            b[32 + k * 8..40 + k * 8].copy_from_slice(&d.to_le_bytes());
        }
        b[32 + DIRECT * 8..40 + DIRECT * 8].copy_from_slice(&self.indirect.to_le_bytes());
        b[40 + DIRECT * 8..48 + DIRECT * 8].copy_from_slice(&self.dindirect.to_le_bytes());
        b[48 + DIRECT * 8..56 + DIRECT * 8].copy_from_slice(&self.tindirect.to_le_bytes());
        b
    }
}

pub struct Disk {
    blk: CapSlot,
    pub total_blocks: u64,
    bitmap_block: u64,
    bitmap_blocks: u64,
    inode_block: u64,
    data_block: u64,
    cache: Vec<(u64, Vec<u8>)>,
    cache_next: usize,
    free_cache: Option<u64>,
    /// Bounce frame for bulk writes: (cap, mapped address).
    bounce: Option<(CapSlot, u64)>,
    /// Blocks written since the last `flush` (metadata and partial data blocks): they
    /// reach the disk once per request instead of once per update.
    dirty: Vec<(u64, Vec<u8>)>,
}

impl Disk {
    pub fn open(blk: CapSlot) -> Result<Disk, String> {
        let r = ipc::Message::new(blk::INFO).call(blk).map_err(|e| alloc::format!("blkd: {e:?}"))?;
        let sectors = r.word(3);
        if r.label() != 0 || sectors == 0 {
            return Err(String::from("no prism-data partition"));
        }
        let total_blocks = sectors / SECTORS_PER_BLOCK;
        let bitmap_blocks = total_blocks.div_ceil(8 * BLOCK as u64);
        let inode_blocks = INODES / INODES_PER_BLOCK;
        Ok(Disk {
            blk,
            total_blocks,
            bitmap_block: 1,
            bitmap_blocks,
            inode_block: 1 + bitmap_blocks,
            data_block: 1 + bitmap_blocks + inode_blocks,
            cache: Vec::new(),
            cache_next: 0,
            free_cache: None,
            bounce: mem::alloc_mapped((BOUNCE_BLOCKS * BLOCK) as u64 / 4096).ok(),
            dirty: Vec::new(),
        })
    }

    /// Write every dirty block, consecutive runs in one request each.
    pub fn flush(&mut self) -> Result<(), String> {
        if self.dirty.is_empty() {
            return Ok(());
        }
        let mut dirty = core::mem::take(&mut self.dirty);
        dirty.sort_by_key(|(n, _)| *n);
        let mut i = 0;
        while i < dirty.len() {
            let start = dirty[i].0;
            let mut run = Vec::with_capacity(BLOCK * 4);
            let mut j = i;
            while j < dirty.len() && dirty[j].0 == start + (j - i) as u64 && j - i < BOUNCE_BLOCKS {
                run.extend_from_slice(&dirty[j].1);
                j += 1;
            }
            if let Err(e) = self.write_blocks(start, &run) {
                // Keep what did not reach the disk for the next flush.
                self.dirty.extend(dirty.drain(i..));
                return Err(e);
            }
            i = j;
        }
        Ok(())
    }

    /// Write `count` consecutive whole blocks from `n` in one request to blkd.
    fn write_blocks(&mut self, n: u64, data: &[u8]) -> Result<(), String> {
        let count = data.len() / BLOCK;
        // Anything queued for these blocks (the zero fill of a fresh allocation) is
        // superseded by this write.
        self.dirty.retain(|(k, _)| *k < n || *k >= n + count as u64);
        let Some((cap, va)) = self.bounce else {
            for i in 0..count {
                self.write_block_now(n + i as u64, &data[i * BLOCK..(i + 1) * BLOCK])?;
            }
            return Ok(());
        };
        // SAFETY: the bounce frame is BOUNCE_BLOCKS blocks, mapped read-write at va.
        let bounce = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, BOUNCE_BLOCKS * BLOCK) };
        bounce[..data.len()].copy_from_slice(data);
        let r = ipc::Message::new(blk::WRITE_FRAME)
            .word(n * SECTORS_PER_BLOCK)
            .word(blk::PART_DATA)
            .word((count as u64) * SECTORS_PER_BLOCK)
            .word(0)
            .cap(cap)
            .call(self.blk)
            .map_err(|e| alloc::format!("blkd: {e:?}"))?;
        if r.label() != 0 {
            let mut t = [0u8; 64];
            let k = r.bytes_at(0, &mut t);
            return Err(alloc::format!("write blocks {n}+{count} failed: {}", String::from_utf8_lossy(&t[..k])));
        }
        for i in 0..count {
            let d = &data[i * BLOCK..(i + 1) * BLOCK];
            if let Some((_, c)) = self.cache.iter_mut().find(|(k, _)| *k == n + i as u64) {
                c.copy_from_slice(d);
            } else {
                self.insert_cache(n + i as u64, d.to_vec());
            }
        }
        Ok(())
    }

    // --- raw blocks ------------------------------------------------------------------------

    fn read_block(&mut self, n: u64) -> Result<Vec<u8>, String> {
        if let Some((_, d)) = self.dirty.iter().find(|(k, _)| *k == n) {
            return Ok(d.clone());
        }
        if let Some((_, d)) = self.cache.iter().find(|(k, _)| *k == n) {
            return Ok(d.clone());
        }
        let mut data = alloc::vec![0u8; BLOCK];
        for s in 0..SECTORS_PER_BLOCK {
            let r = ipc::Message::new(blk::READ).word(n * SECTORS_PER_BLOCK + s).word(blk::PART_DATA).call(self.blk).map_err(|e| alloc::format!("blkd: {e:?}"))?;
            if r.label() != 0 {
                return Err(alloc::format!("read block {n} failed"));
            }
            let at = (s as usize) * blk::SECTOR;
            if r.bytes_at(0, &mut data[at..at + blk::SECTOR]) != blk::SECTOR {
                return Err(String::from("short read"));
            }
        }
        self.insert_cache(n, data.clone());
        Ok(data)
    }

    /// Record a block to write at the next `flush`.
    fn write_block(&mut self, n: u64, data: &[u8]) -> Result<(), String> {
        if let Some((_, d)) = self.dirty.iter_mut().find(|(k, _)| *k == n) {
            d.copy_from_slice(data);
        } else {
            self.dirty.push((n, data.to_vec()));
        }
        if let Some((_, d)) = self.cache.iter_mut().find(|(k, _)| *k == n) {
            d.copy_from_slice(data);
        }
        Ok(())
    }

    fn write_block_now(&mut self, n: u64, data: &[u8]) -> Result<(), String> {
        for s in 0..SECTORS_PER_BLOCK as usize {
            let r = ipc::Message::new(blk::WRITE)
                .word(n * SECTORS_PER_BLOCK + s as u64)
                .word(blk::PART_DATA)
                .bytes(&data[s * blk::SECTOR..(s + 1) * blk::SECTOR])
                .call(self.blk)
                .map_err(|e| alloc::format!("blkd: {e:?}"))?;
            if r.label() != 0 {
                return Err(alloc::format!("write block {n} failed"));
            }
        }
        if let Some((_, d)) = self.cache.iter_mut().find(|(k, _)| *k == n) {
            d.copy_from_slice(data);
        } else {
            self.insert_cache(n, data.to_vec());
        }
        Ok(())
    }

    fn insert_cache(&mut self, n: u64, data: Vec<u8>) {
        if self.cache.len() < CACHE_BLOCKS {
            self.cache.push((n, data));
        } else {
            self.cache[self.cache_next] = (n, data);
            self.cache_next = (self.cache_next + 1) % CACHE_BLOCKS;
        }
    }

    // --- superblock -------------------------------------------------------------------------

    /// True when a valid superblock is on the partition.
    pub fn read_superblock(&mut self) -> Result<bool, String> {
        let b = self.read_block(0)?;
        if &b[0..8] != MAGIC {
            return Ok(false);
        }
        let total = u64::from_le_bytes(b[16..24].try_into().unwrap());
        if total == 0 || total > self.total_blocks {
            return Err(String::from("superblock geometry does not fit the partition"));
        }
        self.total_blocks = total;
        Ok(true)
    }

    pub fn format(&mut self, now: u64) -> Result<(), String> {
        let zero = alloc::vec![0u8; BLOCK];
        for b in 0..self.data_block {
            self.write_block(b, &zero)?;
        }
        // Metadata blocks are in use.
        for b in 0..self.data_block {
            self.set_bit(b, true)?;
        }
        let root = Inode { kind: KIND_DIR, mode: 0o755, size: 0, mtime: now, nlink: 1, ..Inode::default() };
        self.write_inode(ROOT_INO, &root)?;
        let mut sb = alloc::vec![0u8; BLOCK];
        sb[0..8].copy_from_slice(MAGIC);
        sb[8..12].copy_from_slice(&1u32.to_le_bytes());
        sb[12..16].copy_from_slice(&(BLOCK as u32).to_le_bytes());
        sb[16..24].copy_from_slice(&self.total_blocks.to_le_bytes());
        sb[24..32].copy_from_slice(&INODES.to_le_bytes());
        sb[32..40].copy_from_slice(&self.data_block.to_le_bytes());
        self.write_block(0, &sb)
    }

    // --- bitmap -----------------------------------------------------------------------------

    fn set_bit(&mut self, block: u64, used: bool) -> Result<(), String> {
        let bb = self.bitmap_block + block / (8 * BLOCK as u64);
        let mut b = self.read_block(bb)?;
        let bit = block % (8 * BLOCK as u64);
        let (byte, mask) = ((bit / 8) as usize, 1u8 << (bit % 8));
        if used {
            b[byte] |= mask;
        } else {
            b[byte] &= !mask;
        }
        self.write_block(bb, &b)?;
        if !used {
            self.free_cache = None;
        }
        Ok(())
    }

    fn alloc_block(&mut self) -> Result<Option<u64>, String> {
        let start = self.free_cache.unwrap_or(self.data_block);
        for bb in 0..self.bitmap_blocks {
            let b = self.read_block(self.bitmap_block + bb)?;
            for (i, byte) in b.iter().enumerate() {
                if *byte == 0xFF {
                    continue;
                }
                for bit in 0..8 {
                    let block = bb * 8 * BLOCK as u64 + (i as u64) * 8 + bit;
                    if block < start || block >= self.total_blocks {
                        continue;
                    }
                    if byte & (1 << bit) == 0 {
                        self.set_bit(block, true)?;
                        self.free_cache = Some(block + 1);
                        let zero = alloc::vec![0u8; BLOCK];
                        self.write_block(block, &zero)?;
                        return Ok(Some(block));
                    }
                }
            }
        }
        if self.free_cache.is_some() {
            // Wrap around once.
            self.free_cache = None;
            return self.alloc_block();
        }
        Ok(None)
    }

    pub fn free_blocks(&mut self) -> u64 {
        let mut used = 0u64;
        for bb in 0..self.bitmap_blocks {
            if let Ok(b) = self.read_block(self.bitmap_block + bb) {
                used += b.iter().map(|x| x.count_ones() as u64).sum::<u64>();
            }
        }
        self.total_blocks.saturating_sub(used)
    }

    // --- inodes -----------------------------------------------------------------------------

    pub fn read_inode(&mut self, n: u64) -> Result<Inode, String> {
        if n == 0 || n >= INODES {
            return Err(String::from("bad inode"));
        }
        let b = self.read_block(self.inode_block + n / INODES_PER_BLOCK)?;
        let at = (n % INODES_PER_BLOCK) as usize * INODE_SIZE;
        Ok(Inode::from_bytes(&b[at..at + INODE_SIZE]))
    }

    pub fn write_inode(&mut self, n: u64, ino: &Inode) -> Result<(), String> {
        let bn = self.inode_block + n / INODES_PER_BLOCK;
        let mut b = self.read_block(bn)?;
        let at = (n % INODES_PER_BLOCK) as usize * INODE_SIZE;
        b[at..at + INODE_SIZE].copy_from_slice(&ino.to_bytes());
        self.write_block(bn, &b)
    }

    pub fn alloc_inode(&mut self) -> Result<Option<u64>, String> {
        for n in 2..INODES {
            if self.read_inode(n)?.kind == 0 {
                return Ok(Some(n));
            }
        }
        Ok(None)
    }

    pub fn free_inode(&mut self, n: u64) -> Result<(), String> {
        self.write_inode(n, &Inode::default())
    }

    pub fn inodes_used(&mut self) -> u64 {
        (1..INODES).filter(|n| self.read_inode(*n).map(|i| i.kind != 0).unwrap_or(false)).count() as u64
    }

    // --- file blocks --------------------------------------------------------------------------

    fn ptr_at(&mut self, block: u64, i: u64) -> Result<u64, String> {
        let b = self.read_block(block)?;
        let at = (i * 8) as usize;
        Ok(u64::from_le_bytes(b[at..at + 8].try_into().unwrap()))
    }

    fn set_ptr(&mut self, block: u64, i: u64, v: u64) -> Result<(), String> {
        let mut b = self.read_block(block)?;
        let at = (i * 8) as usize;
        b[at..at + 8].copy_from_slice(&v.to_le_bytes());
        self.write_block(block, &b)
    }

    /// Data block number holding file block `index`, 0 when unallocated (a hole).
    fn block_at(&mut self, ino: &Inode, index: u64) -> Result<u64, String> {
        if index < DIRECT as u64 {
            return Ok(ino.direct[index as usize]);
        }
        let i = index - DIRECT as u64;
        if i < PTRS_PER_BLOCK {
            if ino.indirect == 0 {
                return Ok(0);
            }
            return self.ptr_at(ino.indirect, i);
        }
        let i = i - PTRS_PER_BLOCK;
        if i < PTRS_PER_BLOCK * PTRS_PER_BLOCK {
            if ino.dindirect == 0 {
                return Ok(0);
            }
            let l1 = self.ptr_at(ino.dindirect, i / PTRS_PER_BLOCK)?;
            if l1 == 0 {
                return Ok(0);
            }
            return self.ptr_at(l1, i % PTRS_PER_BLOCK);
        }
        let i = i - PTRS_PER_BLOCK * PTRS_PER_BLOCK;
        if i >= PTRS_PER_BLOCK * PTRS_PER_BLOCK * PTRS_PER_BLOCK || ino.tindirect == 0 {
            return Ok(0);
        }
        let l1 = self.ptr_at(ino.tindirect, i / (PTRS_PER_BLOCK * PTRS_PER_BLOCK))?;
        if l1 == 0 {
            return Ok(0);
        }
        let l2 = self.ptr_at(l1, (i / PTRS_PER_BLOCK) % PTRS_PER_BLOCK)?;
        if l2 == 0 {
            return Ok(0);
        }
        self.ptr_at(l2, i % PTRS_PER_BLOCK)
    }

    /// Ensure file block `index` is allocated; returns its block number. Err("full").
    fn ensure_block(&mut self, ino: &mut Inode, index: u64) -> Result<u64, String> {
        let existing = self.block_at(ino, index)?;
        if existing != 0 {
            return Ok(existing);
        }
        let new = self.alloc_block()?.ok_or_else(|| String::from("full"))?;
        if index < DIRECT as u64 {
            ino.direct[index as usize] = new;
            return Ok(new);
        }
        let i = index - DIRECT as u64;
        if i < PTRS_PER_BLOCK {
            if ino.indirect == 0 {
                ino.indirect = self.alloc_block()?.ok_or_else(|| String::from("full"))?;
            }
            self.set_ptr(ino.indirect, i, new)?;
            return Ok(new);
        }
        let i = i - PTRS_PER_BLOCK;
        if i < PTRS_PER_BLOCK * PTRS_PER_BLOCK {
            if ino.dindirect == 0 {
                ino.dindirect = self.alloc_block()?.ok_or_else(|| String::from("full"))?;
            }
            let mut l1 = self.ptr_at(ino.dindirect, i / PTRS_PER_BLOCK)?;
            if l1 == 0 {
                l1 = self.alloc_block()?.ok_or_else(|| String::from("full"))?;
                self.set_ptr(ino.dindirect, i / PTRS_PER_BLOCK, l1)?;
            }
            self.set_ptr(l1, i % PTRS_PER_BLOCK, new)?;
            return Ok(new);
        }
        let i = i - PTRS_PER_BLOCK * PTRS_PER_BLOCK;
        if i >= PTRS_PER_BLOCK * PTRS_PER_BLOCK * PTRS_PER_BLOCK {
            return Err(String::from("full"));
        }
        if ino.tindirect == 0 {
            ino.tindirect = self.alloc_block()?.ok_or_else(|| String::from("full"))?;
        }
        let (i1, i2, i3) = (i / (PTRS_PER_BLOCK * PTRS_PER_BLOCK), (i / PTRS_PER_BLOCK) % PTRS_PER_BLOCK, i % PTRS_PER_BLOCK);
        let mut l1 = self.ptr_at(ino.tindirect, i1)?;
        if l1 == 0 {
            l1 = self.alloc_block()?.ok_or_else(|| String::from("full"))?;
            self.set_ptr(ino.tindirect, i1, l1)?;
        }
        let mut l2 = self.ptr_at(l1, i2)?;
        if l2 == 0 {
            l2 = self.alloc_block()?.ok_or_else(|| String::from("full"))?;
            self.set_ptr(l1, i2, l2)?;
        }
        self.set_ptr(l2, i3, new)?;
        Ok(new)
    }

    /// Read `len` bytes from `off` of `ino` into the client's `frame` from its start: whole
    /// blocks in consecutive runs go from blkd straight into the frame; the rest through
    /// the cache. Returns the bytes read (short at the end of the file).
    pub fn read_frame(&mut self, ino: &Inode, off: u64, len: usize, frame: CapSlot, frame_off: usize) -> Result<usize, String> {
        let len = len.min(ino.size.saturating_sub(off) as usize);
        let (_, pages) = mem::frame_info(frame).map_err(|_| String::from("not a frame"))?;
        if ((pages * 4096) as usize) < frame_off + len {
            return Err(String::from("frame smaller than the read"));
        }
        let va = mem::map_frame(frame, pages, prism_abi::Rights::RW).map_err(|_| String::from("map frame"))?;
        // SAFETY: pages writable pages mapped at va until unmapped below; range checked above.
        let out = unsafe { core::slice::from_raw_parts_mut((va as usize + frame_off) as *mut u8, len) };
        let r = self.read_frame_into(ino, off, out, frame, frame_off);
        let _ = mem::unmap_from(0, va, pages);
        r.map(|()| len)
    }

    fn read_frame_into(&mut self, ino: &Inode, off: u64, out: &mut [u8], frame: CapSlot, frame_off: usize) -> Result<(), String> {
        let mut done = 0usize;
        while done < out.len() {
            let pos = off + done as u64;
            let (bi, bo) = (pos / BLOCK as u64, (pos % BLOCK as u64) as usize);
            let block = self.block_at(ino, bi)?;
            if bo == 0 && out.len() - done >= BLOCK && block != 0 {
                // A run of whole, consecutive, allocated blocks.
                let mut run = 1usize;
                while run < BOUNCE_BLOCKS && done + (run + 1) * BLOCK <= out.len() {
                    if self.block_at(ino, bi + run as u64)? != block + run as u64 {
                        break;
                    }
                    run += 1;
                }
                let r = ipc::Message::new(blk::READ_FRAME)
                    .word(block * SECTORS_PER_BLOCK)
                    .word(blk::PART_DATA)
                    .word((run as u64) * SECTORS_PER_BLOCK)
                    .word((frame_off + done) as u64)
                    .cap(frame)
                    .call(self.blk)
                    .map_err(|e| alloc::format!("blkd: {e:?}"))?;
                if r.label() != 0 {
                    return Err(alloc::format!("read blocks {block}+{run} failed"));
                }
                done += run * BLOCK;
                continue;
            }
            let n = (BLOCK - bo).min(out.len() - done);
            if block == 0 {
                out[done..done + n].fill(0);
            } else {
                let b = self.read_block(block)?;
                out[done..done + n].copy_from_slice(&b[bo..bo + n]);
            }
            done += n;
        }
        Ok(())
    }

    pub fn read_data(&mut self, ino: &Inode, off: u64, out: &mut [u8]) -> Result<(), String> {
        let mut done = 0usize;
        while done < out.len() {
            let pos = off + done as u64;
            let (bi, bo) = (pos / BLOCK as u64, (pos % BLOCK as u64) as usize);
            let n = (BLOCK - bo).min(out.len() - done);
            let block = self.block_at(ino, bi)?;
            if block == 0 {
                out[done..done + n].fill(0);
            } else {
                let b = self.read_block(block)?;
                out[done..done + n].copy_from_slice(&b[bo..bo + n]);
            }
            done += n;
        }
        Ok(())
    }

    pub fn write_data(&mut self, n: u64, ino: &mut Inode, off: u64, data: &[u8]) -> Result<(), String> {
        let mut done = 0usize;
        while done < data.len() {
            let pos = off + done as u64;
            let (bi, bo) = (pos / BLOCK as u64, (pos % BLOCK as u64) as usize);
            let k = (BLOCK - bo).min(data.len() - done);
            let block = self.ensure_block(ino, bi)?;
            if k == BLOCK {
                // Whole blocks: gather the run that lands in consecutive disk blocks and
                // write it in one request.
                let mut run = 1usize;
                while run < BOUNCE_BLOCKS && done + (run + 1) * BLOCK <= data.len() {
                    let next = self.ensure_block(ino, bi + run as u64)?;
                    if next != block + run as u64 {
                        break;
                    }
                    run += 1;
                }
                self.write_blocks(block, &data[done..done + run * BLOCK])?;
                done += run * BLOCK;
                continue;
            } else {
                let mut b = self.read_block(block)?;
                b[bo..bo + k].copy_from_slice(&data[done..done + k]);
                self.write_block(block, &b)?;
            }
            done += k;
        }
        if off + data.len() as u64 > ino.size {
            ino.size = off + data.len() as u64;
        }
        // Pointers may have changed; the caller writes the inode after setting mtime.
        let _ = n;
        Ok(())
    }

    /// Shrink a file to `size`, freeing its data blocks and the index blocks it no longer
    /// needs at every level (a 1.1 GiB model reaches the triple-indirect tree).
    pub fn truncate(&mut self, _n: u64, ino: &mut Inode, size: u64) -> Result<(), String> {
        if size >= ino.size {
            ino.size = size;
            return Ok(());
        }
        let keep = size.div_ceil(BLOCK as u64);
        let have = ino.size.div_ceil(BLOCK as u64);
        let (d, p1, p2) = (DIRECT as u64, PTRS_PER_BLOCK, PTRS_PER_BLOCK * PTRS_PER_BLOCK);
        for index in keep..have {
            let block = self.block_at(ino, index)?;
            if block == 0 {
                continue;
            }
            self.set_bit(block, false)?;
            if index < d {
                ino.direct[index as usize] = 0;
            } else if index - d < p1 {
                self.set_ptr(ino.indirect, index - d, 0)?;
            } else if index - d - p1 < p2 {
                let i = index - d - p1;
                let l1 = self.ptr_at(ino.dindirect, i / p1)?;
                if l1 != 0 {
                    self.set_ptr(l1, i % p1, 0)?;
                }
            } else {
                let i = index - d - p1 - p2;
                let l1 = self.ptr_at(ino.tindirect, i / p2)?;
                let l2 = if l1 != 0 { self.ptr_at(l1, (i / p1) % p1)? } else { 0 };
                if l2 != 0 {
                    self.set_ptr(l2, i % p1, 0)?;
                }
            }
        }
        if keep <= d && ino.indirect != 0 {
            self.set_bit(ino.indirect, false)?;
            ino.indirect = 0;
        }
        if keep <= d + p1 && ino.dindirect != 0 {
            self.free_tree(ino.dindirect, 1)?;
            ino.dindirect = 0;
        }
        if keep <= d + p1 + p2 && ino.tindirect != 0 {
            self.free_tree(ino.tindirect, 2)?;
            ino.tindirect = 0;
        }
        ino.size = size;
        Ok(())
    }

    /// Free an index block and, `depth` levels down, the index blocks it points at.
    fn free_tree(&mut self, block: u64, depth: u32) -> Result<(), String> {
        if depth > 0 {
            for j in 0..PTRS_PER_BLOCK {
                let child = self.ptr_at(block, j)?;
                if child != 0 {
                    self.free_tree(child, depth - 1)?;
                }
            }
        }
        self.set_bit(block, false)
    }

    // --- directories ---------------------------------------------------------------------------

    fn dir_entries(&mut self, ino: &Inode) -> Result<Vec<u8>, String> {
        let mut out = alloc::vec![0u8; ino.size as usize];
        self.read_data(ino, 0, &mut out)?;
        Ok(out)
    }

    /// (name, inode, kind, entry index, entries used) of every live entry.
    fn dir_scan(&mut self, ino: &Inode) -> Result<Vec<DirEntry>, String> {
        let raw = self.dir_entries(ino)?;
        let chunks = raw.as_chunks::<DIRENT>().0;
        let mut v = Vec::new();
        let mut i = 0;
        while i < chunks.len() {
            let e = &chunks[i];
            let at = i;
            i += 1;
            let child = u32::from_le_bytes(e[0..4].try_into().unwrap()) as u64;
            if child == 0 {
                continue;
            }
            let kind = (e[4] & !LONG) as u32;
            let len = (e[5] as usize).min(NAME_MAX);
            let mut name = Vec::from(&e[8..8 + len.min(NAME_SHORT)]);
            let mut used = 1;
            if e[4] & LONG != 0 && i < chunks.len() {
                name.extend_from_slice(&chunks[i][..len.saturating_sub(NAME_SHORT)]);
                i += 1;
                used = 2;
            }
            v.push((String::from_utf8(name).unwrap_or_else(|_| String::from("?")), child, kind, at, used));
        }
        Ok(v)
    }

    /// (name, inode, kind) of every live entry.
    pub fn dir_list(&mut self, ino: &Inode) -> Result<Vec<(String, u64, u32)>, String> {
        Ok(self.dir_scan(ino)?.into_iter().map(|(n, c, k, _, _)| (n, c, k)).collect())
    }

    pub fn dir_count(&mut self, ino: &Inode) -> Result<usize, String> {
        Ok(self.dir_list(ino)?.len())
    }

    pub fn dir_find(&mut self, ino: &Inode, name: &str) -> Result<Option<u64>, String> {
        Ok(self.dir_list(ino)?.into_iter().find(|(n, _, _)| n == name).map(|(_, c, _)| c))
    }

    pub fn dir_add(&mut self, dir_no: u64, dir: &mut Inode, name: &str, child: u64, kind: u32) -> Result<(), String> {
        if name.len() > NAME_MAX {
            return Err(String::from("name too long"));
        }
        let slots = if name.len() > NAME_SHORT { 2 } else { 1 };
        let raw = self.dir_entries(dir)?;
        let chunks = raw.as_chunks::<DIRENT>().0;
        // The first run of `slots` free entries, else the end. A long name's continuation
        // entry starts with name bytes, so it never looks free.
        let free = |i: usize| chunks.get(i).is_some_and(|e| e[0..4] == [0; 4]);
        let at = (0..chunks.len()).find(|&i| (0..slots).all(|k| free(i + k))).map(|i| i * DIRENT).unwrap_or(raw.len());
        let mut e = alloc::vec![0u8; DIRENT * slots];
        e[0..4].copy_from_slice(&(child as u32).to_le_bytes());
        e[4] = kind as u8 | if slots == 2 { LONG } else { 0 };
        e[5] = name.len() as u8;
        let head = name.len().min(NAME_SHORT);
        e[8..8 + head].copy_from_slice(&name.as_bytes()[..head]);
        e[DIRENT..DIRENT + name.len() - head].copy_from_slice(&name.as_bytes()[head..]);
        self.write_data(dir_no, dir, at as u64, &e)?;
        dir.mtime = dir.mtime.max(1);
        self.write_inode(dir_no, dir)
    }

    pub fn dir_remove(&mut self, dir_no: u64, dir: &mut Inode, name: &str) -> Result<(), String> {
        let found = self.dir_scan(dir)?.into_iter().find(|(n, ..)| n == name);
        match found {
            Some((_, _, _, at, used)) => {
                let zero = [0u8; 2 * DIRENT];
                self.write_data(dir_no, dir, (at * DIRENT) as u64, &zero[..used * DIRENT])?;
                self.write_inode(dir_no, dir)
            }
            None => Err(String::from("not found")),
        }
    }
}
