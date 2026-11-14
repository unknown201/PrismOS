//! A CasFS block device over one `blkd` partition: requests go through a 1 MiB frame.

use prism_abi::{CapSlot, blk};
use prism_casfs::{BLOCK, BlockDev, Error, Result};
use prism_rt::{dprintln, ipc, mem};

const FRAME_BLOCKS: usize = blk::MAX_FRAME_SECTORS * blk::SECTOR / BLOCK;
const SECTORS_PER_BLOCK: u64 = (BLOCK / blk::SECTOR) as u64;

pub struct BlkDev {
    ep: CapSlot,
    part: u64,
    blocks: u64,
    frame: CapSlot,
    va: u64,
    /// blkd takes vectored writes (blk::WRITE_VEC).
    vec: bool,
}

impl BlkDev {
    pub fn open(ep: CapSlot, part: u64, sectors: u64) -> core::result::Result<BlkDev, &'static str> {
        let (frame, va) = mem::alloc_mapped((FRAME_BLOCKS * BLOCK / 4096) as u64).map_err(|_| "no memory for the transfer frame")?;
        Ok(BlkDev { ep, part, blocks: sectors / SECTORS_PER_BLOCK, frame, va, vec: true })
    }

    fn frame(&mut self) -> &mut [u8] {
        // SAFETY: the frame is FRAME_BLOCKS blocks, mapped read-write at va for our lifetime.
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, FRAME_BLOCKS * BLOCK) }
    }

    fn transfer(&mut self, label: u64, block: u64, blocks: usize) -> Result<()> {
        let r = ipc::Message::new(label)
            .word(block * SECTORS_PER_BLOCK)
            .word(self.part)
            .word(blocks as u64 * SECTORS_PER_BLOCK)
            .word(0)
            .cap(self.frame)
            .call(self.ep)
            .map_err(|_| Error::Io)?;
        if r.label() != 0 {
            let mut t = [0u8; 64];
            let n = r.bytes_at(0, &mut t);
            dprintln!("casd: blkd partition {} block {block}+{blocks}: {}", self.part, core::str::from_utf8(&t[..n]).unwrap_or("?"));
            return Err(Error::Io);
        }
        Ok(())
    }
}

impl BlockDev for BlkDev {
    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read(&mut self, block: u64, buf: &mut [u8]) -> Result<()> {
        for (i, piece) in buf.chunks_mut(FRAME_BLOCKS * BLOCK).enumerate() {
            let n = piece.len() / BLOCK;
            self.transfer(blk::READ_FRAME, block + (i * FRAME_BLOCKS) as u64, n)?;
            piece.copy_from_slice(&self.frame()[..piece.len()]);
        }
        Ok(())
    }

    fn write(&mut self, block: u64, buf: &[u8]) -> Result<()> {
        for (i, piece) in buf.chunks(FRAME_BLOCKS * BLOCK).enumerate() {
            self.frame()[..piece.len()].copy_from_slice(piece);
            self.transfer(blk::WRITE_FRAME, block + (i * FRAME_BLOCKS) as u64, piece.len() / BLOCK)?;
        }
        Ok(())
    }

    /// Packed into the frame, up to blk::MAX_VEC writes or a frame's worth per request,
    /// which blkd puts on the device's queue at once (blk::WRITE_VEC). A blkd without it
    /// answers u64::MAX: then one at a time.
    fn write_many(&mut self, writes: &[(u64, &[u8])]) -> Result<()> {
        if !self.vec || writes.len() < 2 {
            for (b, d) in writes {
                self.write(*b, d)?;
            }
            return Ok(());
        }
        let mut i = 0;
        while i < writes.len() {
            let mut used = 0usize;
            let mut batch: alloc::vec::Vec<(u64, usize, usize)> = alloc::vec::Vec::new();
            while i < writes.len() && batch.len() < blk::MAX_VEC && used + writes[i].1.len() <= FRAME_BLOCKS * BLOCK {
                let (b, d) = writes[i];
                self.frame()[used..used + d.len()].copy_from_slice(d);
                batch.push((b, d.len(), used));
                used += d.len();
                i += 1;
            }
            if batch.is_empty() {
                // A write larger than the frame: on its own.
                let (b, d) = writes[i];
                self.write(b, d)?;
                i += 1;
                continue;
            }
            let mut m = ipc::Message::new(blk::WRITE_VEC).word(self.part).word(batch.len() as u64);
            for &(b, len, off) in &batch {
                let sectors = (len / blk::SECTOR) as u64;
                m = m.word(b * SECTORS_PER_BLOCK).word(sectors << 32 | (off / blk::SECTOR) as u64);
            }
            let r = m.cap(self.frame).call(self.ep).map_err(|_| Error::Io)?;
            if r.label() == u64::MAX {
                // This blkd does not know WRITE_VEC.
                self.vec = false;
                for &(b, len, off) in &batch {
                    let data = self.frame()[off..off + len].to_vec();
                    self.write(b, &data)?;
                }
                continue;
            }
            if r.label() != 0 {
                let mut t = [0u8; 64];
                let n = r.bytes_at(0, &mut t);
                dprintln!("casd: blkd partition {} vectored write of {} blocks: {}", self.part, batch.len(), core::str::from_utf8(&t[..n]).unwrap_or("?"));
                return Err(Error::Io);
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        match ipc::Message::new(blk::FLUSH).call(self.ep) {
            Ok(r) if r.label() == 0 => Ok(()),
            _ => Err(Error::Io),
        }
    }
}
