//! Block devices: what the pool is written on. `casd` implements [`BlockDev`] over `blkd`
//! partition capabilities; tests use [`MemDev`] and [`CrashDev`].

use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::{BLOCK, Error, Result};

/// A device addressed in 4 KiB blocks. `buf` is always a whole number of blocks.
/// Device time and traffic (diagnostics, see `pool::Phases`): per device, reads and writes
/// with their blocks and microseconds, and flushes.
#[derive(Clone, Copy, Debug, Default)]
pub struct IoStats {
    pub reads: u64,
    pub read_blocks: u64,
    pub read_us: u64,
    pub writes: u64,
    pub write_blocks: u64,
    pub write_us: u64,
    pub flushes: u64,
    pub flush_us: u64,
}

/// The clock `Timed` devices read (microseconds; 0s until the host sets one).
static CLOCK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn set_clock(f: fn() -> u64) {
    CLOCK.store(f as usize, core::sync::atomic::Ordering::Relaxed);
}

pub fn now_us() -> u64 {
    let f = CLOCK.load(core::sync::atomic::Ordering::Relaxed);
    if f == 0 {
        return 0;
    }
    // SAFETY: only `set_clock` stores here, and it stores a `fn() -> u64`.
    let f: fn() -> u64 = unsafe { core::mem::transmute(f) };
    f()
}

/// A device that counts its traffic and time into `stats`.
pub struct Timed {
    pub inner: alloc::boxed::Box<dyn BlockDev>,
    pub stats: alloc::rc::Rc<core::cell::RefCell<IoStats>>,
}

impl BlockDev for Timed {
    fn blocks(&self) -> u64 {
        self.inner.blocks()
    }
    fn read(&mut self, block: u64, buf: &mut [u8]) -> Result<()> {
        let t = now_us();
        let r = self.inner.read(block, buf);
        let mut s = self.stats.borrow_mut();
        s.reads += 1;
        s.read_blocks += (buf.len() / BLOCK) as u64;
        s.read_us += now_us() - t;
        r
    }
    fn write(&mut self, block: u64, buf: &[u8]) -> Result<()> {
        let t = now_us();
        let r = self.inner.write(block, buf);
        let mut s = self.stats.borrow_mut();
        s.writes += 1;
        s.write_blocks += (buf.len() / BLOCK) as u64;
        s.write_us += now_us() - t;
        r
    }
    fn write_many(&mut self, writes: &[(u64, &[u8])]) -> Result<()> {
        let t = now_us();
        let r = self.inner.write_many(writes);
        let mut s = self.stats.borrow_mut();
        s.writes += writes.len() as u64;
        s.write_blocks += writes.iter().map(|(_, b)| (b.len() / BLOCK) as u64).sum::<u64>();
        s.write_us += now_us() - t;
        r
    }
    fn flush(&mut self) -> Result<()> {
        let t = now_us();
        let r = self.inner.flush();
        let mut s = self.stats.borrow_mut();
        s.flushes += 1;
        s.flush_us += now_us() - t;
        r
    }
}

pub trait BlockDev {
    fn blocks(&self) -> u64;
    fn read(&mut self, block: u64, buf: &mut [u8]) -> Result<()>;
    fn write(&mut self, block: u64, buf: &[u8]) -> Result<()>;
    /// Several writes that do not overlap, in any order on the device (a device that can
    /// keep several requests in flight makes them at once): done when it returns, durable
    /// only after a `flush`.
    fn write_many(&mut self, writes: &[(u64, &[u8])]) -> Result<()> {
        for (block, buf) in writes {
            self.write(*block, buf)?;
        }
        Ok(())
    }
    /// Everything written before this call is durable when it returns.
    fn flush(&mut self) -> Result<()>;
}

fn check(dev_blocks: u64, block: u64, len: usize) -> Result<()> {
    if !len.is_multiple_of(BLOCK) || block + (len / BLOCK) as u64 > dev_blocks {
        return Err(Error::Io);
    }
    Ok(())
}

/// A device in memory. Clones share the same storage, so a test can keep a handle to the
/// bytes after handing the device to a pool.
#[derive(Clone)]
pub struct MemDev {
    data: Rc<RefCell<Vec<u8>>>,
}

impl MemDev {
    pub fn new(blocks: u64) -> MemDev {
        MemDev { data: Rc::new(RefCell::new(vec![0; blocks as usize * BLOCK])) }
    }

    /// An independent copy of the current contents.
    pub fn snapshot(&self) -> MemDev {
        MemDev { data: Rc::new(RefCell::new(self.data.borrow().clone())) }
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.data.borrow().clone()
    }
}

impl BlockDev for MemDev {
    fn blocks(&self) -> u64 {
        (self.data.borrow().len() / BLOCK) as u64
    }

    fn read(&mut self, block: u64, buf: &mut [u8]) -> Result<()> {
        check(self.blocks(), block, buf.len())?;
        let at = block as usize * BLOCK;
        buf.copy_from_slice(&self.data.borrow()[at..at + buf.len()]);
        Ok(())
    }

    fn write(&mut self, block: u64, buf: &[u8]) -> Result<()> {
        check(self.blocks(), block, buf.len())?;
        let at = block as usize * BLOCK;
        self.data.borrow_mut()[at..at + buf.len()].copy_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Shared write budget for [`CrashDev`]s: once it runs out, every later write on any device
/// sharing it is silently dropped, as if the machine lost power at that point.
#[derive(Clone)]
pub struct Budget(Rc<RefCell<Option<u64>>>);

impl Budget {
    pub fn unlimited() -> Budget {
        Budget(Rc::new(RefCell::new(None)))
    }

    pub fn blocks(n: u64) -> Budget {
        Budget(Rc::new(RefCell::new(Some(n))))
    }

    pub fn set(&self, n: Option<u64>) {
        *self.0.borrow_mut() = n;
    }

    pub fn exhausted(&self) -> bool {
        *self.0.borrow() == Some(0)
    }

    /// Takes up to `want` blocks; returns how many may be written.
    fn take(&self, want: u64) -> u64 {
        let mut b = self.0.borrow_mut();
        match b.as_mut() {
            None => want,
            Some(left) => {
                let n = want.min(*left);
                *left -= n;
                n
            }
        }
    }
}

/// A device that writes through to a [`MemDev`] until its [`Budget`] runs out, then drops
/// writes (block by block, so a multi-block write can be torn).
pub struct CrashDev {
    pub inner: MemDev,
    pub budget: Budget,
}

impl BlockDev for CrashDev {
    fn blocks(&self) -> u64 {
        self.inner.blocks()
    }

    fn read(&mut self, block: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read(block, buf)
    }

    fn write(&mut self, block: u64, buf: &[u8]) -> Result<()> {
        check(self.blocks(), block, buf.len())?;
        let n = self.budget.take((buf.len() / BLOCK) as u64) as usize;
        if n > 0 {
            self.inner.write(block, &buf[..n * BLOCK])?;
        }
        Ok(())
    }

    /// A batch completes in reverse order (a device with several requests in flight keeps
    /// no order), so a cut of power can leave any later write done and an earlier one not.
    fn write_many(&mut self, writes: &[(u64, &[u8])]) -> Result<()> {
        for (block, buf) in writes.iter().rev() {
            self.write(*block, buf)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}
