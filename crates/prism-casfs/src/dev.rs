//! Block devices: what the pool is written on. `casd` implements [`BlockDev`] over `blkd`
//! partition capabilities; tests use [`MemDev`] and [`CrashDev`].

use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::{BLOCK, Error, Result};

/// A device addressed in 4 KiB blocks. `buf` is always a whole number of blocks.
pub trait BlockDev {
    fn blocks(&self) -> u64;
    fn read(&mut self, block: u64, buf: &mut [u8]) -> Result<()>;
    fn write(&mut self, block: u64, buf: &[u8]) -> Result<()>;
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

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}
