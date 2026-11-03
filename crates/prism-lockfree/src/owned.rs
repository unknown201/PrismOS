//! State owned by one CPU: no lock, because nothing else may touch it. The owner reaches
//! it through [`Owned::with`], which checks that the caller is the owner (with interrupts
//! off in the kernel, the owner's access is exclusive). Another CPU that needs the state
//! changed sends the owner a message instead.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};

pub struct Owned<T> {
    owner: AtomicU32,
    value: UnsafeCell<T>,
}

// SAFETY: the value is only reached by its owner CPU (checked in `with`), one at a time.
unsafe impl<T: Send> Send for Owned<T> {}
unsafe impl<T: Send> Sync for Owned<T> {}

impl<T> Owned<T> {
    pub const fn new(owner: u32, value: T) -> Owned<T> {
        Owned { owner: AtomicU32::new(owner), value: UnsafeCell::new(value) }
    }

    pub fn owner(&self) -> u32 {
        self.owner.load(Ordering::Acquire)
    }

    /// Run `f` on the value. `cpu` is the caller's CPU; it must be the owner.
    ///
    /// # Safety
    /// The caller must not be re-entered on the same CPU while `f` runs (the kernel runs
    /// with interrupts off), and `f` must not call `with` on the same cell again.
    pub unsafe fn with<R>(&self, cpu: u32, f: impl FnOnce(&mut T) -> R) -> R {
        assert_eq!(cpu, self.owner(), "touched by CPU {cpu}, owned by CPU {}", self.owner());
        // SAFETY: we are the owner and not re-entered (the caller's promise).
        f(unsafe { &mut *self.value.get() })
    }

    /// Hand the value to another CPU. Only the current owner may do this, and it must not
    /// touch the value afterwards; the new owner sees everything written before.
    pub fn hand_over(&self, from: u32, to: u32) {
        let prev = self.owner.swap(to, Ordering::AcqRel);
        assert_eq!(prev, from, "handed over by CPU {from}, owned by CPU {prev}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_reaches_it() {
        let c = Owned::new(0, 5);
        unsafe { c.with(0, |v| *v += 1) };
        assert_eq!(unsafe { c.with(0, |v| *v) }, 6);
        c.hand_over(0, 1);
        assert_eq!(unsafe { c.with(1, |v| *v) }, 6);
    }

    #[test]
    #[should_panic(expected = "owned by CPU 0")]
    fn another_cpu_may_not() {
        let c = Owned::new(0, 5);
        unsafe { c.with(1, |v| *v) };
    }
}
