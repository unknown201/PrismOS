//! A multi-producer, single-consumer queue (Dmitry Vyukov's intrusive MPSC design, with
//! boxed nodes): any CPU pushes with one atomic swap and never waits; the owner pops in FIFO
//! order and never waits either. A pop can see the queue as momentarily empty while a push
//! is between its two steps; the pushed item is then taken on the next pop (the pusher
//! follows its push with an IPI or a kick, so the owner looks again).

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

struct Node<T> {
    next: AtomicPtr<Node<T>>,
    value: Option<T>,
}

pub struct Inbox<T> {
    /// The newest node; producers swap themselves in here.
    head: AtomicPtr<Node<T>>,
    /// The oldest node (a stub whose value was taken); only the consumer touches it.
    tail: UnsafeCell<*mut Node<T>>,
}

// SAFETY: producers only touch `head` (atomically) and their own new node; the single
// consumer (the owner CPU) alone touches `tail`. Values cross threads, so T: Send.
unsafe impl<T: Send> Send for Inbox<T> {}
unsafe impl<T: Send> Sync for Inbox<T> {}

impl<T> Default for Inbox<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Inbox<T> {
    pub fn new() -> Inbox<T> {
        let stub = Box::into_raw(Box::new(Node { next: AtomicPtr::new(ptr::null_mut()), value: None }));
        Inbox { head: AtomicPtr::new(stub), tail: UnsafeCell::new(stub) }
    }

    /// Add `value` (any CPU, any time).
    pub fn push(&self, value: T) {
        let node = Box::into_raw(Box::new(Node { next: AtomicPtr::new(ptr::null_mut()), value: Some(value) }));
        let prev = self.head.swap(node, Ordering::AcqRel);
        // SAFETY: `prev` stays allocated until the consumer has moved past it, which needs
        // this link first.
        unsafe { (*prev).next.store(node, Ordering::Release) };
    }

    /// Take the oldest value.
    ///
    /// # Safety
    /// Only one consumer may call this at a time (the inbox's owner CPU, with interrupts
    /// off).
    pub unsafe fn pop(&self) -> Option<T> {
        // SAFETY: the caller is the only consumer, so `tail` is ours.
        unsafe {
            let tail = *self.tail.get();
            let next = (*tail).next.load(Ordering::Acquire);
            if next.is_null() {
                return None;
            }
            // `next` becomes the new stub; its value is ours, the old stub is freed.
            *self.tail.get() = next;
            let v = (*next).value.take();
            drop(Box::from_raw(tail));
            v
        }
    }

    /// Whether nothing is waiting (a hint: a push may be landing).
    pub fn is_empty(&self) -> bool {
        // SAFETY: reading the consumer's tail pointer races only with the consumer, which
        // replaces it with a node still reachable; the load of `next` is atomic.
        unsafe { (**self.tail.get()).next.load(Ordering::Acquire).is_null() }
    }
}

impl<T> Drop for Inbox<T> {
    fn drop(&mut self) {
        // SAFETY: `&mut self`: no producer or consumer is left.
        unsafe {
            while self.pop().is_some() {}
            drop(Box::from_raw(*self.tail.get()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use std::thread;

    #[test]
    fn fifo_single_thread() {
        let q = Inbox::new();
        for i in 0..100 {
            q.push(i);
        }
        for i in 0..100 {
            assert_eq!(unsafe { q.pop() }, Some(i));
        }
        assert_eq!(unsafe { q.pop() }, None);
        assert!(q.is_empty());
    }

    #[test]
    fn many_producers_one_consumer() {
        const PRODUCERS: u64 = 8;
        const EACH: u64 = 50_000;
        let q = Arc::new(Inbox::new());
        let handles: Vec<_> = (0..PRODUCERS)
            .map(|p| {
                let q = q.clone();
                thread::spawn(move || {
                    for i in 0..EACH {
                        q.push((p, i));
                    }
                })
            })
            .collect();
        // Consume while they produce: each producer's items arrive in its order.
        let mut next = [0u64; PRODUCERS as usize];
        let mut got = 0;
        while got < PRODUCERS * EACH {
            if let Some((p, i)) = unsafe { q.pop() } {
                assert_eq!(i, next[p as usize], "producer {p} out of order");
                next[p as usize] += 1;
                got += 1;
            } else {
                thread::yield_now();
            }
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(unsafe { q.pop() }, None);
    }

    #[test]
    fn drop_frees_what_is_left() {
        let q = Inbox::new();
        let v = Arc::new(());
        for _ in 0..10 {
            q.push(v.clone());
        }
        drop(q);
        assert_eq!(Arc::strong_count(&v), 1);
    }
}
