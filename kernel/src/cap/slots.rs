//! Bounded, lazily grown slot storage. Slot zero is always reserved.
use alloc::vec::Vec;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Full,
    Busy,
    Invalid,
    /// An explicit slot further past the used ones than `reach`.
    TooFar,
}

pub struct Slots<T> {
    entries: Vec<Option<T>>,
    first_free: usize,
    count: usize,
    limit: usize,
    /// An explicit slot may lie at most this far past the slots in use (the storage
    /// grows with use, not to whatever slot a caller names).
    reach: usize,
}

impl<T> Slots<T> {
    pub fn new(limit: usize, reach: usize) -> Self {
        let mut entries = Vec::with_capacity(64.min(limit));
        entries.push(None);
        Self { entries, first_free: 1, count: 0, limit, reach }
    }
    pub fn limit(&self) -> usize { self.limit }
    /// Slots below this have storage (the highest slot ever used + 1).
    pub fn extent(&self) -> usize { self.entries.len() }
    /// Storage for the slots below `extent` (at most the limit): a migrated table placed
    /// slot for slot.
    pub fn reserve(&mut self, extent: usize) -> Result<(), Error> {
        if extent > self.limit { return Err(Error::Full); }
        if extent > self.entries.len() { self.entries.resize_with(extent, || None); }
        Ok(())
    }
    pub fn get(&self, slot: usize) -> Option<&T> { self.entries.get(slot)?.as_ref() }
    pub fn insert(&mut self, requested: usize, value: T) -> Result<usize, Error> {
        let slot = if requested == 0 { self.first_free } else { requested };
        if slot >= self.limit { return Err(Error::Full); }
        if slot > self.entries.len() + self.reach { return Err(Error::TooFar); }
        if slot >= self.entries.len() { self.entries.resize_with(slot + 1, || None); }
        if self.entries[slot].is_some() { return Err(Error::Busy); }
        self.entries[slot] = Some(value);
        self.count += 1;
        if slot == self.first_free {
            self.first_free += 1;
            while self.first_free < self.entries.len() && self.entries[self.first_free].is_some() {
                self.first_free += 1;
            }
        }
        Ok(slot)
    }
    pub fn remove(&mut self, slot: usize) -> Result<T, Error> {
        if slot == 0 { return Err(Error::Invalid); }
        let value = self.entries.get_mut(slot).and_then(Option::take).ok_or(Error::Invalid)?;
        self.first_free = self.first_free.min(slot);
        self.count -= 1;
        Ok(value)
    }
    pub fn len(&self) -> usize { self.count }
}
