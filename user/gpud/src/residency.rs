//! Retain mapped host frames until their GPU mapping is revoked. The caller must
//! establish channel completion before collecting; a failed channel never collects.
use alloc::{rc::Rc, string::String, vec::Vec};

struct Resident<T> {
    value: Rc<T>,
    address: u64,
    bytes: u64,
}

pub struct Residency<T> {
    entries: Vec<Resident<T>>,
    faulted: bool,
}
impl<T> Default for Residency<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            faulted: false,
        }
    }
}
impl<T> Residency<T> {
    pub fn healthy(&self) -> bool {
        !self.faulted
    }
    pub fn poison(&mut self) {
        self.faulted = true;
    }

    /// Call after PTE publication, before flushing or submitting any device work.
    /// Keeping a client reference prevents collection even on an idle channel.
    pub fn hold(&mut self, value: Rc<T>, address: u64, bytes: u64) {
        self.entries.push(Resident {
            value,
            address,
            bytes,
        });
    }

    pub fn collect(
        &mut self,
        mut revoke: impl FnMut(u64, u64) -> Result<(), String>,
    ) -> Result<usize, String> {
        if self.faulted {
            return Err(String::from("GPU channel requires device recovery"));
        }
        let mut released = 0;
        let mut i = 0;
        while i < self.entries.len() {
            let entry = &self.entries[i];
            if Rc::strong_count(&entry.value) != 1 {
                i += 1;
                continue;
            }
            if let Err(e) = revoke(entry.address, entry.bytes) {
                self.poison();
                return Err(e);
            }
            self.entries.swap_remove(i);
            released += 1;
        }
        Ok(released)
    }
}

impl<T> Drop for Residency<T> {
    fn drop(&mut self) {
        // A Rust scope ending is not device completion. Leak the remaining references
        // rather than free potentially mapped frames; only explicit collect releases.
        // This pins memory while gpud lives, not across daemon death/device reset.
        for entry in self.entries.drain(..) {
            core::mem::forget(entry);
        }
    }
}
