//! IPC helpers over the thread's IPC buffer.

use prism_abi::{CapSlot, IPC_CAP_SLOTS, IPC_DATA_WORDS, IpcBuffer, Result, Syscall};

use crate::sys::*;
use crate::ipc_buffer;

pub fn endpoint_create() -> Result<CapSlot> {
    check(syscall0(Syscall::EpCreate)).map(|v| v as CapSlot)
}

pub fn notification_create() -> Result<CapSlot> {
    check(syscall0(Syscall::NtfCreate)).map(|v| v as CapSlot)
}

pub fn signal(ntf: CapSlot, bits: u64) -> Result<()> {
    check(syscall2(Syscall::NtfSignal, ntf as u64, bits)).map(|_| ())
}

pub fn wait(ntf: CapSlot) -> Result<u64> {
    check(syscall1(Syscall::NtfWait, ntf as u64))
}

/// Arm a one-shot timer that signals `bits` on `ntf` after `ms` milliseconds.
pub fn timer_set(ntf: CapSlot, ms: u64, bits: u64) -> Result<()> {
    check(syscall3(Syscall::TimerSet, ntf as u64, ms, bits)).map(|_| ())
}

pub fn poll(ntf: CapSlot) -> Result<u64> {
    check(syscall1(Syscall::NtfPoll, ntf as u64))
}

/// Builder for an outgoing message in the current thread's IPC buffer.
pub struct Message<'a> {
    buf: &'a mut IpcBuffer,
}

impl Message<'_> {
    /// The label this message carries (its request kind).
    pub fn label(&self) -> u64 {
        self.buf.label
    }

    pub fn new(label: u64) -> Self {
        let buf = ipc_buffer();
        buf.label = label;
        buf.len = 0;
        buf.cap_count = 0;
        Message { buf }
    }

    pub fn word(self, w: u64) -> Self {
        if (self.buf.len as usize) < IPC_DATA_WORDS {
            self.buf.data[self.buf.len as usize] = w;
            self.buf.len += 1;
        }
        self
    }

    /// Append bytes as a length word followed by packed words.
    pub fn bytes(self, b: &[u8]) -> Self {
        let max = (IPC_DATA_WORDS - 1 - self.buf.len as usize) * 8;
        let n = b.len().min(max);
        let start = self.buf.len as usize;
        self.buf.data[start] = n as u64;
        let words = n.div_ceil(8);
        for w in 0..words {
            let mut chunk = [0u8; 8];
            let lo = w * 8;
            let hi = (lo + 8).min(n);
            chunk[..hi - lo].copy_from_slice(&b[lo..hi]);
            self.buf.data[start + 1 + w] = u64::from_le_bytes(chunk);
        }
        self.buf.len = (start + 1 + words) as u32;
        self
    }

    pub fn cap(self, slot: CapSlot) -> Self {
        if (self.buf.cap_count as usize) < IPC_CAP_SLOTS {
            self.buf.caps[self.buf.cap_count as usize] = slot;
            self.buf.cap_count += 1;
        }
        self
    }

    pub fn send(self, ep: CapSlot) -> Result<()> {
        check(syscall1(Syscall::Send, ep as u64)).map(|_| ())
    }

    /// Send and wait for the reply, which lands in the same buffer.
    pub fn call(self, ep: CapSlot) -> Result<Reply> {
        check(syscall1(Syscall::Call, ep as u64))?;
        Ok(Reply {
            buf: ipc_buffer(),
        })
    }

    /// Server side: reply to the last caller and wait for the next message.
    pub fn reply_recv(self, ep: CapSlot) -> Result<Reply> {
        check(syscall1(Syscall::ReplyRecv, ep as u64))?;
        Ok(Reply {
            buf: ipc_buffer(),
        })
    }

    pub fn reply(self) -> Result<()> {
        check(syscall0(Syscall::Reply)).map(|_| ())
    }
}

/// Block for a message on `ep`.
pub fn recv(ep: CapSlot) -> Result<Reply> {
    check(syscall1(Syscall::Recv, ep as u64))?;
    Ok(Reply {
        buf: ipc_buffer(),
    })
}

/// A received message (reply or request) in the current thread's IPC buffer.
pub struct Reply {
    buf: &'static mut IpcBuffer,
}

impl Reply {
    pub fn label(&self) -> u64 {
        self.buf.label
    }
    pub fn badge(&self) -> u64 {
        self.buf.badge
    }
    pub fn len(&self) -> usize {
        self.buf.len as usize
    }
    pub fn is_empty(&self) -> bool {
        self.buf.len == 0
    }
    pub fn word(&self, i: usize) -> u64 {
        self.buf.data.get(i).copied().unwrap_or(0)
    }
    pub fn caps(&self) -> &[CapSlot] {
        &self.buf.caps[..(self.buf.cap_count as usize).min(IPC_CAP_SLOTS)]
    }

    /// Read a byte payload written by `Message::bytes` at word `i` into `out`; returns the
    /// number of bytes.
    pub fn bytes_at(&self, i: usize, out: &mut [u8]) -> usize {
        let n = (self.word(i) as usize).min(out.len()).min((IPC_DATA_WORDS - 1 - i) * 8);
        for (k, b) in out[..n].iter_mut().enumerate() {
            let w = self.buf.data[i + 1 + k / 8];
            *b = (w >> ((k % 8) * 8)) as u8;
        }
        n
    }
}

/// Run `f` with the message already built in this thread's IPC buffer kept. Work done
/// after a reply is built (a child started, a task torn down, a parked thread resumed)
/// makes calls of its own through the same buffer: without this the reply sent was
/// theirs (a fork could return the store's answer instead of the child's pid).
pub fn keep_message<R>(f: impl FnOnce() -> R) -> R {
    let kept = *crate::ipc_buffer();
    let r = f();
    let b = crate::ipc_buffer();
    b.label = kept.label;
    b.len = kept.len;
    b.cap_count = kept.cap_count;
    b.data = kept.data;
    b.caps = kept.caps;
    r
}
