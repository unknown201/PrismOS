use core::fmt;
use managed::ManagedSlice;

use super::socket_meta::Meta;
use crate::socket::{AnySocket, Socket};
#[cfg(all(feature = "alloc", feature = "socket-tcp"))]
use crate::{time::Instant, wire::IpAddress};
#[cfg(all(feature = "alloc", feature = "socket-tcp"))]
use alloc::{collections::BTreeMap, collections::BTreeSet, vec::Vec};

/// PrismOS: work lists for TCP sockets (`SocketSet::set_lazy`). Without them every poll
/// walks every socket three times (to find the socket of an incoming segment, to ask each
/// whether it has something to send, and for the time of the next poll); with a thousand
/// connections that walk was most of the stack's cost. With them:
///
/// - `dirty`: the TCP sockets egress dispatches. A socket gets on it when the application
///   takes it mutably (`get_mut`: a send, a receive that opens the window, a close), when
///   a segment for it is processed, when it is added, and when its timer comes due. It
///   leaves when a dispatch sends nothing and the socket's own `poll_at` says it needs
///   nothing now; it stays while it sends, while the device is full and while its
///   neighbor is being discovered.
/// - `timers`: for each TCP socket not on `dirty`, the time its own `poll_at` gave when
///   it left (retransmission, delayed acknowledgement, keep-alive, time-wait, timeout).
/// - `keys`: connection (remote address and port, local address and port) to socket, a
///   hint for incoming segments that carry an ACK or a RST: only a socket with that
///   exact connection accepts one, so the hint, checked with `accepts`, is the socket the
///   walk would find. A SYN without ACK still walks (a listening socket may take it).
/// - `touched`: sockets a segment was processed for or a dispatch ran on since the owner
///   last asked (`take_touched`): the only ones whose state the stack changed.
///
/// Sockets of other kinds (UDP, DHCP, DNS, ICMP) are few and are walked as before.
/// `check` makes each egress walk every socket once more and count the TCP sockets the
/// lists would have missed (`missed`): none, if the above is complete.
#[cfg(all(feature = "alloc", feature = "socket-tcp"))]
#[derive(Debug, Default)]
struct Lazy {
    dirty: Vec<usize>,
    timers: BTreeSet<(Instant, usize)>,
    keys: BTreeMap<(IpAddress, u16, IpAddress, u16), usize>,
    touched: Vec<usize>,
    /// The sockets that are not TCP sockets.
    others: Vec<usize>,
    check: bool,
    missed: u32,
}

/// PrismOS: what an egress pass found for a TCP socket on the work list.
#[cfg(all(feature = "alloc", feature = "socket-tcp"))]
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Outcome {
    /// It sent something, or could not: it stays on the list.
    Keep,
    /// Nothing to send until this time.
    Timer(Instant),
    /// Nothing to send until a segment arrives or the application acts.
    Clean,
}

/// Opaque struct with space for storing one socket.
///
/// This is public so you can use it to allocate space for storing
/// sockets when creating an Interface.
#[derive(Debug, Default)]
pub struct SocketStorage<'a> {
    inner: Option<Item<'a>>,
}

impl<'a> SocketStorage<'a> {
    pub const EMPTY: Self = Self { inner: None };
}

/// An item of a socket set.
#[derive(Debug)]
pub(crate) struct Item<'a> {
    pub(crate) meta: Meta,
    pub(crate) socket: Socket<'a>,
}

/// A handle, identifying a socket in an Interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SocketHandle(usize);

impl fmt::Display for SocketHandle {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// An extensible set of sockets.
///
/// The lifetime `'a` is used when storing a `Socket<'a>`.  If you're using
/// owned buffers for your sockets (passed in as `Vec`s) you can use
/// `SocketSet<'static>`.
#[derive(Debug)]
pub struct SocketSet<'a> {
    sockets: ManagedSlice<'a, SocketStorage<'a>>,
    /// PrismOS: the work lists, when they are on.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    lazy: Option<Lazy>,
}

/// PrismOS: egress passes over lazy sets, the TCP sockets on their dispatch lists and the
/// timers filed, summed (a set's owner reads and clears them for its statistics).
pub static EGRESS_PASSES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static EGRESS_LISTED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// PrismOS: why a dispatched TCP socket stayed on the list: 0 it sent a segment; 1 to 6
/// it sent nothing and its `poll_at` still says now (`tcp::Socket::poll_now_reason`); 7 the
/// device was full and the pass ended.
pub static KEEP_REASON: [core::sync::atomic::AtomicU64; 8] = [const { core::sync::atomic::AtomicU64::new(0) }; 8];
pub static EGRESS_TIMERS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

impl<'a> SocketSet<'a> {
    /// Create a socket set using the provided storage.
    pub fn new<SocketsT>(sockets: SocketsT) -> SocketSet<'a>
    where
        SocketsT: Into<ManagedSlice<'a, SocketStorage<'a>>>,
    {
        let sockets = sockets.into();
        SocketSet {
            sockets,
            #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
            lazy: None,
        }
    }

    /// Add a socket to the set, and return its handle.
    ///
    /// # Panics
    /// This function panics if the storage is fixed-size (not a `Vec`) and is full.
    pub fn add<T: AnySocket<'a>>(&mut self, socket: T) -> SocketHandle {
        fn put<'a>(index: usize, slot: &mut SocketStorage<'a>, socket: Socket<'a>) -> SocketHandle {
            net_trace!("[{}]: adding", index);
            let handle = SocketHandle(index);
            let mut meta = Meta::default();
            meta.handle = handle;
            *slot = SocketStorage {
                inner: Some(Item { meta, socket }),
            };
            handle
        }

        let socket = socket.upcast();
        let handle = self.add_inner(socket, put);
        #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
        self.lazy_added(handle.0);
        handle
    }

    fn add_inner(
        &mut self,
        socket: Socket<'a>,
        put: fn(usize, &mut SocketStorage<'a>, Socket<'a>) -> SocketHandle,
    ) -> SocketHandle {
        for (index, slot) in self.sockets.iter_mut().enumerate() {
            if slot.inner.is_none() {
                return put(index, slot, socket);
            }
        }

        match &mut self.sockets {
            ManagedSlice::Borrowed(_) => panic!("adding a socket to a full SocketSet"),
            #[cfg(feature = "alloc")]
            ManagedSlice::Owned(sockets) => {
                sockets.push(SocketStorage { inner: None });
                let index = sockets.len() - 1;
                put(index, &mut sockets[index], socket)
            }
        }
    }

    /// Get a socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get<T: AnySocket<'a>>(&self, handle: SocketHandle) -> &T {
        match self.sockets[handle.0].inner.as_ref() {
            Some(item) => {
                T::downcast(&item.socket).expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get a mutable socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get_mut<T: AnySocket<'a>>(&mut self, handle: SocketHandle) -> &mut T {
        // PrismOS: what the caller does with it may give it something to send.
        #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
        self.lazy_mark(handle.0);
        match self.sockets[handle.0].inner.as_mut() {
            Some(item) => T::downcast_mut(&mut item.socket)
                .expect("handle refers to a socket of a wrong type"),
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Remove a socket from the set, without changing its state.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set.
    pub fn remove(&mut self, handle: SocketHandle) -> Socket<'a> {
        net_trace!("[{}]: removing", handle.0);
        match self.sockets[handle.0].inner.take() {
            Some(item) => {
                #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
                if let Some(lazy) = &mut self.lazy {
                    if let Some(t) = item.meta.lazy_timer {
                        lazy.timers.remove(&(t, handle.0));
                    }
                    if let Some(key) = item.meta.lazy_key
                        && lazy.keys.get(&key) == Some(&handle.0)
                    {
                        lazy.keys.remove(&key);
                    }
                    if !matches!(item.socket, Socket::Tcp(_)) {
                        lazy.others.retain(|&i| i != handle.0);
                    }
                    // Its entries in `dirty` and `touched` are dropped when those are
                    // next gone through (the slot is empty, or its flag is not set).
                }
                item.socket
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get an iterator to the inner sockets.
    pub fn iter(&self) -> impl Iterator<Item = (SocketHandle, &Socket<'a>)> {
        self.items().map(|i| (i.meta.handle, &i.socket))
    }

    /// Get a mutable iterator to the inner sockets.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (SocketHandle, &mut Socket<'a>)> {
        // PrismOS: the caller may change any of them.
        #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
        self.mark_all();
        self.items_mut().map(|i| (i.meta.handle, &mut i.socket))
    }

    /// Iterate every socket in this set.
    pub(crate) fn items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.sockets.iter().filter_map(|x| x.inner.as_ref())
    }

    /// Iterate every socket in this set.
    pub(crate) fn items_mut(&mut self) -> impl Iterator<Item = &mut Item<'a>> + '_ {
        self.sockets.iter_mut().filter_map(|x| x.inner.as_mut())
    }
}

/// PrismOS: the work lists (see `Lazy`).
#[cfg(all(feature = "alloc", feature = "socket-tcp"))]
impl<'a> SocketSet<'a> {
    /// Turn the work lists on or off. On: egress dispatches only the TCP sockets that have
    /// work, an incoming segment finds its connection by a lookup, and `Interface::poll_at`
    /// asks only the sockets on the lists. Off (the default): every socket is walked, as
    /// upstream does.
    pub fn set_lazy(&mut self, on: bool) {
        if !on {
            self.lazy = None;
            for item in self.items_mut() {
                item.meta.lazy_dirty = false;
                item.meta.lazy_timer = None;
                item.meta.lazy_touched = false;
                item.meta.lazy_key = None;
            }
        } else if self.lazy.is_none() {
            let mut lazy = Lazy::default();
            for (index, slot) in self.sockets.iter().enumerate() {
                if let Some(item) = &slot.inner
                    && !matches!(item.socket, Socket::Tcp(_))
                {
                    lazy.others.push(index);
                }
            }
            self.lazy = Some(lazy);
            self.mark_all();
        }
    }

    /// Every TCP socket is dispatched at the next egress (after a change that no single
    /// socket shows: the interface's addresses or routes).
    pub fn mark_all(&mut self) {
        for index in 0..self.sockets.len() {
            self.lazy_mark(index);
        }
    }

    /// The owner's tag for a socket: what `take_touched` tells it by.
    pub fn set_tag(&mut self, handle: SocketHandle, tag: u32) {
        if let Some(item) = self.sockets[handle.0].inner.as_mut() {
            item.meta.lazy_tag = tag;
        }
    }

    /// The tags of the sockets a segment was processed for or a dispatch ran on since
    /// this was last called: the sockets whose state the stack may have changed.
    pub fn take_touched(&mut self, mut f: impl FnMut(u32)) {
        let Some(lazy) = &mut self.lazy else { return };
        for index in lazy.touched.drain(..) {
            if let Some(item) = self.sockets.get_mut(index).and_then(|s| s.inner.as_mut())
                && core::mem::take(&mut item.meta.lazy_touched)
            {
                f(item.meta.lazy_tag);
            }
        }
    }

    /// Count, at each egress, the TCP sockets a full walk finds with work that the lists
    /// do not hold (a check of the lists themselves; it costs the walk they save).
    pub fn set_check(&mut self, on: bool) {
        if let Some(lazy) = &mut self.lazy {
            lazy.check = on;
        }
    }

    /// How many sockets the check found missing from the lists so far.
    pub fn missed(&self) -> u32 {
        self.lazy.as_ref().map_or(0, |l| l.missed)
    }

    pub(crate) fn is_lazy(&self) -> bool {
        self.lazy.is_some()
    }

    pub(crate) fn lazy_checked(&self) -> bool {
        self.lazy.as_ref().is_some_and(|l| l.check)
    }

    pub(crate) fn lazy_missed(&mut self, count: u32) {
        if let Some(lazy) = &mut self.lazy {
            lazy.missed = lazy.missed.saturating_add(count);
        }
    }

    pub(crate) fn item_at(&mut self, index: usize) -> Option<&mut Item<'a>> {
        self.sockets.get_mut(index).and_then(|s| s.inner.as_mut())
    }

    pub(crate) fn slots(&self) -> usize {
        self.sockets.len()
    }

    fn lazy_added(&mut self, index: usize) {
        let tcp = matches!(self.sockets[index].inner.as_ref().map(|i| &i.socket), Some(Socket::Tcp(_)));
        if let Some(lazy) = &mut self.lazy
            && !tcp
        {
            lazy.others.push(index);
        }
        self.lazy_mark(index);
    }

    /// Put a TCP socket on the list of sockets to dispatch.
    pub(crate) fn lazy_mark(&mut self, index: usize) {
        let Some(lazy) = &mut self.lazy else { return };
        if let Some(item) = self.sockets.get_mut(index).and_then(|s| s.inner.as_mut())
            && matches!(item.socket, Socket::Tcp(_))
            && !item.meta.lazy_dirty
        {
            item.meta.lazy_dirty = true;
            lazy.dirty.push(index);
        }
    }

    /// A segment is about to be processed for this socket.
    pub(crate) fn lazy_ingress(&mut self, index: usize) {
        self.lazy_mark(index);
        self.lazy_touch(index);
    }

    fn lazy_touch(&mut self, index: usize) {
        let Some(lazy) = &mut self.lazy else { return };
        if let Some(item) = self.sockets.get_mut(index).and_then(|s| s.inner.as_mut())
            && !item.meta.lazy_touched
        {
            item.meta.lazy_touched = true;
            lazy.touched.push(index);
        }
    }

    /// The socket filed under a connection, if any (to be checked with `accepts`).
    pub(crate) fn lazy_lookup(&self, key: &(IpAddress, u16, IpAddress, u16)) -> Option<usize> {
        self.lazy.as_ref().and_then(|l| l.keys.get(key).copied())
    }

    /// File a socket under the connection it has now (None: under nothing).
    pub(crate) fn lazy_file(&mut self, index: usize, key: Option<(IpAddress, u16, IpAddress, u16)>) {
        let Some(lazy) = &mut self.lazy else { return };
        let Some(item) = self.sockets.get_mut(index).and_then(|s| s.inner.as_mut()) else { return };
        if item.meta.lazy_key == key {
            return;
        }
        if let Some(old) = item.meta.lazy_key.take()
            && lazy.keys.get(&old) == Some(&index)
        {
            lazy.keys.remove(&old);
        }
        if let Some(key) = key {
            lazy.keys.insert(key, index);
            item.meta.lazy_key = Some(key);
        }
    }

    /// The sockets this egress pass looks at, in order: those that are not TCP sockets,
    /// then the TCP sockets with work, those whose timer has come due among them. None:
    /// the lists are off, every socket is looked at.
    pub(crate) fn egress_begin(&mut self, now: Instant) -> Option<Vec<usize>> {
        let lazy = self.lazy.as_mut()?;
        let mut due = Vec::new();
        while let Some(&(at, index)) = lazy.timers.first() {
            if at > now {
                break;
            }
            lazy.timers.pop_first();
            due.push((at, index));
        }
        for (at, index) in due {
            if let Some(item) = self.sockets.get_mut(index).and_then(|s| s.inner.as_mut())
                && item.meta.lazy_timer == Some(at)
            {
                item.meta.lazy_timer = None;
                self.lazy_mark(index);
            }
        }
        let lazy = self.lazy.as_ref()?;
        let mut list = lazy.others.clone();
        // PrismOS: how long the list is, for its owner's statistics.
        EGRESS_PASSES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        EGRESS_LISTED.fetch_add(lazy.dirty.len() as u64, core::sync::atomic::Ordering::Relaxed);
        EGRESS_TIMERS.fetch_add(lazy.timers.len() as u64, core::sync::atomic::Ordering::Relaxed);
        list.extend(lazy.dirty.iter().copied().filter(|&i| self.sockets.get(i).and_then(|s| s.inner.as_ref()).is_some_and(|item| item.meta.lazy_dirty)));
        Some(list)
    }

    /// What the pass found for the TCP sockets it dispatched: each is noted as worked on;
    /// one with nothing more to send leaves the list, with its timer if it has one.
    pub(crate) fn egress_end(&mut self, outcomes: &[(usize, Outcome)]) {
        if self.lazy.is_none() {
            return;
        }
        for &(index, outcome) in outcomes {
            self.lazy_touch(index);
            let Some(lazy) = &mut self.lazy else { return };
            let Some(item) = self.sockets.get_mut(index).and_then(|s| s.inner.as_mut()) else { continue };
            let timer = match outcome {
                Outcome::Keep => continue,
                Outcome::Timer(at) => Some(at),
                Outcome::Clean => None,
            };
            item.meta.lazy_dirty = false;
            if item.meta.lazy_timer != timer {
                if let Some(old) = item.meta.lazy_timer {
                    lazy.timers.remove(&(old, index));
                }
                if let Some(at) = timer {
                    lazy.timers.insert((at, index));
                }
                item.meta.lazy_timer = timer;
            }
        }
        let Some(lazy) = &mut self.lazy else { return };
        let sockets = &self.sockets;
        lazy.dirty.retain(|&i| sockets.get(i).and_then(|s| s.inner.as_ref()).is_some_and(|item| item.meta.lazy_dirty && matches!(item.socket, Socket::Tcp(_))));
        // A socket may be listed twice (its slot was freed and filled again).
        lazy.dirty.sort_unstable();
        lazy.dirty.dedup();
    }

    /// The sockets `Interface::poll_at` asks: those that are not TCP sockets and the TCP
    /// sockets with work; and the first of the timers of the others.
    pub(crate) fn poll_at_items(&self) -> Option<(impl Iterator<Item = &Item<'a>> + '_, Option<Instant>)> {
        let lazy = self.lazy.as_ref()?;
        let items = lazy.others.iter().chain(lazy.dirty.iter()).filter_map(|&i| self.sockets.get(i).and_then(|s| s.inner.as_ref()));
        Some((items, lazy.timers.first().map(|&(at, _)| at)))
    }
}
