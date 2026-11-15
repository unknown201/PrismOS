//! CasFS: the content-addressed object store `casd` serves (proposal
//! `docs/proposals/2026-11-01-casfs.md`).
//!
//! A pool is two devices. The **metadata device** holds two superblocks, the page bitmap
//! regions, the intent log and a copy-on-write B+tree of every table (nodes, tags, tag
//! sets, attributes, aliases, objects, chunk lists, chunks, history). The **data device**
//! holds only content-addressed chunks appended into segments. Nothing here knows about
//! IPC: `casd` wraps a [`Pool`] and serves it.

#![no_std]

extern crate alloc;

pub mod btree;
pub mod cdc;
pub mod codec;
pub mod crypt;
pub mod data;
pub mod dev;
pub mod ilog;
pub mod keys;
pub mod layout;
pub mod pages;
pub mod policy;
pub mod pool;
pub mod query;

pub use dev::BlockDev;
pub use policy::{CommitPolicy, Trigger};
pub use pool::{CommitTail, FormatOptions, Handle, Pool, Stat};

/// Device block and metadata page size.
pub const BLOCK: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The device failed or a request fell outside it.
    Io,
    Corrupt(&'static str),
    NotFound,
    Exists,
    NotEmpty,
    NotFolder,
    IsFolder,
    Invalid(&'static str),
    /// A per-node or per-record bound (proposal Section 14.3).
    Limit(&'static str),
    NoSpace,
    /// The handle is not open, or not open for this.
    BadHandle,
    /// The pool is encrypted and the secret is missing or wrong.
    Locked,
}

pub type Result<T> = core::result::Result<T, Error>;

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Io => f.write_str("i/o error"),
            Error::Corrupt(w) => write!(f, "corrupt {w}"),
            Error::NotFound => f.write_str("not found"),
            Error::Exists => f.write_str("already exists"),
            Error::NotEmpty => f.write_str("folder not empty"),
            Error::NotFolder => f.write_str("not a folder"),
            Error::IsFolder => f.write_str("is a folder"),
            Error::Invalid(w) => write!(f, "invalid {w}"),
            Error::Limit(w) => write!(f, "limit: {w}"),
            Error::NoSpace => f.write_str("no space"),
            Error::BadHandle => f.write_str("bad handle"),
            Error::Locked => f.write_str("locked: the pool is encrypted and the secret is missing or wrong"),
        }
    }
}
