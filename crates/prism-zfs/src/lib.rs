//! Read-only ZFS, sans I/O: the on-disk formats of an OpenZFS pool and a reader over
//! whatever gives it sectors (`Disks`). PrismOS reads an existing pool in place with this
//! (single-guest roadmap, Section 6: the host's 47 TB pool on two USB drives) and never
//! writes one: nothing in this crate can.
//!
//! Scope, set by that pool: single-disk top-level vdevs (a stripe; no mirror or raidz),
//! lz4 or no compression, fletcher4 and SHA-256 checksums, embedded block pointers,
//! `hole_birth`; no encryption, dedup or gang blocks. A pool outside the scope is refused
//! with a reason, never guessed at.
//!
//! The codecs (`lz4`, `fletcher`, `blkptr`, `label`) run in host tests; a transport (the
//! block service) supplies `Disks`.

#![no_std]

extern crate alloc;

pub mod blkptr;
pub mod dmu;
pub mod fletcher;
pub mod label;
pub mod lz4;
pub mod pool;
pub mod zap;

use alloc::string::String;

/// Bytes before a vdev's allocatable space: two labels and the boot block.
pub const DATA_START: u64 = 0x40_0000;
pub const SECTOR: u64 = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The transport could not read.
    Io(String),
    /// Not a ZFS structure where one was expected, or one that fails its checksum.
    Corrupt(&'static str),
    /// A valid pool that uses something this reader does not handle.
    Unsupported(String),
}

pub type Result<T> = core::result::Result<T, Error>;

/// The pool's disks, by top-level vdev id: `read` fills `buf` from byte `offset` of the
/// whole device (labels included). Reads are whole sectors.
pub trait Disks {
    fn read(&mut self, vdev: u64, offset: u64, buf: &mut [u8]) -> Result<()>;
}

pub(crate) fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
