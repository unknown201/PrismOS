//! ZFS, sans I/O: the on-disk formats of an OpenZFS pool, a reader over whatever gives it
//! sectors (`Disks`), and a writer (`txg::Writer`) over what can also store them
//! (`DisksMut`). PrismOS reads an existing pool in place with this (single-guest roadmap,
//! Section 6: the host's 47 TB pool on two USB drives). Writing is under construction
//! (docs/proposals/2026-11-21-native-zfs-rw.md) and is only ever given image files of
//! test pools: a service that holds a `Disks` cannot write.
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

pub mod allocator;
pub mod blkptr;
pub mod brt;
pub mod check;
pub mod dmu;
pub mod fatzap;
pub mod fletcher;
pub mod label;
pub mod lz4;
pub mod pool;
pub mod space;
pub mod spacemap;
pub mod txg;
pub mod zap;
pub mod zil;
pub mod zpl;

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

/// Disks that can be written: what the write path needs, and what a reader is never
/// given. `write` stores whole sectors at byte `offset` of the whole device; `flush`
/// returns once everything written so far is on stable storage (a commit depends on it).
pub trait DisksMut: Disks {
    fn write(&mut self, vdev: u64, offset: u64, data: &[u8]) -> Result<()>;
    /// Bytes of the whole device (its last two labels are found from it).
    fn size(&mut self, vdev: u64) -> Result<u64>;
    fn flush(&mut self) -> Result<()>;
}

/// SHA-256 as ZFS keeps it in a checksum: four words, each the big-endian reading of
/// eight bytes of the digest.
pub(crate) fn sha256_words(data: &[u8]) -> [u64; 4] {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(data);
    let mut words = [0u64; 4];
    for (w, c) in words.iter_mut().zip(digest.chunks_exact(8)) {
        *w = u64::from_be_bytes(c.try_into().unwrap());
    }
    words
}

pub(crate) fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
