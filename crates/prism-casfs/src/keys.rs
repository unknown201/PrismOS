//! Table ids and key encodings. Every table lives in the one B+tree under a one-byte
//! table id; numbers in keys are big-endian so byte order is numeric order.

use alloc::vec::Vec;

pub const CHUNK: u8 = 1; // chunk number -> location, lengths, refcount, digest
pub const CHUNKDIGEST: u8 = 2; // chunk digest -> chunk number
pub const OBJECT: u8 = 3; // object number -> size, digest, refcount, layout
pub const DIGEST: u8 = 4; // object digest -> object number (hashed objects only)
pub const CHUNKLIST: u8 = 5; // (object, start offset) -> run of (chunk, raw length)
pub const INLINE: u8 = 6; // (object, part) -> bytes of a small object
pub const NODE: u8 = 7; // node id -> node record
pub const TAGNAME: u8 = 8; // tag string -> tag id
pub const TAGID: u8 = 9; // tag id -> (node count, tag string)
pub const TAGSET: u8 = 10; // set id -> (member count, sorted tag ids)
pub const SETKEY: u8 = 11; // (hash of tag ids, set id) -> ()
pub const TAG: u8 = 12; // (tag id, set id) -> ()
pub const MEMBERS: u8 = 13; // (set id, node id) -> ()
pub const ATTRKEY: u8 = 14; // attribute name -> key id
pub const ATTRKEYID: u8 = 15; // key id -> attribute name
pub const ATTR: u8 = 16; // (node, key id) -> spilled attribute value
pub const FOLDER: u8 = 17; // folder id -> (parent, explicit, children, name)
pub const ALIAS: u8 = 18; // (folder, name) -> (kind, id)
pub const NODEALIAS: u8 = 19; // (node, folder, name) -> ()
pub const HISTORY: u8 = 20; // (node, seq) -> previous version
pub const UNIQUE: u8 = 21; // tag id -> the node holding it together with `installed`
pub const SEGMENT: u8 = 22; // segment -> (live blocks, sealed)
pub const ZOMBIE: u8 = 23; // node id -> () deleted while open; released at mount
pub const QUOTA: u8 = 24; // principal -> (bytes, nodes)
pub const SNAPNAME: u8 = 25; // snapshot name -> snapshot id
pub const SNAPSHOT: u8 = 26; // snapshot id -> (created, nodes, bytes, name)
pub const SNAPNODE: u8 = 27; // (snapshot id, node) -> (object, size)

pub fn k(table: u8) -> Vec<u8> {
    alloc::vec![table]
}

pub fn k1(table: u8, a: u64) -> Vec<u8> {
    let mut v = k(table);
    v.extend_from_slice(&a.to_be_bytes());
    v
}

pub fn k2(table: u8, a: u64, b: u64) -> Vec<u8> {
    let mut v = k1(table, a);
    v.extend_from_slice(&b.to_be_bytes());
    v
}

pub fn ks(table: u8, s: &[u8]) -> Vec<u8> {
    let mut v = k(table);
    v.extend_from_slice(s);
    v
}

pub fn k1s(table: u8, a: u64, s: &[u8]) -> Vec<u8> {
    let mut v = k1(table, a);
    v.extend_from_slice(s);
    v
}

pub fn k2s(table: u8, a: u64, b: u64, s: &[u8]) -> Vec<u8> {
    let mut v = k2(table, a, b);
    v.extend_from_slice(s);
    v
}

/// The big-endian u64 at byte `at` of a key.
pub fn num(key: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(key[at..at + 8].try_into().unwrap())
}
