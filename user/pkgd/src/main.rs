//! `pkgd`: the package manager (spec Section 5.6). Stage 3a.
//!
//! Fetches `index.txt` and package archives from the repository over HTTP (TCP through
//! `netd`), verifies each archive's BLAKE3 digest against the index before unpacking,
//! keeps the installed set in memory, and hands files (program binaries, manifests) to
//! `procd` as frames. The store is RAM-only until `blkd` lands in stage 3c.
//!
//! Index format (one package per line): `name version kind file size blake3hex`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_abi::{CapSlot, Rights, net, pkg, slots};
use prism_rt::{cap, dprintln, ipc, mem, sys};
use spin::Mutex;

prism_rt::entry!(main);

const NET: CapSlot = slots::ARG1;
const BLK: CapSlot = slots::ARG2;
const SVC: CapSlot = slots::ARG3;
const FABRIC: CapSlot = slots::ARG4;

/// Kernel file on the ESP: a FAT16 volume written by xtask with `kernel-x86_64` padded to
/// a fixed slot size, so an update overwrites the file's clusters in place.
mod esp {
    use alloc::string::String;
    use alloc::vec::Vec;

    use prism_abi::blk;
    use prism_rt::ipc;

    use super::BLK;

    fn read(lba: u64) -> Result<[u8; 512], String> {
        let r = ipc::Message::new(blk::READ).word(lba).word(blk::PART_ESP).call(BLK).map_err(|e| alloc::format!("blkd: {e:?}"))?;
        if r.label() != 0 {
            return Err(alloc::format!("esp read lba {lba} failed"));
        }
        let mut s = [0u8; 512];
        if r.bytes_at(0, &mut s) != 512 {
            return Err(String::from("short esp read"));
        }
        Ok(s)
    }

    fn write(lba: u64, data: &[u8; 512]) -> Result<(), String> {
        let r = ipc::Message::new(blk::WRITE).word(lba).word(blk::PART_ESP).bytes(data).call(BLK).map_err(|e| alloc::format!("blkd: {e:?}"))?;
        if r.label() != 0 {
            return Err(alloc::format!("esp write lba {lba} failed"));
        }
        Ok(())
    }

    struct Fat {
        sectors_per_cluster: u64,
        fat_start: u64,
        fat_sectors: u64,
        root_start: u64,
        root_sectors: u64,
        data_start: u64,
    }

    fn bpb() -> Result<Fat, String> {
        let b = read(0)?;
        let bytes_per_sector = u16::from_le_bytes([b[11], b[12]]) as u64;
        if bytes_per_sector != 512 {
            return Err(alloc::format!("ESP sector size {bytes_per_sector}"));
        }
        let sectors_per_cluster = b[13] as u64;
        let reserved = u16::from_le_bytes([b[14], b[15]]) as u64;
        let fats = b[16] as u64;
        let root_entries = u16::from_le_bytes([b[17], b[18]]) as u64;
        let fat_sectors = u16::from_le_bytes([b[22], b[23]]) as u64;
        if fat_sectors == 0 || root_entries == 0 {
            return Err(String::from("ESP is not FAT12/16 (xtask formats it FAT16)"));
        }
        let root_sectors = (root_entries * 32).div_ceil(512);
        let root_start = reserved + fats * fat_sectors;
        Ok(Fat {
            sectors_per_cluster,
            fat_start: reserved,
            fat_sectors,
            root_start,
            root_sectors,
            data_start: root_start + root_sectors,
        })
    }

    /// (first cluster, size) of `kernel-x86_64` in the root directory, matched by its long name.
    fn find_kernel(f: &Fat) -> Result<(u32, u32), String> {
        let mut lfn = String::new();
        for s in 0..f.root_sectors {
            let sec = read(f.root_start + s)?;
            for e in sec.chunks(32) {
                if e[0] == 0 {
                    return Err(String::from("kernel-x86_64 not in the ESP root directory"));
                }
                if e[0] == 0xE5 {
                    lfn.clear();
                    continue;
                }
                if e[11] == 0x0F {
                    // Long-name entry: 13 UCS-2 chars at 1..11, 14..26, 28..32; sequence in e[0].
                    let mut part = String::new();
                    for range in [1..11, 14..26, 28..32] {
                        for c in e[range].chunks(2) {
                            let u = u16::from_le_bytes([c[0], c[1]]);
                            if u == 0 || u == 0xFFFF {
                                break;
                            }
                            part.push(char::from_u32(u as u32).unwrap_or('?'));
                        }
                    }
                    lfn = part + &lfn; // entries come last-part first
                    continue;
                }
                let name = lfn.clone();
                lfn.clear();
                if name == "kernel-x86_64" {
                    let cluster = u16::from_le_bytes([e[26], e[27]]) as u32 | ((u16::from_le_bytes([e[20], e[21]]) as u32) << 16);
                    let size = u32::from_le_bytes([e[28], e[29], e[30], e[31]]);
                    return Ok((cluster, size));
                }
            }
        }
        Err(String::from("kernel-x86_64 not in the ESP root directory"))
    }

    fn chain(f: &Fat, first: u32) -> Result<Vec<u32>, String> {
        let mut out = Vec::new();
        let mut c = first;
        let mut cache: Option<(u64, [u8; 512])> = None;
        while (2..0xFFF8).contains(&c) {
            out.push(c);
            let off = c as u64 * 2;
            let lba = f.fat_start + off / 512;
            let sec = match &cache {
                Some((l, s)) if *l == lba => *s,
                _ => {
                    let s = read(lba)?;
                    cache = Some((lba, s));
                    s
                }
            };
            let i = (off % 512) as usize;
            c = u16::from_le_bytes([sec[i], sec[i + 1]]) as u32;
            if out.len() > 65536 {
                return Err(String::from("FAT chain loop"));
            }
        }
        let _ = f.fat_sectors;
        Ok(out)
    }

    /// Overwrite the kernel file's clusters with `data` (zero padded). Fails when the file
    /// is smaller than `data`: the slot size is fixed by xtask.
    pub fn write_kernel(data: &[u8]) -> Result<(u32, usize), String> {
        let f = bpb()?;
        let (first, size) = find_kernel(&f)?;
        if data.len() > size as usize {
            return Err(alloc::format!("new kernel ({} bytes) exceeds the ESP slot ({size} bytes)", data.len()));
        }
        let clusters = chain(&f, first)?;
        // Write the new bytes plus one zeroed sector; the rest of the slot keeps stale
        // bytes, which the bootloader never reads (it follows the ELF headers).
        let needed = data.len() + 512;
        let mut written = 0usize;
        let mut sec = [0u8; 512];
        'clusters: for c in &clusters {
            let lba0 = f.data_start + (*c as u64 - 2) * f.sectors_per_cluster;
            for s in 0..f.sectors_per_cluster {
                sec.fill(0);
                let off = written;
                if off < data.len() {
                    let end = (off + 512).min(data.len());
                    sec[..end - off].copy_from_slice(&data[off..end]);
                }
                write(lba0 + s, &sec)?;
                written += 512;
                if written >= needed || written >= size as usize {
                    break 'clusters;
                }
            }
        }
        Ok((size, written / 512))
    }
}
const BIT_TCP: u64 = 1 << 0;
const BIT_TIMEOUT: u64 = 1 << 1;
const FETCH_TIMEOUT_MS: u64 = 15_000;
const MAX_BODY: usize = 16 << 20;

#[derive(Clone)]
struct IndexEntry {
    name: String,
    version: String,
    kind: String,
    file: String,
    size: u64,
    digest: String,
}

struct Installed {
    name: String,
    version: String,
    kind: String,
    digest: String,
    files: Vec<(String, Vec<u8>)>,
}

struct State {
    repo: Option<(u32, u16)>,
    index: Vec<IndexEntry>,
    installed: Vec<Installed>,
    ntf: CapSlot,
    store: Option<store::Store>,
    /// The build id of the ramdisk (`build.txt`): its programs count as installed at
    /// version `0.1.0-<build>`.
    ramdisk_build: String,
}

static STATE: Mutex<State> = Mutex::new(State {
    repo: None,
    index: Vec::new(),
    installed: Vec::new(),
    ramdisk_build: String::new(),
    ntf: 0,
    store: None,
});

/// The content-addressed store (spec Sections 5.4 and 5.6) over `blkd`'s sector service.
///
/// Every stored thing is an *object* named by its BLAKE3 digest, exactly as `/cas/objects/
/// e3/b0c4...` in the spec; identical content is stored once. *Refs* give objects human
/// names: `name@version -> digest`, with the installed flag. An object is re-hashed when it
/// is read back, and a mismatch is a security violation: the ref is refused, not loaded.
///
/// Layout, 512-byte sectors:
///   0        superblock: `PRSMCAS1`, version u32, objects u32, refs u32, next_free u64,
///            capacity u64
///   1..=32   object table, 256 entries of 64 bytes: flags u8, kind u8, pad u16, size u32,
///            start_lba u64, digest [u8; 32], reserved [u8; 16]
///   33..=64  ref table, 128 entries of 128 bytes: flags u8, name_len u8, ver_len u8,
///            kind u8, digest [u8; 32], name [u8; 40], version [u8; 32], reserved [u8; 20]
///   65..     object data, sector aligned. Unreferenced objects stay until `cas gc` exists.
mod store {
    use alloc::string::String;
    use alloc::vec::Vec;

    use prism_abi::blk;
    use prism_rt::ipc;

    use super::BLK;

    const MAGIC: &[u8; 8] = b"PRSMCAS1";
    const OBJECTS: usize = 256;
    const OBJ_ENTRY: usize = 64;
    const OBJ_LBA: u64 = 1;
    const OBJ_SECTORS: u64 = 32;
    const REFS: usize = 128;
    const REF_ENTRY: usize = 128;
    const REF_LBA: u64 = OBJ_LBA + OBJ_SECTORS;
    const REF_SECTORS: u64 = 32;
    const DATA_START: u64 = REF_LBA + REF_SECTORS;

    /// (name, version, kind, digest, installed)
    pub type RefEntry = (String, String, String, String, bool);

    pub struct Record {
        pub name: String,
        pub version: String,
        pub kind: String,
        pub digest: String,
        pub archive: Vec<u8>,
    }

    #[derive(Clone)]
    pub struct ObjectInfo {
        pub digest: String,
        pub size: u32,
        pub start_lba: u64,
    }

    pub struct Store {
        pub sectors: u64,
        next_free: u64,
    }

    fn read(lba: u64) -> Result<[u8; 512], String> {
        let r = ipc::Message::new(blk::READ).word(lba).word(blk::PART_STORE).call(BLK).map_err(|e| alloc::format!("blkd: {e:?}"))?;
        if r.label() != 0 {
            return Err(alloc::format!("read lba {lba} failed"));
        }
        let mut s = [0u8; 512];
        if r.bytes_at(0, &mut s) != 512 {
            return Err(alloc::format!("short read at lba {lba}"));
        }
        Ok(s)
    }

    fn write(lba: u64, data: &[u8; 512]) -> Result<(), String> {
        let r = ipc::Message::new(blk::WRITE).word(lba).word(blk::PART_STORE).bytes(data).call(BLK).map_err(|e| alloc::format!("blkd: {e:?}"))?;
        if r.label() != 0 {
            return Err(alloc::format!("write lba {lba} failed"));
        }
        Ok(())
    }

    pub fn hex_to_bytes(h: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, pair) in h.as_bytes().chunks(2).take(32).enumerate() {
            let s = core::str::from_utf8(pair).unwrap_or("00");
            out[i] = u8::from_str_radix(s, 16).unwrap_or(0);
        }
        out
    }

    pub fn bytes_to_hex(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for x in b {
            s.push_str(&alloc::format!("{x:02x}"));
        }
        s
    }

    /// `/cas/objects/<2 hex>/<62 hex>`, the spec's path form of a digest.
    pub fn object_path(digest: &str) -> String {
        if digest.len() >= 2 { alloc::format!("/cas/objects/{}/{}", &digest[..2], &digest[2..]) } else { String::from("/cas/objects/?") }
    }

    fn read_data(start: u64, size: usize) -> Result<Vec<u8>, String> {
        let mut data = Vec::with_capacity(size);
        for s in 0..(size as u64).div_ceil(512) {
            data.extend_from_slice(&read(start + s)?);
        }
        data.truncate(size);
        Ok(data)
    }

    impl Store {
        /// Open the store, formatting it when the superblock is missing. Returns the
        /// store and every installed ref whose object verifies.
        pub fn open() -> Result<(Store, Vec<Record>), String> {
            let info = ipc::Message::new(blk::INFO).call(BLK).map_err(|e| alloc::format!("blkd: {e:?}"))?;
            let sectors = info.word(0);
            if sectors < DATA_START + 64 {
                return Err(String::from("no store partition"));
            }
            let sb = read(0)?;
            let mut st = Store { sectors, next_free: DATA_START };
            if &sb[0..8] != MAGIC {
                st.format()?;
                return Ok((st, Vec::new()));
            }
            st.next_free = u64::from_le_bytes(sb[20..28].try_into().unwrap()).max(DATA_START);
            let objects = st.objects()?;
            let mut records = Vec::new();
            for (name, version, kind, digest, installed) in st.refs()? {
                if !installed {
                    continue;
                }
                let Some(obj) = objects.iter().find(|o| o.digest == digest) else {
                    super::dprintln!("cas: ref {name}@{version} points at a missing object {}..", &digest[..12]);
                    continue;
                };
                let archive = read_data(obj.start_lba, obj.size as usize)?;
                let actual = bytes_to_hex(blake3::hash(&archive).as_bytes());
                if actual != digest {
                    super::dprintln!("cas: SECURITY VIOLATION: object {} does not hash to its name ({}..); ref {name}@{version} refused", object_path(&digest), &actual[..12]);
                    continue;
                }
                records.push(Record { name, version, kind, digest, archive });
            }
            Ok((st, records))
        }

        fn write_superblock(&self) -> Result<(), String> {
            let mut sb = [0u8; 512];
            sb[0..8].copy_from_slice(MAGIC);
            sb[8..12].copy_from_slice(&1u32.to_le_bytes());
            sb[12..16].copy_from_slice(&(OBJECTS as u32).to_le_bytes());
            sb[16..20].copy_from_slice(&(REFS as u32).to_le_bytes());
            sb[20..28].copy_from_slice(&self.next_free.to_le_bytes());
            sb[28..36].copy_from_slice(&self.sectors.to_le_bytes());
            write(0, &sb)
        }

        pub fn format(&mut self) -> Result<(), String> {
            let zero = [0u8; 512];
            for i in OBJ_LBA..DATA_START {
                write(i, &zero)?;
            }
            self.next_free = DATA_START;
            self.write_superblock()
        }

        /// Every object in the table.
        pub fn objects(&self) -> Result<Vec<ObjectInfo>, String> {
            let mut out = Vec::new();
            for i in 0..OBJECTS {
                let sec = read(OBJ_LBA + (i / 8) as u64)?;
                let e = &sec[(i % 8) * OBJ_ENTRY..(i % 8 + 1) * OBJ_ENTRY];
                if e[0] & 1 == 0 {
                    continue;
                }
                out.push(ObjectInfo {
                    size: u32::from_le_bytes(e[4..8].try_into().unwrap()),
                    start_lba: u64::from_le_bytes(e[8..16].try_into().unwrap()),
                    digest: bytes_to_hex(&e[16..48]),
                });
            }
            Ok(out)
        }

        /// Every ref: (name, version, kind, digest, installed).
        pub fn refs(&self) -> Result<Vec<RefEntry>, String> {
            let mut out = Vec::new();
            for i in 0..REFS {
                let sec = read(REF_LBA + (i / 4) as u64)?;
                let e = &sec[(i % 4) * REF_ENTRY..(i % 4 + 1) * REF_ENTRY];
                if e[0] & 1 == 0 {
                    continue;
                }
                let name_len = (e[1] as usize).min(40);
                let ver_len = (e[2] as usize).min(32);
                let kind = match e[3] {
                    1 => "program",
                    2 => "manifest",
                    3 => "command",
                    4 => "service",
                    5 => "kernel",
                    _ => "other",
                };
                let digest = bytes_to_hex(&e[4..36]);
                let name = String::from(core::str::from_utf8(&e[36..36 + name_len]).unwrap_or("?"));
                let version = String::from(core::str::from_utf8(&e[76..76 + ver_len]).unwrap_or("?"));
                out.push((name, version, String::from(kind), digest, e[0] & 2 != 0));
            }
            Ok(out)
        }

        /// Store `archive` as the object named by `digest` (no-op when present), then point
        /// the ref `name` at it, replacing an older ref of the same name.
        pub fn put(&mut self, name: &str, version: &str, kind: &str, digest: &str, archive: &[u8]) -> Result<bool, String> {
            // Object.
            let objects = self.objects()?;
            let deduped = objects.iter().any(|o| o.digest == digest);
            if !deduped {
                let nsec = (archive.len() as u64).div_ceil(512);
                if self.next_free + nsec > self.sectors {
                    return Err(alloc::format!("store full ({} of {} sectors used)", self.next_free, self.sectors));
                }
                let start = self.next_free;
                let mut sec = [0u8; 512];
                for s in 0..nsec {
                    sec.fill(0);
                    let off = (s * 512) as usize;
                    let end = (off + 512).min(archive.len());
                    sec[..end - off].copy_from_slice(&archive[off..end]);
                    write(start + s, &sec)?;
                }
                let slot = (0..OBJECTS)
                    .find(|&i| {
                        read(OBJ_LBA + (i / 8) as u64).map(|sec| sec[(i % 8) * OBJ_ENTRY] & 1 == 0).unwrap_or(false)
                    })
                    .ok_or("object table full (256 objects)")?;
                let mut d = read(OBJ_LBA + (slot / 8) as u64)?;
                let e = &mut d[(slot % 8) * OBJ_ENTRY..(slot % 8 + 1) * OBJ_ENTRY];
                e.fill(0);
                e[0] = 1;
                e[4..8].copy_from_slice(&(archive.len() as u32).to_le_bytes());
                e[8..16].copy_from_slice(&start.to_le_bytes());
                e[16..48].copy_from_slice(&hex_to_bytes(digest));
                write(OBJ_LBA + (slot / 8) as u64, &d)?;
                self.next_free = start + nsec;
                self.write_superblock()?;
            }
            // Ref: reuse the entry with this name, else the first free one.
            let mut chosen: Option<usize> = None;
            let mut first_free: Option<usize> = None;
            for i in 0..REFS {
                let d = read(REF_LBA + (i / 4) as u64)?;
                let e = &d[(i % 4) * REF_ENTRY..(i % 4 + 1) * REF_ENTRY];
                if e[0] & 1 == 0 {
                    first_free.get_or_insert(i);
                } else {
                    let n = (e[1] as usize).min(40);
                    if core::str::from_utf8(&e[36..36 + n]).unwrap_or("") == name {
                        chosen = Some(i);
                        break;
                    }
                }
            }
            let i = chosen.or(first_free).ok_or("ref table full (128 refs)")?;
            let mut d = read(REF_LBA + (i / 4) as u64)?;
            let e = &mut d[(i % 4) * REF_ENTRY..(i % 4 + 1) * REF_ENTRY];
            e.fill(0);
            e[0] = 1 | 2;
            let nb = &name.as_bytes()[..name.len().min(40)];
            let vb = &version.as_bytes()[..version.len().min(32)];
            e[1] = nb.len() as u8;
            e[2] = vb.len() as u8;
            e[3] = match kind {
                "program" => 1,
                "manifest" => 2,
                "command" => 3,
                "service" => 4,
                "kernel" => 5,
                _ => 0,
            };
            e[4..36].copy_from_slice(&hex_to_bytes(digest));
            e[36..36 + nb.len()].copy_from_slice(nb);
            e[76..76 + vb.len()].copy_from_slice(vb);
            write(REF_LBA + (i / 4) as u64, &d)?;
            Ok(deduped)
        }

        /// Clear the installed flag of a ref (the object stays for later reuse).
        pub fn remove(&mut self, name: &str) -> Result<bool, String> {
            for i in 0..REFS {
                let mut d = read(REF_LBA + (i / 4) as u64)?;
                let e = &mut d[(i % 4) * REF_ENTRY..(i % 4 + 1) * REF_ENTRY];
                if e[0] & 1 == 1 {
                    let n = (e[1] as usize).min(40);
                    if core::str::from_utf8(&e[36..36 + n]).unwrap_or("") == name {
                        e[0] &= !2;
                        write(REF_LBA + (i / 4) as u64, &d)?;
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }

        /// Re-hash every object; returns (ok, bad) counts and the bad paths.
        pub fn verify(&self) -> Result<(usize, Vec<String>), String> {
            let mut ok = 0;
            let mut bad = Vec::new();
            for o in self.objects()? {
                let data = read_data(o.start_lba, o.size as usize)?;
                if bytes_to_hex(blake3::hash(&data).as_bytes()) == o.digest {
                    ok += 1;
                } else {
                    bad.push(object_path(&o.digest));
                }
            }
            Ok((ok, bad))
        }
    }
}

/// Unpack an archive into (file name, bytes) pairs, skipping package.toml.
fn unpack(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let archive = prism_tar::Archive::new(data);
    let mut files = Vec::new();
    for entry in archive.entries() {
        let fname = entry.name.trim_start_matches("./");
        if fname == "package.toml" || fname.is_empty() {
            continue;
        }
        files.push((String::from(fname), entry.data.to_vec()));
    }
    files
}

// --- HTTP over netd TCP -------------------------------------------------------------------------

fn tcp_call(label: u64, m: ipc::Message) -> Result<ipc::Reply, String> {
    let _ = label;
    m.call(NET).map_err(|e| alloc::format!("netd: {e:?}"))
}

/// GET `path` from the repository; returns the body.
fn http_get(ip: u32, port: u16, host: &str, path: &str) -> Result<Vec<u8>, String> {
    // One notification per fetch: a timer armed by an earlier attempt then signals a dead
    // object instead of the next fetch.
    let ntf = ipc::notification_create().map_err(|e| alloc::format!("{e:?}"))?;
    let r = http_get_inner(ip, port, host, path, ntf);
    let _ = cap::delete(ntf);
    r
}

fn http_get_inner(ip: u32, port: u16, host: &str, path: &str, ntf: CapSlot) -> Result<Vec<u8>, String> {
    let r = tcp_call(net::TCP_CONNECT, ipc::Message::new(net::TCP_CONNECT).word(ip as u64).word(port as u64))?;
    if r.label() != 0 {
        return Err(match r.label() {
            2 => String::from("no network address yet"),
            _ => String::from("connect failed"),
        });
    }
    let h = r.word(0);
    let result = (|| {
        let for_netd = cap::copy(0, ntf, 0, Rights::SEND).map_err(|e| alloc::format!("{e:?}"))?;
        let r = tcp_call(net::TCP_SUBSCRIBE, ipc::Message::new(net::TCP_SUBSCRIBE).word(h).word(BIT_TCP).cap(for_netd))?;
        if r.label() != 0 {
            return Err(String::from("subscribe failed"));
        }
        let request = alloc::format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: prismos-pkgd/0.1\r\nConnection: close\r\n\r\n");
        let deadline = sys::uptime_ms() + FETCH_TIMEOUT_MS;
        let _ = ipc::timer_set(ntf, FETCH_TIMEOUT_MS, BIT_TIMEOUT);
        let mut sent = 0;
        let req = request.as_bytes();
        let t_start = sys::uptime_ms();
        let mut waits = 0u32;
        while sent < req.len() {
            let r = tcp_call(net::TCP_SEND, ipc::Message::new(net::TCP_SEND).word(h).bytes(&req[sent..]))?;
            if r.label() != 0 {
                return Err(String::from("send failed"));
            }
            let n = r.word(0) as usize;
            if n == 0 {
                let bits = ipc::wait(ntf).unwrap_or(0);
                waits += 1;
                if bits & BIT_TIMEOUT != 0 || sys::uptime_ms() > deadline {
                    let st = tcp_call(net::TCP_RECV, ipc::Message::new(net::TCP_RECV).word(h)).map(|r| r.word(0)).unwrap_or(99);
                    dprintln!("pkgd: send timeout: bits={bits:#x} after {} ms, {waits} waits, tcp state {st}", sys::uptime_ms() - t_start);
                    return Err(String::from("timeout while sending"));
                }
            }
            sent += n;
        }
        let mut body: Vec<u8> = Vec::new();
        let mut buf = [0u8; net::MAX_BYTES];
        loop {
            let r = tcp_call(net::TCP_RECV, ipc::Message::new(net::TCP_RECV).word(h))?;
            if r.label() != 0 {
                return Err(String::from("recv failed"));
            }
            let n = r.bytes_at(1, &mut buf);
            if n > 0 {
                if body.len() + n > MAX_BODY {
                    return Err(String::from("response too large"));
                }
                body.extend_from_slice(&buf[..n]);
                continue;
            }
            if r.word(0) == net::TCP_FINISHED {
                break;
            }
            let bits = ipc::wait(ntf).unwrap_or(0);
            if bits & BIT_TIMEOUT != 0 || sys::uptime_ms() > deadline {
                return Err(alloc::format!("timeout after {} bytes", body.len()));
            }
        }
        // Parse the status line and headers.
        let hdr_end = find(&body, b"\r\n\r\n").ok_or("malformed HTTP response")?;
        let head = core::str::from_utf8(&body[..hdr_end]).map_err(|_| "non-UTF-8 headers")?;
        let status: u32 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        if status != 200 {
            return Err(alloc::format!("HTTP {status} for {path}"));
        }
        let content_length = head
            .lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-length")).map(|(_, v)| v.trim().parse::<usize>().ok()))
            .flatten();
        let mut data = body.split_off(hdr_end + 4);
        if let Some(cl) = content_length {
            if data.len() < cl {
                return Err(alloc::format!("short body: {} of {cl} bytes", data.len()));
            }
            data.truncate(cl);
        }
        Ok(data)
    })();
    let _ = tcp_call(net::TCP_CLOSE, ipc::Message::new(net::TCP_CLOSE).word(h));
    result
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn ipv4_str(ip: u32) -> String {
    let b = ip.to_be_bytes();
    alloc::format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

fn parse_ipv4(s: &str) -> Option<u32> {
    let mut out = [0u8; 4];
    let mut n = 0;
    for part in s.trim().split('.') {
        if n == 4 {
            return None;
        }
        out[n] = part.parse().ok()?;
        n += 1;
    }
    (n == 4).then(|| u32::from_be_bytes(out))
}

fn parse_repo(s: &str) -> Option<(u32, u16)> {
    let (ip, port) = match s.trim().split_once(':') {
        Some((ip, p)) => (ip, p.parse().ok()?),
        None => (s.trim(), 80),
    };
    Some((parse_ipv4(ip)?, port))
}

// --- repository ---------------------------------------------------------------------------------

fn refresh_index() -> Result<Vec<IndexEntry>, String> {
    let (ip, port) = STATE.lock().repo.ok_or("no repository configured (pkg repo <ip[:port]>)")?;
    let body = http_get(ip, port, &ipv4_str(ip), "/index.txt")?;
    let text = core::str::from_utf8(&body).map_err(|_| "index is not UTF-8")?;
    let mut entries = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || line.starts_with('#') {
            continue;
        }
        entries.push(IndexEntry {
            name: f[0].into(),
            version: f[1].into(),
            kind: f[2].into(),
            file: f[3].into(),
            size: f[4].parse().unwrap_or(0),
            digest: f[5].into(),
        });
    }
    STATE.lock().index = entries.clone();
    Ok(entries)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&alloc::format!("{b:02x}"));
    }
    s
}

fn install(name: &str) -> Result<String, String> {
    let entries = refresh_index()?;
    let e = entries.iter().find(|e| e.name == name).ok_or_else(|| alloc::format!("{name}: not in the repository"))?.clone();
    let (ip, port) = STATE.lock().repo.ok_or("no repository")?;
    let data = http_get(ip, port, &ipv4_str(ip), &alloc::format!("/{}", e.file))?;
    if data.len() as u64 != e.size {
        return Err(alloc::format!("{name}: size {} does not match the index ({})", data.len(), e.size));
    }
    let digest = hex(blake3::hash(&data).as_bytes());
    if digest != e.digest {
        return Err(alloc::format!("{name}: BLAKE3 mismatch (got {}.., index {}..)", &digest[..12], &e.digest[..12]));
    }
    let files = unpack(&data);
    if files.is_empty() {
        return Err(alloc::format!("{name}: archive has no files"));
    }
    // Kernel packages go to the ESP, not the process store.
    if e.kind == "kernel" {
        let kernel = files.iter().find(|(f, _)| f == "kernel-x86_64").map(|(_, d)| d.clone()).ok_or("kernel package has no kernel-x86_64")?;
        let (slot, clusters) = esp::write_kernel(&kernel)?;
        dprintln!("pkgd: kernel {} written to the ESP ({} bytes, {clusters} sectors, slot {slot} bytes); reboot to run it", e.version, kernel.len());
        let mut st = STATE.lock();
        if let Some(store) = st.store.as_mut() {
            let _ = store.put(&e.name, &e.version, &e.kind, &digest, &data);
        }
        st.installed.retain(|i| i.name != name);
        st.installed.push(Installed { name: e.name.clone(), version: e.version.clone(), kind: e.kind.clone(), digest: digest.clone(), files: Vec::new() });
        return Ok(alloc::format!("{} {} {} (written to the ESP; `svc reboot` to boot it)", e.name, e.version, digest));
    }
    let mut st = STATE.lock();
    let persisted = match st.store.as_mut() {
        Some(store) => match store.put(&e.name, &e.version, &e.kind, &digest, &data) {
            Ok(true) => "object already in the store, ref updated",
            Ok(false) => "stored",
            Err(err) => {
                dprintln!("pkgd: {}: not persisted: {err}", e.name);
                "RAM only"
            }
        },
        None => "RAM only (no store)",
    };
    st.installed.retain(|i| i.name != name);
    st.installed.push(Installed {
        name: e.name.clone(),
        version: e.version.clone(),
        kind: e.kind.clone(),
        digest: digest.clone(),
        files,
    });
    dprintln!("pkgd: installed {} {} ({} bytes, {}.., {persisted})", e.name, e.version, data.len(), &digest[..12]);
    drop(st);
    // A service package replaces the running instance through the supervisor.
    if e.kind == "service" {
        let binary = unpack(&data).into_iter().find(|(f, _)| *f == e.name).map(|(_, d)| d).ok_or("service package has no binary")?;
        let pages = (binary.len() as u64).div_ceil(4096).max(1);
        let (frame, va) = mem::alloc_mapped(pages).map_err(|err| alloc::format!("{err:?}"))?;
        // SAFETY: pages writable pages mapped at va.
        unsafe { core::ptr::copy_nonoverlapping(binary.as_ptr(), va as *mut u8, binary.len()) };
        let _ = mem::unmap_from(0, va, pages);
        let r = ipc::Message::new(prism_abi::svc::RESTART).word(binary.len() as u64).bytes(e.name.as_bytes()).cap(frame).call(SVC);
        let _ = cap::delete(frame);
        let mut b = [0u8; 200];
        return match r {
            Ok(r) => {
                let n = r.bytes_at(0, &mut b);
                let t = core::str::from_utf8(&b[..n]).unwrap_or("");
                if r.label() == 0 { Ok(alloc::format!("{} {} {} ({t})", e.name, e.version, digest)) } else { Err(alloc::format!("installed but restart failed: {t}")) }
            }
            Err(err) => Ok(alloc::format!("{} {} {} (restart requested: {err:?})", e.name, e.version, digest)),
        };
    }
    Ok(alloc::format!("{} {} {}", e.name, e.version, digest))
}

fn list_text() -> Result<String, String> {
    let entries = refresh_index()?;
    let st = STATE.lock();
    let mut out = String::new();
    for e in &entries {
        let inst = st.installed.iter().find(|i| i.name == e.name);
        let (installed, updatable) = match inst {
            Some(i) => (1, (i.digest != e.digest) as u8),
            None => (0, 0),
        };
        out.push_str(&alloc::format!("{} {} {} {} {} {}\n", e.name, e.version, e.kind, e.size, installed, updatable));
    }
    Ok(out)
}

/// Bring every package the repository offers to its repository version: installed ones
/// whose digest changed, and the ramdisk's own programs, services, manifests and kernel,
/// which count as installed at the ramdisk's build (`build.txt`). After `cargo xtask
/// publish`, `pkg update @all` is how the nodes move on without a flash.
fn update_all() -> Result<String, String> {
    let entries = refresh_index()?;
    let (installed, build): (Vec<(String, String)>, String) = {
        let st = STATE.lock();
        (st.installed.iter().map(|i| (i.name.clone(), i.digest.clone())).collect(), st.ramdisk_build.clone())
    };
    let mut out = String::new();
    let (mut updated, mut current) = (0, 0);
    for e in &entries {
        let stale = match installed.iter().find(|(n, _)| *n == e.name) {
            Some((_, digest)) => *digest != e.digest,
            None => !build.is_empty() && !e.version.ends_with(&alloc::format!("-{build}")),
        };
        if stale {
            match install(&e.name) {
                Ok(r) => {
                    updated += 1;
                    out.push_str(&alloc::format!("updated {r}\n"));
                }
                Err(err) => out.push_str(&alloc::format!("failed {}: {err}\n", e.name)),
            }
        } else {
            current += 1;
        }
    }
    out.push_str(&alloc::format!("{updated} updated, {current} already at the repository version (ramdisk build {})\n", if build.is_empty() { "unknown" } else { &build }));
    Ok(out)
}

// --- server ----------------------------------------------------------------------------------------

fn main(_arg: u64) {
    let ntf = ipc::notification_create().expect("pkgd notification");
    STATE.lock().ntf = ntf;

    // Repository address from pkg.conf in the ramdisk, if xtask put one there.
    if let Ok((_, frames)) = mem::frame_info(slots::RAMDISK)
        && let Ok(va) = mem::map_frame(slots::RAMDISK, frames, Rights::READ)
    {
        // SAFETY: frames pages mapped read-only.
        let rd = unsafe { core::slice::from_raw_parts(va as *const u8, (frames * 4096) as usize) };
        if let Some(b) = prism_tar::Archive::new(rd).find("build.txt") {
            STATE.lock().ramdisk_build = String::from(core::str::from_utf8(b.data).unwrap_or("").trim());
        }
        if let Some(conf) = prism_tar::Archive::new(rd).find("pkg.conf") {
            for line in core::str::from_utf8(conf.data).unwrap_or("").lines() {
                if let Some(v) = line.strip_prefix("repo=") {
                    STATE.lock().repo = parse_repo(v);
                }
            }
        }
        let _ = mem::unmap_from(0, va, frames);
    }
    match STATE.lock().repo {
        Some((ip, port)) => dprintln!("pkgd: repository {}:{port}", ipv4_str(ip)),
        None => dprintln!("pkgd: no repository configured"),
    }
    // Reachable as `pkgd@<node>` for cluster-wide updates.
    if let Ok(send_side) = cap::copy(0, slots::ARG0, 0, Rights::SEND) {
        let _ = ipc::Message::new(prism_abi::fabric::REGISTER).bytes(b"pkgd").cap(send_side).call(FABRIC);
    }
    // Persistent store: load what survived the last boot.
    match store::Store::open() {
        Ok((st, records)) => {
            let mut s = STATE.lock();
            for r in records {
                let files = unpack(&r.archive);
                dprintln!("pkgd: restored {} {} ({} files) from the store", r.name, r.version, files.len());
                s.installed.push(Installed {
                    name: r.name,
                    version: r.version,
                    kind: r.kind,
                    digest: r.digest,
                    files,
                });
            }
            dprintln!("pkgd: store {} MiB, {} package(s) installed", st.sectors / 2048, s.installed.len());
            s.store = Some(st);
        }
        Err(e) => dprintln!("pkgd: no persistent store ({e}); installs are RAM only"),
    }
    serve(slots::ARG0);
}

fn serve(ep: CapSlot) -> ! {
    let mut scratch = [0u8; 512];
    let mut msg = ipc::recv(ep).expect("recv");
    loop {
        let reply = match msg.label() {
            pkg::LIST => match list_text() {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            pkg::INSTALL => {
                let n = msg.bytes_at(0, &mut scratch);
                let name = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim().to_string();
                match install(&name) {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            pkg::UPDATE => match update_all() {
                Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
            },
            pkg::REMOVE => {
                let n = msg.bytes_at(0, &mut scratch);
                let name = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim();
                let mut st = STATE.lock();
                let before = st.installed.len();
                st.installed.retain(|i| i.name != name);
                if let Some(store) = st.store.as_mut() {
                    let _ = store.remove(name);
                }
                if st.installed.len() < before { ipc::Message::new(0) } else { ipc::Message::new(1).bytes(b"not installed") }
            }
            pkg::SET_REPO => {
                let n = msg.bytes_at(0, &mut scratch);
                match parse_repo(core::str::from_utf8(&scratch[..n]).unwrap_or("")) {
                    Some(r) => {
                        STATE.lock().repo = Some(r);
                        ipc::Message::new(0)
                    }
                    None => ipc::Message::new(1).bytes(b"expected ip[:port]"),
                }
            }
            pkg::FILE => {
                let n = msg.bytes_at(0, &mut scratch);
                let fname = core::str::from_utf8(&scratch[..n]).unwrap_or("").trim();
                let found = {
                    let st = STATE.lock();
                    st.installed
                        .iter()
                        .find_map(|i| i.files.iter().find(|(f, _)| f == fname).map(|(_, d)| (d.clone(), i.version.clone())))
                };
                match found {
                    Some((data, version)) => {
                        let pages = (data.len() as u64).div_ceil(4096).max(1);
                        match mem::alloc_mapped(pages) {
                            Ok((frame, va)) => {
                                // SAFETY: pages writable pages mapped at va.
                                unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), va as *mut u8, data.len()) };
                                let _ = mem::unmap_from(0, va, pages);
                                // The cap is transferred by copy; drop ours after the reply.
                                ipc::Message::new(0).word(data.len() as u64).bytes(version.as_bytes()).cap(frame)
                            }
                            Err(e) => ipc::Message::new(1).bytes(alloc::format!("{e:?}").as_bytes()),
                        }
                    }
                    None => ipc::Message::new(1),
                }
            }
            pkg::CAS => {
                let n = msg.bytes_at(0, &mut scratch);
                let sub = core::str::from_utf8(&scratch[..n]).unwrap_or("ls").trim();
                let st = STATE.lock();
                let Some(store) = st.store.as_ref() else {
                    drop(st);
                    msg = ipc::Message::new(1).bytes(b"no store").reply_recv(ep).expect("reply_recv");
                    continue;
                };
                let text: Result<String, String> = match sub {
                    "ls" => store.objects().map(|objs| {
                        let mut t = String::new();
                        for o in objs {
                            t.push_str(&alloc::format!("{} {} bytes\n", store::object_path(&o.digest), o.size));
                        }
                        t
                    }),
                    "refs" => store.refs().map(|refs| {
                        let mut t = String::new();
                        for (name, version, kind, digest, installed) in refs {
                            t.push_str(&alloc::format!("{name}@{version} {kind} -> blake3:{}.. {}\n", &digest[..16], if installed { "installed" } else { "removed" }));
                        }
                        t
                    }),
                    _ => store.verify().map(|(ok, bad)| {
                        let mut t = alloc::format!("{ok} object(s) verified\n");
                        for b in bad {
                            t.push_str(&alloc::format!("CORRUPT {b}\n"));
                        }
                        t
                    }),
                };
                drop(st);
                match text {
                    Ok(t) => ipc::Message::new(0).bytes(t.as_bytes()),
                    Err(e) => ipc::Message::new(1).bytes(e.as_bytes()),
                }
            }
            pkg::KERNEL_INFO => {
                let v = STATE.lock().installed.iter().find(|i| i.kind == "kernel").map(|i| i.version.clone());
                ipc::Message::new(0).bytes(match v { Some(v) => alloc::format!("kernel {v}"), None => String::from("kernel unknown (ramdisk build)") }.as_bytes())
            }
            pkg::INFO => {
                let st = STATE.lock();
                let mut out = match st.repo {
                    Some((ip, port)) => alloc::format!("repository {}:{port}\n", ipv4_str(ip)),
                    None => String::from("repository: none\n"),
                };
                out.push_str(&match &st.store {
                    Some(s) => alloc::format!("store: content-addressed, {} MiB on disk\n", s.sectors / 2048),
                    None => String::from("store: none (installs are RAM only)\n"),
                });
                for i in &st.installed {
                    out.push_str(&alloc::format!("{} {} {} {}.. ({} files)\n", i.name, i.version, i.kind, &i.digest[..12], i.files.len()));
                }
                ipc::Message::new(0).bytes(out.as_bytes())
            }
            other => {
                dprintln!("pkgd: unknown request {other}");
                ipc::Message::new(u64::MAX)
            }
        };
        msg = reply.reply_recv(ep).expect("reply_recv");
    }
}
