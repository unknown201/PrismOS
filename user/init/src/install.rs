//! Preparing the PrismOS disk image for live setup (setup proposal S6, Section 11).
//! Init first stages blkd in RAM: this builds the partition layout and OS there. Finish
//! commits the RAM image, including the configured store, to the physical target.
//!
//! A live boot (ISO, USB stick, PXE) runs from memory; the disk blkd drives (virtio-blk) is
//! blank or holds something else. The setup page's *Install to this disk* comes here: a GPT
//! sized to the disk (the ESP, `prism-meta`, `prism-data` the rest, as xtask lays out a disk
//! image), the ESP from the build's template in the ramdisk (`install/esp-head`: the FAT
//! volume with the bootloader and the kernel slot, up to the ramdisk file's clusters), the
//! running ramdisk written into the template's ramdisk slot (its directory entry and FAT
//! chain trimmed to its size), and the start of both store partitions zeroed, so casd finds
//! them blank. Nothing is formatted here: casd does that once setup gives the secret.

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{CapSlot, blk};
use prism_rt::{ipc, mem};

const SECTOR: u64 = 512;
/// The ESP starts at 1 MiB, every partition on a 1 MiB boundary.
const ALIGN: u64 = 2048;
/// prism-meta's smallest size (as xtask's image: META_MIB), and its share of a larger disk.
/// The store's metadata grows with what it holds: measured 0.45 MiB for each GiB of large
/// files (two 4 KiB pages a MiB short of every 512 KiB chunk's records), more for small
/// files, which live in the metadata whole. A fixed 256 MiB filled at about 500 GiB. One
/// part in 200 of the disk leaves ten times the large-file figure; 64 GiB at most.
const META_MIN_SECTORS: u64 = 256 * 2048;
const META_MAX_SECTORS: u64 = 64 * 1024 * 2048;
const META_SHARE: u64 = 200;

/// prism-meta's sectors on a disk of `sectors`.
fn meta_sectors(sectors: u64) -> u64 {
    (sectors / META_SHARE / ALIGN * ALIGN).clamp(META_MIN_SECTORS, META_MAX_SECTORS)
}
/// Partition entries: 128 of 128 bytes (32 sectors).
const ENTRIES: usize = 128;
const ENTRY_SECTORS: u64 = 32;
/// The smallest disk worth installing on.
const MIN_SECTORS: u64 = 2 * 1024 * 2048;
const CHUNK: usize = blk::MAX_FRAME_SECTORS * blk::SECTOR;

const EFI_SYSTEM: [u8; 16] = [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B];
const LINUX_FS: [u8; 16] = [0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4];

/// The template's numbers (`install/esp-layout`, `key value` lines from xtask).
struct Layout {
    esp_bytes: u64,
    ramdisk_at: u64,
    ramdisk_slot: u64,
    dirent_at: u64,
    first_cluster: u64,
    cluster_bytes: u64,
    fat_at: u64,
    fat_bytes: u64,
    fats: u64,
}

impl Layout {
    fn parse(text: &str) -> Result<Layout, String> {
        let get = |k: &str| -> Result<u64, String> {
            text.lines()
                .find_map(|l| l.split_once(' ').filter(|(a, _)| *a == k).and_then(|(_, v)| v.trim().parse().ok()))
                .ok_or_else(|| alloc::format!("install/esp-layout has no {k}"))
        };
        Ok(Layout {
            esp_bytes: get("esp_bytes")?,
            ramdisk_at: get("ramdisk_at")?,
            ramdisk_slot: get("ramdisk_slot")?,
            dirent_at: get("dirent_at")?,
            first_cluster: get("first_cluster")?,
            cluster_bytes: get("cluster_bytes")?,
            fat_at: get("fat_at")?,
            fat_bytes: get("fat_bytes")?,
            fats: get("fats")?,
        })
    }
}

/// The disk blkd drives: its size in sectors (0: none).
pub fn disk_sectors(blk_ep: CapSlot) -> u64 {
    match ipc::Message::new(blk::INFO).call(blk_ep) {
        Ok(r) if r.label() == 0 && r.len() > 1 => r.word(1),
        _ => 0,
    }
}

/// Write PrismOS to the disk. `archive` is the running ramdisk, `ramdisk` its bytes.
pub fn install(blk_ep: CapSlot, archive: &prism_tar::Archive, ramdisk: &[u8]) -> Result<String, String> {
    let sectors = disk_sectors(blk_ep);
    if sectors < MIN_SECTORS {
        return Err(alloc::format!("the disk has {} MiB; PrismOS needs at least {} MiB", sectors / 2048, MIN_SECTORS / 2048));
    }
    let head = archive.find("install/esp-head").map(|e| e.data).ok_or("this image has no installer (install/esp-head)")?;
    let layout = archive
        .find("install/esp-layout")
        .map(|e| String::from_utf8_lossy(e.data).into_owned())
        .ok_or_else(|| String::from("this image has no installer (install/esp-layout)"))
        .and_then(|t| Layout::parse(&t))?;
    if head.len() as u64 != layout.ramdisk_at || ramdisk.len() as u64 > layout.ramdisk_slot {
        return Err(String::from("the installer's template does not fit this ramdisk"));
    }

    // The partitions.
    let esp = (ALIGN, layout.esp_bytes / SECTOR);
    let meta = (align(esp.0 + esp.1), meta_sectors(sectors));
    let data_start = align(meta.0 + meta.1);
    let last_usable = sectors - 1 - 1 - ENTRY_SECTORS;
    let data = (data_start, (last_usable + 1) / ALIGN * ALIGN - data_start);
    let parts = [(EFI_SYSTEM, esp, "boot"), (LINUX_FS, meta, "prism-meta"), (LINUX_FS, data, "prism-data")];

    // The ESP: the template with the ramdisk's size, and its FAT chain trimmed to it.
    let mut esp_head = head.to_vec();
    let used = (ramdisk.len() as u64).div_ceil(layout.cluster_bytes).max(1);
    let slot = layout.ramdisk_slot / layout.cluster_bytes;
    let at = layout.dirent_at as usize;
    esp_head[at + 28..at + 32].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
    for f in 0..layout.fats {
        for k in 0..slot {
            let c = layout.first_cluster + k;
            let v: u16 = if k + 1 < used { (c + 1) as u16 } else if k + 1 == used { 0xFFFF } else { 0 };
            let o = (layout.fat_at + f * layout.fat_bytes + c * 2) as usize;
            esp_head[o..o + 2].copy_from_slice(&v.to_le_bytes());
        }
    }

    let mut io = Io::new(blk_ep)?;
    // The protective MBR, the primary header and entries; the backup entries and header.
    let entries = entries(&parts);
    let mut front = alloc::vec![0u8; (2 + ENTRY_SECTORS) as usize * 512];
    mbr(&mut front[..512], sectors);
    front[512..1024].copy_from_slice(&header(sectors, 1, sectors - 1, 2, &entries));
    front[1024..].copy_from_slice(&entries);
    let mut back = entries.clone();
    back.extend_from_slice(&header(sectors, sectors - 1, 1, sectors - 1 - ENTRY_SECTORS, &entries));
    io.write(0, &front)?;
    io.write(sectors - 1 - ENTRY_SECTORS, &back)?;
    io.write(esp.0, &esp_head)?;
    io.write(esp.0 + layout.ramdisk_at / SECTOR, ramdisk)?;
    // Blank store partitions: casd formats only what holds nothing it recognises.
    let zeros = alloc::vec![0u8; CHUNK * 2];
    io.write(meta.0, &zeros)?;
    io.write(data.0, &zeros)?;
    match ipc::Message::new(blk::FLUSH).call(blk_ep) {
        Ok(r) if r.label() == 0 => {}
        _ => return Err(String::from("the disk did not confirm the writes (flush)")),
    }
    match ipc::Message::new(blk::RESCAN).call(blk_ep) {
        Ok(r) if r.label() == 0 && r.word(0) > 0 => {}
        _ => return Err(String::from("blkd does not find the new partitions")),
    }
    Ok(alloc::format!(
        "installed: ESP {} MiB, prism-meta {} MiB, prism-data {} MiB\n",
        esp.1 / 2048,
        meta.1 / 2048,
        data.1 / 2048
    ))
}

fn align(lba: u64) -> u64 {
    lba.div_ceil(ALIGN) * ALIGN
}

/// Writes through one 1 MiB frame, at LBAs of the whole disk.
struct Io {
    ep: CapSlot,
    frame: CapSlot,
    va: u64,
}

impl Io {
    fn new(ep: CapSlot) -> Result<Io, String> {
        let (frame, va) = mem::alloc_mapped((CHUNK / 4096) as u64).map_err(|_| String::from("no memory for the transfer frame"))?;
        Ok(Io { ep, frame, va })
    }

    fn write(&mut self, lba: u64, bytes: &[u8]) -> Result<(), String> {
        for (i, piece) in bytes.chunks(CHUNK).enumerate() {
            let n = piece.len().div_ceil(512);
            // SAFETY: CHUNK bytes mapped read-write at va for the frame's lifetime.
            let f = unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, CHUNK) };
            f[..piece.len()].copy_from_slice(piece);
            f[piece.len()..n * 512].fill(0);
            let at = lba + (i * CHUNK / 512) as u64;
            let r = ipc::Message::new(blk::WRITE_FRAME).word(at).word(blk::PART_DISK).word(n as u64).word(0).cap(self.frame).call(self.ep);
            match r {
                Ok(r) if r.label() == 0 => {}
                _ => return Err(alloc::format!("writing the disk at sector {at} failed")),
            }
        }
        Ok(())
    }
}

impl Drop for Io {
    fn drop(&mut self) {
        let _ = mem::unmap_from(0, self.va, (CHUNK / 4096) as u64);
        let _ = prism_rt::cap::delete(self.frame);
    }
}

fn mbr(s: &mut [u8], sectors: u64) {
    let e = &mut s[446..462];
    e[1..4].copy_from_slice(&[0x00, 0x02, 0x00]);
    e[4] = 0xEE;
    e[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    e[8..12].copy_from_slice(&1u32.to_le_bytes());
    e[12..16].copy_from_slice(&((sectors - 1).min(0xFFFF_FFFF) as u32).to_le_bytes());
    s[510] = 0x55;
    s[511] = 0xAA;
}

fn entries(parts: &[([u8; 16], (u64, u64), &str)]) -> Vec<u8> {
    let mut t = alloc::vec![0u8; ENTRIES * 128];
    for (i, (kind, (first, len), name)) in parts.iter().enumerate() {
        let e = &mut t[i * 128..(i + 1) * 128];
        e[0..16].copy_from_slice(kind);
        e[16..32].copy_from_slice(&guid());
        e[32..40].copy_from_slice(&first.to_le_bytes());
        e[40..48].copy_from_slice(&(first + len - 1).to_le_bytes());
        for (j, u) in name.encode_utf16().take(36).enumerate() {
            e[56 + 2 * j..58 + 2 * j].copy_from_slice(&u.to_le_bytes());
        }
    }
    t
}

/// A GPT header at `me`, the other copy at `other`, its entries from `entries_lba`.
fn header(sectors: u64, me: u64, other: u64, entries_lba: u64, entries: &[u8]) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[0..8].copy_from_slice(b"EFI PART");
    h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    h[12..16].copy_from_slice(&92u32.to_le_bytes());
    h[24..32].copy_from_slice(&me.to_le_bytes());
    h[32..40].copy_from_slice(&other.to_le_bytes());
    h[40..48].copy_from_slice(&(2 + ENTRY_SECTORS).to_le_bytes());
    h[48..56].copy_from_slice(&(sectors - 2 - ENTRY_SECTORS).to_le_bytes());
    h[56..72].copy_from_slice(&disk_guid());
    h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    h[80..84].copy_from_slice(&(ENTRIES as u32).to_le_bytes());
    h[84..88].copy_from_slice(&128u32.to_le_bytes());
    h[88..92].copy_from_slice(&crc32(entries).to_le_bytes());
    let c = crc32(&h[..92]);
    h[16..20].copy_from_slice(&c.to_le_bytes());
    h
}

/// The disk's GUID: the same in both headers.
fn disk_guid() -> [u8; 16] {
    static G: spin::Once<[u8; 16]> = spin::Once::new();
    *G.call_once(guid)
}

/// A random (version 4) GUID from the time stamp counter, mixed.
fn guid() -> [u8; 16] {
    let mut x = 0u64;
    let mut out = [0u8; 16];
    for half in out.chunks_mut(8) {
        // SAFETY: rdtsc has no preconditions.
        x ^= unsafe { core::arch::x86_64::_rdtsc() };
        x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(29) ^ (x >> 31);
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        half.copy_from_slice(&x.to_le_bytes());
    }
    out[7] = (out[7] & 0x0F) | 0x40;
    out[8] = (out[8] & 0x3F) | 0x80;
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}
