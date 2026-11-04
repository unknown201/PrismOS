//! Files of fixed size on the PrismOS ESP, read and written in place.
//!
//! xtask formats the ESP as FAT16 and writes a few files whose size never changes: the
//! kernel padded to its slot (`kernel-x86_64`, rewritten by a kernel package) and the unlock
//! record (`unlock`, 64 KiB, rewritten by authd: setup proposal S4). Nothing here allocates
//! clusters or changes a directory: a file is found in the root directory by its long name
//! (or its 8.3 name), its cluster chain followed, and its sectors read or overwritten.
//! The caller supplies sector access to the partition (blkd, `PART_ESP`).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

/// One 512-byte sector of the partition, read or written.
pub trait Sectors {
    fn read(&mut self, lba: u64) -> Result<[u8; 512], String>;
    fn write(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), String>;
}

/// The volume's geometry.
pub struct Fat {
    sectors_per_cluster: u64,
    fat_start: u64,
    root_start: u64,
    root_sectors: u64,
    data_start: u64,
}

/// A file: its first cluster and size in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File {
    pub first: u32,
    pub size: u32,
}

impl Fat {
    pub fn open(d: &mut impl Sectors) -> Result<Fat, String> {
        let b = d.read(0)?;
        let bytes_per_sector = u16::from_le_bytes([b[11], b[12]]) as u64;
        if bytes_per_sector != 512 {
            return Err(alloc::format!("ESP sector size {bytes_per_sector}"));
        }
        let sectors_per_cluster = b[13] as u64;
        let reserved = u16::from_le_bytes([b[14], b[15]]) as u64;
        let fats = b[16] as u64;
        let root_entries = u16::from_le_bytes([b[17], b[18]]) as u64;
        let fat_sectors = u16::from_le_bytes([b[22], b[23]]) as u64;
        if fat_sectors == 0 || root_entries == 0 || sectors_per_cluster == 0 {
            return Err(String::from("ESP is not FAT12/16 (xtask formats it FAT16)"));
        }
        let root_sectors = (root_entries * 32).div_ceil(512);
        let root_start = reserved + fats * fat_sectors;
        Ok(Fat { sectors_per_cluster, fat_start: reserved, root_start, root_sectors, data_start: root_start + root_sectors })
    }

    /// A file in the root directory, matched by its long name or its 8.3 name (FAT names
    /// ignore case).
    pub fn find(&self, d: &mut impl Sectors, name: &str) -> Result<File, String> {
        let mut lfn = String::new();
        for s in 0..self.root_sectors {
            let sec = d.read(self.root_start + s)?;
            for e in sec.chunks(32) {
                if e[0] == 0 {
                    return Err(alloc::format!("{name} not in the ESP root directory"));
                }
                if e[0] == 0xE5 {
                    lfn.clear();
                    continue;
                }
                if e[11] == 0x0F {
                    // Long-name entry: 13 UCS-2 chars at 1..11, 14..26, 28..32; the parts come last first.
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
                    lfn = part + &lfn;
                    continue;
                }
                let long = core::mem::take(&mut lfn);
                if e[11] & 0x18 != 0 {
                    continue; // a volume label or a directory
                }
                if long.eq_ignore_ascii_case(name) || short_name(e).eq_ignore_ascii_case(name) {
                    let first = u16::from_le_bytes([e[26], e[27]]) as u32 | ((u16::from_le_bytes([e[20], e[21]]) as u32) << 16);
                    let size = u32::from_le_bytes([e[28], e[29], e[30], e[31]]);
                    return Ok(File { first, size });
                }
            }
        }
        Err(alloc::format!("{name} not in the ESP root directory"))
    }

    /// The file's sectors, in order (as many as its size needs).
    pub fn sectors(&self, d: &mut impl Sectors, f: File) -> Result<Vec<u64>, String> {
        let mut out = Vec::new();
        let want = (f.size as u64).div_ceil(512);
        let mut c = f.first;
        let mut cache: Option<(u64, [u8; 512])> = None;
        while (2..0xFFF8).contains(&c) && (out.len() as u64) < want {
            let lba0 = self.data_start + (c as u64 - 2) * self.sectors_per_cluster;
            for s in 0..self.sectors_per_cluster {
                if (out.len() as u64) < want {
                    out.push(lba0 + s);
                }
            }
            let off = c as u64 * 2;
            let lba = self.fat_start + off / 512;
            let sec = match &cache {
                Some((l, s)) if *l == lba => *s,
                _ => {
                    let s = d.read(lba)?;
                    cache = Some((lba, s));
                    s
                }
            };
            let i = (off % 512) as usize;
            c = u16::from_le_bytes([sec[i], sec[i + 1]]) as u32;
            if out.len() > 1 << 20 {
                return Err(String::from("FAT chain loop"));
            }
        }
        if (out.len() as u64) < want {
            return Err(String::from("the file's cluster chain is shorter than its size"));
        }
        Ok(out)
    }

    /// The whole file.
    pub fn read(&self, d: &mut impl Sectors, name: &str) -> Result<Vec<u8>, String> {
        let f = self.find(d, name)?;
        let mut out = Vec::with_capacity(f.size as usize);
        for lba in self.sectors(d, f)? {
            out.extend_from_slice(&d.read(lba)?);
        }
        out.truncate(f.size as usize);
        Ok(out)
    }

    /// Overwrite the file with `data` from its first byte; the file keeps its size. With
    /// `zero_rest` the rest of the file is zeroed, else only the sector after `data` (what
    /// follows is stale and must not matter to the reader). Returns (file size, sectors
    /// written).
    pub fn write(&self, d: &mut impl Sectors, name: &str, data: &[u8], zero_rest: bool) -> Result<(u32, usize), String> {
        let f = self.find(d, name)?;
        if data.len() > f.size as usize {
            return Err(alloc::format!("{} bytes do not fit in {name} ({} bytes)", data.len(), f.size));
        }
        let sectors = self.sectors(d, f)?;
        let last = if zero_rest { sectors.len() } else { (data.len().div_ceil(512) + 1).min(sectors.len()) };
        let mut sec = [0u8; 512];
        for (i, lba) in sectors.iter().take(last).enumerate() {
            sec.fill(0);
            let off = i * 512;
            if off < data.len() {
                let end = (off + 512).min(data.len());
                sec[..end - off].copy_from_slice(&data[off..end]);
            }
            d.write(*lba, &sec)?;
        }
        Ok((f.size, last))
    }
}

fn short_name(e: &[u8]) -> String {
    let base = core::str::from_utf8(&e[0..8]).unwrap_or("").trim_end();
    let ext = core::str::from_utf8(&e[8..11]).unwrap_or("").trim_end();
    if ext.is_empty() { String::from(base) } else { alloc::format!("{base}.{ext}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny FAT16 volume: 1 reserved sector, 1 FAT of 1 sector, 16 root entries (1 sector),
    /// 1 sector per cluster; `unlock` (3 clusters, 1500 bytes) at clusters 2, 3, 5.
    struct Mem(Vec<[u8; 512]>);

    impl Sectors for Mem {
        fn read(&mut self, lba: u64) -> Result<[u8; 512], String> {
            self.0.get(lba as usize).copied().ok_or_else(|| String::from("out of range"))
        }
        fn write(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), String> {
            *self.0.get_mut(lba as usize).ok_or_else(|| String::from("out of range"))? = *data;
            Ok(())
        }
    }

    fn volume() -> Mem {
        let mut v = alloc::vec![[0u8; 512]; 16];
        let b = &mut v[0];
        b[11..13].copy_from_slice(&512u16.to_le_bytes());
        b[13] = 1;
        b[14..16].copy_from_slice(&1u16.to_le_bytes());
        b[16] = 1;
        b[17..19].copy_from_slice(&16u16.to_le_bytes());
        b[22..24].copy_from_slice(&1u16.to_le_bytes());
        // FAT: 2 -> 3 -> 5 -> end.
        let fat = &mut v[1];
        fat[4..6].copy_from_slice(&3u16.to_le_bytes());
        fat[6..8].copy_from_slice(&5u16.to_le_bytes());
        fat[10..12].copy_from_slice(&0xFFFFu16.to_le_bytes());
        // Root: a long-name entry for "unlock", then its 8.3 entry.
        let root = &mut v[2];
        let lfn = &mut root[0..32];
        lfn[0] = 0x41;
        lfn[11] = 0x0F;
        for (i, ch) in "unlock".encode_utf16().chain([0u16]).enumerate() {
            let at = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30][i];
            lfn[at..at + 2].copy_from_slice(&ch.to_le_bytes());
        }
        let e = &mut root[32..64];
        e[..11].copy_from_slice(b"UNLOCK     ");
        e[26..28].copy_from_slice(&2u16.to_le_bytes());
        e[28..32].copy_from_slice(&1500u32.to_le_bytes());
        Mem(v)
    }

    #[test]
    fn finds_reads_and_writes_in_place() {
        let mut v = volume();
        let fat = Fat::open(&mut v).unwrap();
        assert_eq!(fat.find(&mut v, "unlock").unwrap(), File { first: 2, size: 1500 });
        assert_eq!(fat.find(&mut v, "UNLOCK").unwrap().first, 2);
        assert!(fat.find(&mut v, "kernel-x86_64").is_err());
        // Data starts at sector 3: clusters 2, 3, 5 are sectors 3, 4, 6.
        assert_eq!(fat.sectors(&mut v, File { first: 2, size: 1500 }).unwrap(), alloc::vec![3, 4, 6]);
        let data: Vec<u8> = (0..1200u32).map(|i| i as u8).collect();
        v.0[6] = [7; 512];
        assert_eq!(fat.write(&mut v, "unlock", &data, true).unwrap(), (1500, 3));
        let back = fat.read(&mut v, "unlock").unwrap();
        assert_eq!(&back[..1200], &data[..]);
        assert!(back[1200..].iter().all(|&b| b == 0));
        assert!(fat.write(&mut v, "unlock", &[0; 1501], true).is_err());
    }
}
