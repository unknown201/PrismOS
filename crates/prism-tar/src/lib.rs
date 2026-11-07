//! Minimal ustar archive support. The boot ramdisk is a ustar archive of user programs.

#![no_std]

#[cfg(feature = "write")]
extern crate alloc;

pub const BLOCK: usize = 512;

pub struct Entry<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
    /// POSIX permission bits, used by Linux rootfs consumers for executable discovery.
    pub mode: u32,
}

pub struct Archive<'a> {
    bytes: &'a [u8],
}

impl<'a> Archive<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Archive { bytes }
    }

    pub fn entries(&self) -> Entries<'a> {
        Entries {
            bytes: self.bytes,
            off: 0,
            long_name: None,
        }
    }

    pub fn find(&self, name: &str) -> Option<Entry<'a>> {
        let name = name.trim_start_matches('/');
        self.entries().find(|e| e.name.trim_start_matches("./") == name)
    }
}

pub struct Entries<'a> {
    bytes: &'a [u8],
    off: usize,
    long_name: Option<&'a str>,
}

fn parse_octal(field: &[u8]) -> Option<usize> {
    let mut v = 0usize;
    for &b in field {
        match b {
            b'0'..=b'7' => v = v.checked_mul(8)?.checked_add((b - b'0') as usize)?,
            b' ' | 0 => {
                if v != 0 {
                    break;
                }
            }
            _ => return None,
        }
    }
    Some(v)
}

fn cstr(field: &[u8]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    core::str::from_utf8(&field[..end]).unwrap_or("")
}

impl<'a> Iterator for Entries<'a> {
    type Item = Entry<'a>;

    fn next(&mut self) -> Option<Entry<'a>> {
        loop {
            if self.off.checked_add(BLOCK)? > self.bytes.len() {
                return None;
            }
            let hdr = &self.bytes[self.off..self.off + BLOCK];
            if hdr.iter().all(|&b| b == 0) {
                return None;
            }
            let size = parse_octal(&hdr[124..136])?;
            let typeflag = hdr[156];
            let data_start = self.off + BLOCK;
            let data_end = data_start.checked_add(size)?;
            if data_end > self.bytes.len() {
                return None;
            }
            let padded = size.checked_add(BLOCK - 1)? & !(BLOCK - 1);
            self.off = data_start.checked_add(padded)?;
            if self.off > self.bytes.len() { return None; }
            // GNU long-name records keep the complete path in archive-backed data,
            // so Linux rootfs paths need no allocation or truncated 100-byte alias.
            if typeflag == b'L' {
                let data = &self.bytes[data_start..data_end];
                if data.is_empty() || data.len() > 4096 || data.last() != Some(&0) { return None; }
                let name = core::str::from_utf8(&data[..data.len() - 1]).ok()?;
                if name.is_empty() || name.as_bytes().contains(&0) { return None; }
                self.long_name = Some(name);
                continue;
            }
            let name = self.long_name.take().unwrap_or_else(|| cstr(&hdr[0..100]));
            // Regular files only (typeflag '0' or NUL).
            if typeflag == b'0' || typeflag == 0 {
                return Some(Entry {
                    name,
                    data: &self.bytes[data_start..data_end],
                    // A malformed mode field spoils this entry's mode, not the archive.
                    mode: parse_octal(&hdr[100..108]).unwrap_or(0) as u32,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    #[test]
    fn regular_file_permissions_survive_reading() {
        let mut tar = std::vec![0u8; 1536];
        tar[..6].copy_from_slice(b"python");
        tar[100..108].copy_from_slice(b"0000755\0");
        tar[124..136].copy_from_slice(b"00000000003\0");
        tar[156] = b'0';
        tar[512..515].copy_from_slice(b"elf");
        let entry = super::Archive::new(&tar).find("python").unwrap();
        assert_eq!(entry.mode, 0o755);
        assert_eq!(entry.data, b"elf");
    }

    fn append(out: &mut std::vec::Vec<u8>, kind: u8, name: &str, data: &[u8]) {
        let mut header = [0u8; super::BLOCK];
        let bytes = name.as_bytes();
        header[..bytes.len().min(100)].copy_from_slice(&bytes[..bytes.len().min(100)]);
        header[100..108].copy_from_slice(b"0000644\0");
        let size = std::format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size.as_bytes());
        header[156] = kind;
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(super::BLOCK), 0);
    }

    #[test]
    fn gnu_long_paths_are_archive_backed_and_apply_to_one_entry() {
        let name = std::format!("usr/local/lib/python3.11/dist-packages/{}/module.py", "package/".repeat(24));
        let mut tar = std::vec::Vec::new();
        let long = std::format!("{name}\0");
        append(&mut tar, b'L', "././@LongLink", long.as_bytes());
        append(&mut tar, b'0', "truncated", b"python");
        append(&mut tar, b'0', "next", b"next-data");
        let entries: std::vec::Vec<_> = super::Archive::new(&tar).entries().collect();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, name);
        assert_eq!(entries[0].data, b"python");
        assert_eq!(entries[0].name.as_ptr(), tar[512..].as_ptr());
        assert_eq!(entries[1].name, "next");
    }

    #[test]
    fn malformed_long_names_and_truncated_payloads_stop_iteration() {
        for data in [&b"no-terminator"[..], &b"\xff\0"[..], &b"embedded\0name\0"[..]] {
            let mut tar = std::vec::Vec::new();
            append(&mut tar, b'L', "././@LongLink", data);
            append(&mut tar, b'0', "short", b"contents");
            assert!(super::Archive::new(&tar).entries().next().is_none());
        }
        let mut tar = std::vec::Vec::new();
        append(&mut tar, b'0', "short", b"contents");
        tar.truncate(515);
        assert!(super::Archive::new(&tar).entries().next().is_none());
    }

    #[test]
    fn a_long_name_for_an_unsupported_entry_does_not_rename_the_next_file() {
        let mut tar = std::vec::Vec::new();
        append(&mut tar, b'L', "././@LongLink", b"long-directory\0");
        append(&mut tar, b'5', "dir", b"");
        append(&mut tar, b'0', "file", b"bytes");
        assert_eq!(super::Archive::new(&tar).entries().next().unwrap().name, "file");
    }
}

#[cfg(feature = "write")]
pub mod write {
    use alloc::vec::Vec;

    use super::BLOCK;

    pub struct Builder {
        out: Vec<u8>,
    }

    impl Default for Builder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Builder {
        pub fn new() -> Self {
            Builder { out: Vec::new() }
        }

        pub fn add_file(&mut self, name: &str, data: &[u8]) {
            assert!(name.len() < 100, "ustar name too long: {name}");
            let mut hdr = [0u8; BLOCK];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            write_octal(&mut hdr[100..108], 0o644);
            write_octal(&mut hdr[108..116], 0);
            write_octal(&mut hdr[116..124], 0);
            write_octal(&mut hdr[124..136], data.len());
            write_octal(&mut hdr[136..148], 0);
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            // Checksum: sum of all header bytes with the checksum field as spaces.
            hdr[148..156].fill(b' ');
            let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
            let s = alloc::format!("{sum:06o}\0 ");
            hdr[148..156].copy_from_slice(s.as_bytes());
            self.out.extend_from_slice(&hdr);
            self.out.extend_from_slice(data);
            let pad = data.len().next_multiple_of(BLOCK) - data.len();
            self.out.extend(core::iter::repeat_n(0u8, pad));
        }

        pub fn finish(mut self) -> Vec<u8> {
            self.out.extend(core::iter::repeat_n(0u8, 2 * BLOCK));
            self.out
        }
    }

    fn write_octal(field: &mut [u8], v: usize) {
        let s = alloc::format!("{:0width$o}", v, width = field.len() - 1);
        field[..s.len()].copy_from_slice(s.as_bytes());
        field[s.len()] = 0;
    }
}
