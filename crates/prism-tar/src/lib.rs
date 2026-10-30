//! Minimal ustar archive support. The boot ramdisk is a ustar archive of user programs.

#![no_std]

#[cfg(feature = "write")]
extern crate alloc;

pub const BLOCK: usize = 512;

pub struct Entry<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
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
}

fn parse_octal(field: &[u8]) -> usize {
    let mut v = 0usize;
    for &b in field {
        match b {
            b'0'..=b'7' => v = v * 8 + (b - b'0') as usize,
            b' ' | 0 => {
                if v != 0 {
                    break;
                }
            }
            _ => break,
        }
    }
    v
}

fn cstr(field: &[u8]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    core::str::from_utf8(&field[..end]).unwrap_or("")
}

impl<'a> Iterator for Entries<'a> {
    type Item = Entry<'a>;

    fn next(&mut self) -> Option<Entry<'a>> {
        loop {
            if self.off + BLOCK > self.bytes.len() {
                return None;
            }
            let hdr = &self.bytes[self.off..self.off + BLOCK];
            if hdr.iter().all(|&b| b == 0) {
                return None;
            }
            let size = parse_octal(&hdr[124..136]);
            let typeflag = hdr[156];
            let name = cstr(&hdr[0..100]);
            let data_start = self.off + BLOCK;
            let data_end = data_start + size;
            if data_end > self.bytes.len() {
                return None;
            }
            self.off = data_start + size.next_multiple_of(BLOCK);
            // Regular files only (typeflag '0' or NUL).
            if typeflag == b'0' || typeflag == 0 {
                return Some(Entry {
                    name,
                    data: &self.bytes[data_start..data_end],
                });
            }
        }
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
