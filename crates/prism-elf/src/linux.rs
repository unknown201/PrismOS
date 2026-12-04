//! Linux executable metadata. Dynamic relocations belong to the ELF interpreter,
//! rather than PrismOS's native static-PIE relocator.

use alloc::vec::Vec;

use crate::{ElfError, PAGE, Segment};

pub struct Image<'a> {
    bytes: &'a [u8],
    pub pie: bool,
    pub entry: u64,
    pub interpreter: Option<&'a str>,
    pub segments: Vec<Segment>,
    pub start: u64,
    pub end: u64,
    pub phdr: u64,
    pub phentsize: u64,
    pub phnum: u64,
}

/// The most PT_LOAD headers an image may have (real programs and libraries have a few).
pub const MAX_LOAD_SEGMENTS: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn put16(b: &mut [u8], at: usize, v: u16) {
        b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], at: usize, v: u64) {
        b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn fixture(dynamic: bool) -> Vec<u8> {
        let mut b = vec![0; 512];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut b, 16, if dynamic { 3 } else { 2 });
        put16(&mut b, 18, 62);
        put32(&mut b, 20, 1);
        let base = if dynamic { 0 } else { 0x400000 };
        put64(&mut b, 24, base + 256);
        put64(&mut b, 32, 64);
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, if dynamic { 3 } else { 1 });
        put32(&mut b, 64, 1); // PT_LOAD
        put32(&mut b, 68, 5); // R|X
        put64(&mut b, 80, base);
        put64(&mut b, 96, 512);
        put64(&mut b, 104, 8192); // includes zero-filled BSS
        put64(&mut b, 112, 4096);
        if dynamic {
            put32(&mut b, 120, 3); // PT_INTERP
            put64(&mut b, 128, 300);
            let path = b"/lib64/ld-linux-x86-64.so.2\0";
            put64(&mut b, 152, path.len() as u64);
            b[300..300 + path.len()].copy_from_slice(path);
            put32(&mut b, 176, 2); // PT_DYNAMIC: arbitrary relocations are ld.so's job
            put64(&mut b, 184, 400);
            put64(&mut b, 208, 16);
        }
        b
    }

    #[test]
    fn too_many_load_segments_are_refused() {
        // 65 PT_LOAD headers, each a valid page of its own: refused (review 3, M8).
        let n = MAX_LOAD_SEGMENTS + 1;
        let mut b = vec![0; 64 + n * 56 + 4096];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut b, 16, 2);
        put16(&mut b, 18, 62);
        put32(&mut b, 20, 1);
        put64(&mut b, 24, 0x400000);
        put64(&mut b, 32, 64);
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, n as u16);
        for i in 0..n {
            let at = 64 + i * 56;
            put32(&mut b, at, 1);
            put32(&mut b, at + 4, 5);
            put64(&mut b, at + 16, 0x400000 + (i as u64) * 4096);
            // (The first holds the headers: the interpreter reads them through AT_PHDR.)
            if i == 0 {
                put64(&mut b, at + 32, 4096);
            }
            put64(&mut b, at + 40, 4096);
            put64(&mut b, at + 48, 4096);
        }
        assert!(matches!(Image::parse(&b), Err(ElfError::BadProgramHeader)));
        // The limit itself is fine.
        put16(&mut b, 56, MAX_LOAD_SEGMENTS as u16);
        assert!(Image::parse(&b).is_ok(), "{:?}", Image::parse(&b).err());
    }

    #[test]
    fn static_segments_and_bss() {
        let b = fixture(false);
        let i = Image::parse(&b).unwrap();
        assert!(!i.pie);
        assert_eq!(i.interpreter, None);
        assert_eq!(i.phdr, 0x400040);
        assert_eq!(i.size(), 8192);
        let mut loaded = vec![255; i.size() as usize];
        i.populate(&mut loaded).unwrap();
        assert_eq!(&loaded[..512], b.as_slice());
        assert!(loaded[512..].iter().all(|&b| b == 0));
    }

    #[test]
    fn dynamic_relocations_delegated_to_interpreter() {
        let b = fixture(true);
        let i = Image::parse(&b).unwrap();
        assert!(i.pie);
        assert_eq!(i.interpreter, Some("/lib64/ld-linux-x86-64.so.2"));
        assert_eq!(i.phdr, 64);
        assert_eq!(i.page_perms(0), (true, false, true));
    }

    #[test]
    fn rejects_truncated_and_overflowing_headers_without_panicking() {
        let b = fixture(true);
        for end in 0..b.len() {
            assert!(Image::parse(&b[..end]).is_err(), "length {end}");
        }
        let mut b = b;
        put64(&mut b, 32, u64::MAX);
        assert!(Image::parse(&b).is_err());
        let mut b = fixture(false);
        put64(&mut b, 80, u64::MAX - 4095);
        assert!(Image::parse(&b).is_err());
        let mut b = fixture(false);
        put64(&mut b, 72, u64::MAX);
        assert!(Image::parse(&b).is_err());
    }

    #[test]
    fn rejects_bad_interpreter_paths() {
        let terminator = 300 + b"/lib64/ld-linux-x86-64.so.2".len();
        for (offset, value) in [(300, b'x'), (terminator, b'x'), (305, 0)] {
            let mut b = fixture(true);
            b[offset] = value;
            assert!(Image::parse(&b).is_err(), "offset {offset}");
        }
        let mut b = fixture(true);
        put32(&mut b, 176, 3); // duplicate PT_INTERP
        assert!(Image::parse(&b).is_err());
    }

    #[test]
    fn rejects_invalid_entry_table_and_alignment() {
        let mut b = fixture(false);
        put64(&mut b, 24, 0x500000);
        assert!(Image::parse(&b).is_err());
        let mut b = fixture(false);
        put64(&mut b, 96, 100); // header table extends past the file-backed segment
        assert!(Image::parse(&b).is_err());
        let mut b = fixture(false);
        put64(&mut b, 112, 3);
        assert!(Image::parse(&b).is_err());
        let mut b = fixture(false);
        b[5] = 2;
        assert!(Image::parse(&b).is_err());
    }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

impl<'a> Image<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ElfError> {
        if bytes.len() < 64 {
            return Err(ElfError::TooShort);
        }
        if &bytes[..4] != b"\x7fELF" {
            return Err(ElfError::BadMagic);
        }
        if bytes[4] != 2 {
            return Err(ElfError::NotElf64);
        }
        if bytes[5] != 1 || bytes[6] != 1 || u32_at(bytes, 20) != 1 || u16_at(bytes, 52) != 64 {
            return Err(ElfError::BadProgramHeader);
        }
        if u16_at(bytes, 18) != 62 {
            return Err(ElfError::NotX86_64);
        }
        let pie = match u16_at(bytes, 16) {
            2 => false,
            3 => true,
            _ => return Err(ElfError::UnsupportedType),
        };
        let entry = u64_at(bytes, 24);
        let phoff = u64_at(bytes, 32);
        let phentsize = u16_at(bytes, 54) as u64;
        let phnum = u16_at(bytes, 56) as u64;
        let phend = phnum
            .checked_mul(phentsize)
            .and_then(|n| phoff.checked_add(n))
            .ok_or(ElfError::BadProgramHeader)?;
        // PN_XNUM (0xffff) puts the real count in a section header; not supported, so it
        // is refused rather than read as 65535 headers.
        if phnum == 0 || phnum == 0xffff || phentsize != 56 || phend > bytes.len() as u64 {
            return Err(ElfError::BadProgramHeader);
        }
        let mut segments = Vec::new();
        let mut loads = 0usize;
        let mut interpreter = None;
        let mut start = u64::MAX;
        let mut end = 0;
        for i in 0..phnum {
            let at = (phoff + i * phentsize) as usize;
            let ph = &bytes[at..at + 56];
            let ty = u32_at(ph, 0);
            if ty != 1 && ty != 3 {
                continue;
            }
            // A program has a handful of loadable segments; the loader's work grows with
            // segments times pages, so thousands of them in a large image tied up linuxd
            // (review 3, M8).
            if ty == 1 {
                loads += 1;
                if loads > MAX_LOAD_SEGMENTS {
                    return Err(ElfError::BadProgramHeader);
                }
            }
            let flags = u32_at(ph, 4);
            let offset = u64_at(ph, 8);
            let vaddr = u64_at(ph, 16);
            let filesz = u64_at(ph, 32);
            let memsz = u64_at(ph, 40);
            let file_end = offset
                .checked_add(filesz)
                .ok_or(ElfError::SegmentOutOfRange)?;
            if file_end > bytes.len() as u64 {
                return Err(ElfError::SegmentOutOfRange);
            }
            if ty == 3 {
                if interpreter.is_some() || !(2..=4096).contains(&filesz) {
                    return Err(ElfError::BadProgramHeader);
                }
                let path = &bytes[offset as usize..file_end as usize];
                if path[0] != b'/' || path.last() != Some(&0) || path[..path.len() - 1].contains(&0)
                {
                    return Err(ElfError::BadProgramHeader);
                }
                interpreter = Some(
                    core::str::from_utf8(&path[..path.len() - 1])
                        .map_err(|_| ElfError::BadProgramHeader)?,
                );
                continue;
            }
            let align = u64_at(ph, 48);
            if filesz > memsz
                || (align > 1 && (!align.is_power_of_two() || vaddr % align != offset % align))
                || vaddr % PAGE != offset % PAGE
            {
                return Err(ElfError::BadProgramHeader);
            }
            if memsz == 0 {
                continue;
            }
            let seg_end = vaddr
                .checked_add(memsz)
                .and_then(|v| v.checked_add(PAGE - 1))
                .map(|v| v & !(PAGE - 1))
                .ok_or(ElfError::SegmentOutOfRange)?;
            start = start.min(vaddr & !(PAGE - 1));
            end = end.max(seg_end);
            segments.push(Segment {
                vaddr,
                memsz,
                filesz,
                offset,
                read: flags & 4 != 0,
                write: flags & 2 != 0,
                exec: flags & 1 != 0,
            });
        }
        if segments.is_empty()
            || !segments
                .iter()
                .any(|s| s.exec && entry >= s.vaddr && entry - s.vaddr < s.memsz)
        {
            return Err(ElfError::BadProgramHeader);
        }
        // The interpreter reads the entire program header table through AT_PHDR.
        let phdr = segments
            .iter()
            .find(|s| phoff >= s.offset && phend <= s.offset + s.filesz)
            .map(|s| s.vaddr + (phoff - s.offset))
            .ok_or(ElfError::BadProgramHeader)?;
        Ok(Self {
            bytes,
            pie,
            entry,
            interpreter,
            segments,
            start,
            end,
            phdr,
            phentsize,
            phnum,
        })
    }

    pub fn size(&self) -> u64 {
        self.end - self.start
    }

    /// Copy PT_LOAD bytes at their original offsets; ld.so performs relocations itself.
    pub fn populate(&self, image: &mut [u8]) -> Result<(), ElfError> {
        if image.len() as u64 != self.size() {
            return Err(ElfError::SegmentOutOfRange);
        }
        image.fill(0);
        for s in &self.segments {
            let at = (s.vaddr - self.start) as usize;
            image[at..at + s.filesz as usize]
                .copy_from_slice(&self.bytes[s.offset as usize..(s.offset + s.filesz) as usize]);
        }
        Ok(())
    }

    pub fn page_perms(&self, page: u64) -> (bool, bool, bool) {
        let at = self.start + page * PAGE;
        let mut p = (false, false, false);
        for s in &self.segments {
            if s.vaddr < at + PAGE && s.vaddr + s.memsz > at {
                p.0 |= s.read;
                p.1 |= s.write;
                p.2 |= s.exec;
            }
        }
        p
    }
}
