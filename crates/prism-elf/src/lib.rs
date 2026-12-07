//! Minimal ELF64 loader for the executables PrismOS builds: static (ET_EXEC) or static-PIE
//! (ET_DYN with only R_X86_64_RELATIVE relocations), x86_64, page-aligned segments.
//!
//! The loader produces a flat image covering `[image_start, image_end)` of the file's
//! virtual address space, which the caller places in memory it allocated. Permissions are
//! queried per page so the caller can map with the right rights.

#![no_std]

extern crate alloc;

pub mod linux;

use alloc::vec::Vec;

pub const PAGE: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    TooShort,
    BadMagic,
    NotElf64,
    NotX86_64,
    UnsupportedType,
    BadProgramHeader,
    UnsupportedRelocation(u32),
    SegmentOutOfRange,
}

#[derive(Debug, Clone, Copy)]
pub struct Segment {
    pub vaddr: u64,
    pub memsz: u64,
    pub filesz: u64,
    pub offset: u64,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Reloc {
    /// Address (file vaddr) of the 8-byte slot to patch.
    pub offset: u64,
    pub addend: i64,
}

pub struct Elf<'a> {
    bytes: &'a [u8],
    pub pie: bool,
    /// It names a program interpreter (PT_INTERP): a dynamically linked program.
    pub interp: bool,
    /// Relocations left for a dynamic linker (anything but the relative ones).
    pub symbolic: usize,
    pub entry: u64,
    pub segments: Vec<Segment>,
    pub relocs: Vec<Reloc>,
    /// Lowest page covered by a load segment (file vaddr).
    pub image_start: u64,
    /// One past the highest byte covered, rounded up to a page (file vaddr).
    pub image_end: u64,
}

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const R_X86_64_NONE: u32 = 0;
const R_X86_64_RELATIVE: u32 = 8;

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

impl<'a> Elf<'a> {
    /// A program: static, or with an interpreter (then the relocations that need symbols
    /// are left to the interpreter).
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ElfError> {
        Self::parse_as(bytes, false)
    }

    /// A shared object: only its relative relocations are ours, the rest its linker's.
    pub fn parse_shared(bytes: &'a [u8]) -> Result<Self, ElfError> {
        Self::parse_as(bytes, true)
    }

    /// Is a segment writable and executable at once?
    pub fn writable_code(&self) -> bool {
        self.segments.iter().any(|s| s.write && s.exec)
    }

    /// Does [offset, offset + len) of the file lie inside one executable segment's bytes?
    pub fn executable(&self, offset: u64, len: u64) -> bool {
        self.segments.iter().any(|s| s.exec && !s.write && offset >= (s.offset & !(PAGE - 1)) && offset.saturating_add(len) <= (s.offset + s.filesz).next_multiple_of(PAGE))
    }

    fn parse_as(bytes: &'a [u8], shared: bool) -> Result<Self, ElfError> {
        if bytes.len() < 64 {
            return Err(ElfError::TooShort);
        }
        if &bytes[0..4] != b"\x7fELF" {
            return Err(ElfError::BadMagic);
        }
        if bytes[4] != 2 {
            return Err(ElfError::NotElf64);
        }
        let e_type = u16_at(bytes, 16);
        let e_machine = u16_at(bytes, 18);
        if e_machine != 62 {
            return Err(ElfError::NotX86_64);
        }
        let pie = match e_type {
            2 => false,
            3 => true,
            _ => return Err(ElfError::UnsupportedType),
        };
        let entry = u64_at(bytes, 24);
        let phoff = u64_at(bytes, 32) as usize;
        let phentsize = u16_at(bytes, 54) as usize;
        let phnum = u16_at(bytes, 56) as usize;
        // (Every sum of two values from the file is checked: a file made to overflow one
        // is refused, not a panic in whoever loads it.)
        if phentsize < 56 || phoff.checked_add(phnum * phentsize).is_none_or(|end| end > bytes.len()) {
            return Err(ElfError::BadProgramHeader);
        }

        let mut segments = Vec::new();
        let mut dynamic: Option<(u64, u64)> = None; // (offset in file, size)
        let mut interp = false;
        let mut image_start = u64::MAX;
        let mut image_end = 0u64;
        for i in 0..phnum {
            let ph = &bytes[phoff + i * phentsize..phoff + (i + 1) * phentsize];
            let p_type = u32_at(ph, 0);
            let p_flags = u32_at(ph, 4);
            let p_offset = u64_at(ph, 8);
            let p_vaddr = u64_at(ph, 16);
            let p_filesz = u64_at(ph, 32);
            let p_memsz = u64_at(ph, 40);
            match p_type {
                PT_LOAD => {
                    if p_offset.checked_add(p_filesz).is_none_or(|end| end > bytes.len() as u64) || p_filesz > p_memsz {
                        return Err(ElfError::SegmentOutOfRange);
                    }
                    // Its end in memory, rounded up to a page, is a u64 too.
                    let Some(end) = p_vaddr.checked_add(p_memsz).and_then(|end| end.checked_next_multiple_of(PAGE)) else { return Err(ElfError::SegmentOutOfRange) };
                    if p_memsz == 0 {
                        continue;
                    }
                    segments.push(Segment {
                        vaddr: p_vaddr,
                        memsz: p_memsz,
                        filesz: p_filesz,
                        offset: p_offset,
                        read: p_flags & PF_R != 0,
                        write: p_flags & PF_W != 0,
                        exec: p_flags & PF_X != 0,
                    });
                    image_start = image_start.min(p_vaddr & !(PAGE - 1));
                    image_end = image_end.max(end);
                }
                PT_DYNAMIC => dynamic = Some((p_offset, p_filesz)),
                PT_INTERP => interp = true,
                _ => {}
            }
        }
        if segments.is_empty() {
            return Err(ElfError::BadProgramHeader);
        }

        let mut relocs = Vec::new();
        let mut symbolic = 0;
        if let Some((dyn_off, dyn_sz)) = dynamic {
            let mut rela_addr = None;
            let mut rela_sz = 0u64;
            let mut rela_ent = 24u64;
            let mut o = dyn_off as usize;
            let end = dyn_off.checked_add(dyn_sz).ok_or(ElfError::SegmentOutOfRange)?.min(bytes.len() as u64) as usize;
            while o.checked_add(16).is_some_and(|next| next <= end) {
                let tag = u64_at(bytes, o) as i64;
                let val = u64_at(bytes, o + 8);
                match tag {
                    0 => break,
                    DT_RELA => rela_addr = Some(val),
                    DT_RELASZ => rela_sz = val,
                    DT_RELAENT => rela_ent = val,
                    _ => {}
                }
                o += 16;
            }
            if let Some(rela_vaddr) = rela_addr {
                // DT_RELA is a vaddr; translate to a file offset through the segments.
                let file_off = vaddr_to_offset(&segments, rela_vaddr)
                    .ok_or(ElfError::SegmentOutOfRange)?;
                let mut o = file_off as usize;
                let end = file_off.checked_add(rela_sz).ok_or(ElfError::SegmentOutOfRange)?.min(bytes.len() as u64) as usize;
                while o.checked_add(24).is_some_and(|next| next <= end) {
                    let r_offset = u64_at(bytes, o);
                    let r_info = u64_at(bytes, o + 8);
                    let r_addend = u64_at(bytes, o + 16) as i64;
                    let r_type = (r_info & 0xFFFF_FFFF) as u32;
                    match r_type {
                        R_X86_64_RELATIVE => relocs.push(Reloc {
                            offset: r_offset,
                            addend: r_addend,
                        }),
                        R_X86_64_NONE => {}
                        _ if shared || interp => symbolic += 1,
                        other => return Err(ElfError::UnsupportedRelocation(other)),
                    }
                    o += rela_ent as usize;
                }
            }
        }

        Ok(Elf {
            bytes,
            pie,
            interp,
            symbolic,
            entry,
            segments,
            relocs,
            image_start,
            image_end,
        })
    }

    /// Size in bytes of the flat image.
    pub fn image_size(&self) -> u64 {
        self.image_end - self.image_start
    }

    /// Fill `image` (length `image_size()`) with the loaded segments, relocated so the
    /// image's first byte lives at `load_base`. For non-PIE executables `load_base` must
    /// equal `image_start`. Returns the entry point address.
    pub fn populate(&self, image: &mut [u8], load_base: u64) -> Result<u64, ElfError> {
        assert_eq!(image.len() as u64, self.image_size());
        self.fill(image, load_base)
    }

    /// The image's first pages that hold anything from the file: its segments' bytes and
    /// every relocated word. The pages after them are zero in every process (`.bss`).
    pub fn file_pages(&self) -> u64 {
        let segments = self.segments.iter().filter(|s| s.filesz > 0).map(|s| s.vaddr + s.filesz);
        let relocs = self.relocs.iter().map(|r| r.offset.saturating_add(8));
        let end = segments.chain(relocs).max().unwrap_or(self.image_start).min(self.image_start + self.image_size());
        (end.saturating_sub(self.image_start)).div_ceil(PAGE).max(1)
    }

    /// As `populate`, for the first `file_pages()` pages only (`image` is that long).
    pub fn populate_file(&self, image: &mut [u8], load_base: u64) -> Result<u64, ElfError> {
        assert_eq!(image.len() as u64, self.file_pages() * PAGE);
        self.fill(image, load_base)
    }

    fn fill(&self, image: &mut [u8], load_base: u64) -> Result<u64, ElfError> {
        if !self.pie && load_base != self.image_start {
            return Err(ElfError::UnsupportedType);
        }
        image.fill(0);
        for s in &self.segments {
            let dst = (s.vaddr - self.image_start) as usize;
            let src = &self.bytes[s.offset as usize..(s.offset + s.filesz) as usize];
            // (A segment with nothing from the file may lie past a `populate_file` image.)
            if src.is_empty() {
                continue;
            }
            image[dst..dst + src.len()].copy_from_slice(src);
        }
        // Relocation delta: where `image_start` ended up minus where the file put it.
        let delta = load_base.wrapping_sub(self.image_start);
        for r in &self.relocs {
            let at = r.offset.wrapping_sub(self.image_start) as usize;
            if at.checked_add(8).is_none_or(|end| end > image.len()) {
                return Err(ElfError::SegmentOutOfRange);
            }
            let value = (r.addend as u64).wrapping_add(delta);
            image[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        Ok(self.entry.wrapping_add(delta))
    }

    /// Permission bits (read, write, exec) for the page at `page_index` of the image.
    pub fn page_perms(&self, page_index: u64) -> (bool, bool, bool) {
        let page_start = self.image_start + page_index * PAGE;
        let page_end = page_start + PAGE;
        let mut p = (false, false, false);
        for s in &self.segments {
            let s_start = s.vaddr & !(PAGE - 1);
            let s_end = (s.vaddr + s.memsz).next_multiple_of(PAGE);
            if s_start < page_end && s_end > page_start {
                p.0 |= s.read;
                p.1 |= s.write;
                p.2 |= s.exec;
            }
        }
        p
    }

    pub fn page_count(&self) -> u64 {
        self.image_size() / PAGE
    }
}

fn vaddr_to_offset(segments: &[Segment], vaddr: u64) -> Option<u64> {
    segments
        .iter()
        .find(|s| vaddr >= s.vaddr && vaddr < s.vaddr + s.filesz)
        .map(|s| s.offset + (vaddr - s.vaddr))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An ELF64 header for x86-64 with one program header, a PT_LOAD of the given offset,
    /// address and sizes, and nothing else.
    fn crafted(e_type: u16, p_offset: u64, p_vaddr: u64, p_filesz: u64, p_memsz: u64) -> Vec<u8> {
        let mut b = alloc::vec![0u8; 64 + 56 + 16];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[16..18].copy_from_slice(&e_type.to_le_bytes());
        b[18..20].copy_from_slice(&62u16.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = &mut b[64..120];
        ph[..4].copy_from_slice(&PT_LOAD.to_le_bytes());
        ph[4..8].copy_from_slice(&PF_R.to_le_bytes());
        ph[8..16].copy_from_slice(&p_offset.to_le_bytes());
        ph[16..24].copy_from_slice(&p_vaddr.to_le_bytes());
        ph[32..40].copy_from_slice(&p_filesz.to_le_bytes());
        ph[40..48].copy_from_slice(&p_memsz.to_le_bytes());
        b
    }

    #[test]
    fn a_plain_header_parses() {
        let bytes = crafted(3, 120, 0x1000, 16, 0x3000);
        let elf = Elf::parse(&bytes).unwrap();
        assert_eq!((elf.page_count(), elf.file_pages()), (3, 1));
    }

    #[test]
    fn sums_that_overflow_are_refused() {
        // offset + file size, address + memory size, and the page rounding of their sum.
        for (offset, vaddr, filesz, memsz) in [(u64::MAX - 7, 0x1000, 16, 0x1000), (120, u64::MAX - 0xfff, 16, 0x2000), (120, u64::MAX - 0x2000, 16, 0x1fff)] {
            for e_type in [2, 3] {
                assert!(matches!(Elf::parse(&crafted(e_type, offset, vaddr, filesz, memsz)), Err(ElfError::SegmentOutOfRange)), "{offset:#x} {vaddr:#x} {filesz:#x} {memsz:#x}");
            }
        }
        // The program header table past the end of a u64.
        let mut b = crafted(3, 120, 0x1000, 16, 0x1000);
        b[32..40].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
        assert!(matches!(Elf::parse(&b), Err(ElfError::BadProgramHeader)));
    }
}
