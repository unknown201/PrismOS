//! The GPU's VBIOS, read through the PROM window of BAR0 (offset 0x300000, 32-bit reads).
//! The ROM is a chain of PCI expansion ROM images (PC-AT, EFI, NBSI, FWSEC); the PC-AT
//! image carries the BIT token table, which names the BIOS version and points at the
//! falcon ucode data (FWSEC) that later stages load into the GSP falcon.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Bar;

const ROM_OFFSET: u32 = 0x30_0000;
const MAX_LEN: usize = 0x10_0000;
const NV_PCFG_ROM_SHADOW: u32 = 0x08_8050;

pub const TYPE_PCAT: u8 = 0x00;
pub const TYPE_EFI: u8 = 0x03;
pub const TYPE_NBSI: u8 = 0x70;
pub const TYPE_FWSEC: u8 = 0xE0;

/// One expansion ROM image in the chain.
#[derive(Clone, Copy, Debug)]
pub struct Image {
    pub kind: u8,
    pub offset: usize,
    pub len: usize,
    pub last: bool,
}

/// A BIT table token (id, data version, data size, offset into the PC-AT image).
#[derive(Clone, Copy, Debug)]
pub struct Token {
    pub id: u8,
    pub version: u8,
    pub size: u16,
    pub offset: u16,
}

pub struct Rom {
    data: Vec<u8>,
    pub start: usize,
    pub images: Vec<Image>,
    pub tokens: Vec<Token>,
    pub bios_version: String,
    /// BIT token 'p' (0x70): pointer to the falcon ucode lookup data, for the FWSEC stage.
    pub falcon_data: Option<u32>,
    pub error: Option<String>,
}

impl Rom {
    /// Read and parse the ROM. Never fails hard: whatever could be parsed is kept and the
    /// first problem is recorded in `error`.
    pub fn read(bar0: &Bar) -> Rom {
        let mut r = Rom { data: Vec::new(), start: 0, images: Vec::new(), tokens: Vec::new(), bios_version: String::new(), falcon_data: None, error: None };
        // The PCI config mirror at 0x88000: bit 0 of its register 0x50 shadows the ROM into
        // the expansion ROM BAR; clear it while reading through the PROM window (nouveau).
        let shadow = bar0.rd32(NV_PCFG_ROM_SHADOW);
        bar0.wr32(NV_PCFG_ROM_SHADOW, shadow & !1);
        if let Err(e) = r.parse(bar0) {
            r.error = Some(e);
        }
        bar0.wr32(NV_PCFG_ROM_SHADOW, shadow);
        r
    }

    fn ensure(&mut self, bar0: &Bar, end: usize) -> Result<(), String> {
        if end > MAX_LEN {
            return Err(alloc::format!("ROM read past {MAX_LEN:#x}"));
        }
        while self.data.len() < end {
            let w = bar0.rd32(ROM_OFFSET + self.data.len() as u32);
            self.data.extend_from_slice(&w.to_le_bytes());
        }
        Ok(())
    }

    fn u16_at(&self, o: usize) -> u16 {
        u16::from_le_bytes([self.data[o], self.data[o + 1]])
    }

    fn u32_at(&self, o: usize) -> u32 {
        u32::from_le_bytes(self.data[o..o + 4].try_into().unwrap())
    }

    fn parse(&mut self, bar0: &Bar) -> Result<(), String> {
        self.ensure(bar0, 64)?;
        if self.u32_at(0) == 0xFFFF_FFFF {
            return Err(String::from("PROM window reads as all ones (ROM access disabled?)"));
        }
        // An IFR ("init from ROM") header may precede the PCI images.
        if &self.data[0..4] == b"NVGI" {
            let fixed1 = self.u32_at(4);
            let fixed_size = ((fixed1 >> 16) & 0x7FFF) as usize;
            let version = (fixed1 >> 8) & 0xFF;
            match version {
                1 | 2 => {
                    self.ensure(bar0, fixed_size + 8)?;
                    self.start = self.u32_at(fixed_size + 4) as usize;
                }
                3 => {
                    let total = (self.u32_at(8) & 0xF_FFFF) as usize;
                    self.ensure(bar0, total + 4)?;
                    // The flash status block follows the IFR; the ROM directory after it.
                    let dir = total + 4096;
                    self.ensure(bar0, dir + 16)?;
                    if &self.data[dir..dir + 4] != b"RFRD" {
                        return Err(alloc::format!("IFR v3 without RFRD directory at {dir:#x}"));
                    }
                    self.start = self.u32_at(dir + 8) as usize;
                }
                v => return Err(alloc::format!("IFR version {v} not understood")),
            }
        }
        // Walk the image chain.
        let mut off = self.start;
        loop {
            self.ensure(bar0, off + 0x40)?;
            let sig = self.u16_at(off);
            if sig != 0xAA55 && sig != 0x4E56 {
                if self.images.is_empty() {
                    return Err(alloc::format!("no ROM signature at {off:#x} (read {sig:#06x})"));
                }
                break;
            }
            let pcir = off + self.u16_at(off + 0x18) as usize;
            self.ensure(bar0, pcir + 0x20)?;
            if &self.data[pcir..pcir + 4] != b"PCIR" && &self.data[pcir..pcir + 4] != b"NPDS" {
                return Err(alloc::format!("image at {off:#x}: bad PCIR signature"));
            }
            let pcir_len = self.u16_at(pcir + 0x0A) as usize;
            let mut len = self.u16_at(pcir + 0x10) as usize * 512;
            let kind = self.data[pcir + 0x14];
            let mut last = self.data[pcir + 0x15] & 0x80 != 0;
            // An NVIDIA extension (NPDE) right after the PCIR gives the real sub-image length
            // and its own last-image flag, which wins over the PCIR's (an EFI image may say
            // "last" while the FWSEC image still follows).
            let npde = (pcir + pcir_len + 0xF) & !0xF;
            self.ensure(bar0, npde + 16)?;
            if &self.data[npde..npde + 4] == b"NPDE" {
                let sub = self.u16_at(npde + 8) as usize * 512;
                if sub != 0 {
                    len = sub;
                    last = self.data[npde + 10] & 0x80 != 0;
                }
            }
            if len == 0 {
                return Err(alloc::format!("image at {off:#x}: zero length"));
            }
            self.images.push(Image { kind, offset: off, len, last });
            if last || kind == TYPE_NBSI || self.images.len() > 16 {
                break;
            }
            off = (off + len + 511) & !511;
        }
        // The BIT table lives in the PC-AT image.
        let Some(pcat) = self.images.iter().copied().find(|i| i.kind == TYPE_PCAT) else {
            return Err(String::from("no PC-AT image"));
        };
        self.ensure(bar0, pcat.offset + pcat.len)?;
        let img = &self.data[pcat.offset..pcat.offset + pcat.len];
        let pat = [0xFF, 0xB8, b'B', b'I', b'T', 0x00];
        let Some(bit) = img.windows(6).position(|w| w == pat) else {
            return Err(String::from("no BIT table in the PC-AT image"));
        };
        let header_size = img[bit + 8] as usize;
        let token_size = img[bit + 9] as usize;
        let entries = img[bit + 10] as usize;
        let mut at = bit + header_size;
        for _ in 0..entries {
            if at + token_size > img.len() || token_size < 6 {
                break;
            }
            let t = Token { id: img[at], version: img[at + 1], size: u16::from_le_bytes([img[at + 2], img[at + 3]]), offset: u16::from_le_bytes([img[at + 4], img[at + 5]]) };
            self.tokens.push(t);
            at += token_size;
        }
        for t in self.tokens.clone() {
            let d = t.offset as usize;
            match t.id {
                0x42 if d + 5 <= img.len() => {
                    // BIOS data: version as four BCD bytes, then the OEM version byte.
                    let v = &img[d..d + 5];
                    self.bios_version = alloc::format!("{:02X}.{:02X}.{:02X}.{:02X}.{:02X}", v[3], v[2], v[1], v[0], v[4]);
                }
                0x70 if d + 4 <= img.len() => {
                    self.falcon_data = Some(u32::from_le_bytes(img[d..d + 4].try_into().unwrap()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The ROM bytes read so far (the image chain, contiguous as on the card).
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    /// Pointers in the BIT 'p' token and the PMU table are ROM offsets as the firmware sees
    /// them: the FWSEC section directly after the PC-AT image, with the EFI image skipped.
    /// Translate one into an offset into `bytes()`.
    pub fn fw_offset(&self, p: u32) -> Option<usize> {
        let pcat = self.images.iter().find(|i| i.kind == TYPE_PCAT)?;
        let p = p as usize;
        if p < pcat.offset + pcat.len {
            return Some(p);
        }
        let fwsec = self.images.iter().find(|i| i.kind == TYPE_FWSEC)?;
        Some(p - (pcat.offset + pcat.len) + fwsec.offset)
    }

    /// A text summary for `gpu bios`.
    pub fn summary(&self) -> String {
        let mut s = String::new();
        s.push_str(&alloc::format!("ROM: {} bytes read, images start at {:#x}, BIOS version {}\n", self.data.len(), self.start, if self.bios_version.is_empty() { "?" } else { &self.bios_version }));
        for i in &self.images {
            let kind = match i.kind {
                TYPE_PCAT => "PC-AT",
                TYPE_EFI => "EFI",
                TYPE_NBSI => "NBSI",
                TYPE_FWSEC => "FWSEC",
                _ => "?",
            };
            s.push_str(&alloc::format!("  image {:<6} type {:#04x} at {:#07x} len {:#07x}{}\n", kind, i.kind, i.offset, i.len, if i.last { " (last)" } else { "" }));
        }
        s.push_str(&alloc::format!("  BIT tokens: {}\n", self.tokens.len()));
        for t in &self.tokens {
            s.push_str(&alloc::format!("    '{}' id {:#04x} v{} size {} at {:#06x}\n", if t.id.is_ascii_graphic() { t.id as char } else { '.' }, t.id, t.version, t.size, t.offset));
        }
        if let Some(f) = self.falcon_data {
            s.push_str(&alloc::format!("  falcon data pointer {f:#x}\n"));
        }
        if let Some(e) = &self.error {
            s.push_str(&alloc::format!("  error: {e}\n"));
        }
        s
    }
}
