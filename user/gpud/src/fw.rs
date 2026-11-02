//! The GSP firmware set (stage G1): what the card needs to boot GSP-RM, parsed and checked
//! but not yet loaded. Formats follow nouveau (`nvfw/fw.h`, `nvfw/hs.h`,
//! `nvkm/subdev/gsp/fwsec.c`, `rm/r535/gsp.c`) for the 535.113.01 series:
//!
//! - **FWSEC** comes from the VBIOS: the BIT 'p' token points at the PMU lookup table whose
//!   type 0x85 entry is the production FWSEC falcon ucode (descriptor v2 or v3, then the
//!   IMEM and DMEM images, signatures after the descriptor).
//! - **booter_load / booter_unload** (heavy-secured SEC2 ucode) and the **bootloader**
//!   (RISC-V, for the GSP core) and **GSP-RM** (an ELF whose `.fwimage` section is the
//!   firmware and `.fwsignature_tu10x` its Turing signature) come from linux-firmware,
//!   fetched by `cargo xtask firmware` into the ramdisk as `fw/<name>`.
//! - The **ACR bootloader** (`acr/bl.bin`, also from linux-firmware) is the small falcon
//!   program that DMAs FWSEC into the GSP falcon's IMEM and DMEM and jumps to it (the v2
//!   FWSEC descriptor has no self-loading header).

#![allow(dead_code)] // the images and signatures are loaded by the GSP boot stage

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{Rights, slots};
use prism_rt::mem;

use crate::rom::Rom;

pub const VERSION: &str = "535.113.01";

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}

/// `nvfw_bin_hdr`: the container every NVIDIA firmware blob starts with.
#[derive(Clone, Copy, Debug, Default)]
pub struct BinHdr {
    pub magic: u32,
    pub ver: u32,
    pub size: u32,
    pub header_offset: u32,
    pub data_offset: u32,
    pub data_size: u32,
}

fn bin_hdr(b: &[u8]) -> Result<BinHdr, String> {
    let w: Vec<u32> = (0..6).map(|i| u32_at(b, i * 4).unwrap_or(0)).collect();
    if w[0] != 0x10de {
        return Err(alloc::format!("bad bin_hdr magic {:#x}", w[0]));
    }
    let h = BinHdr { magic: w[0], ver: w[1], size: w[2], header_offset: w[3], data_offset: w[4], data_size: w[5] };
    if (h.data_offset + h.data_size) as usize > b.len() {
        return Err(String::from("bin_hdr data past the end of the blob"));
    }
    Ok(h)
}

/// A heavy-secured falcon image (`nvfw_hs_header_v2` + `nvfw_hs_load_header_v2`): the
/// booters. `img` is the loadable image, `sig_*` where its production signatures live.
#[derive(Clone, Default)]
pub struct HsImage {
    pub name: &'static str,
    pub img: Vec<u8>,
    pub sigs: Vec<u8>,
    pub sig_size: u32,
    pub sig_count: u32,
    /// Where in `img` the chosen signature is patched (`dmem_sign` relative to os_data).
    pub patch_loc: u32,
    pub os_code_offset: u32,
    pub os_code_size: u32,
    pub os_data_offset: u32,
    pub os_data_size: u32,
    pub app_code_offset: u32,
    pub app_code_size: u32,
    pub fuse_ver: u32,
    pub engine_id: u32,
    pub ucode_id: u32,
}

fn hs_image(name: &'static str, b: &[u8]) -> Result<HsImage, String> {
    let h = bin_hdr(b)?;
    let ho = h.header_offset as usize;
    let f = |i: usize| u32_at(b, ho + i * 4).ok_or_else(|| String::from("short hs header"));
    let (sig_prod_offset, sig_prod_size, patch_loc_p, patch_sig_p, meta_off, _meta_size, num_sig_p, lh_off, _lh_size) =
        (f(0)?, f(1)?, f(2)?, f(3)?, f(4)?, f(5)?, f(6)?, f(7)?, f(8)?);
    let loc = u32_at(b, patch_loc_p as usize).ok_or("patch_loc")?;
    let sig = u32_at(b, patch_sig_p as usize).ok_or("patch_sig")?;
    let cnt = u32_at(b, num_sig_p as usize).ok_or("num_sig")?.max(1);
    let sig_size = sig_prod_size / cnt;
    let sig_start = (sig_prod_offset + sig) as usize;
    let sigs = b.get(sig_start..sig_start + sig_prod_size as usize).ok_or("signatures past the blob")?.to_vec();
    let meta = |i: usize| u32_at(b, meta_off as usize + i * 4).unwrap_or(0);
    let lh = |i: usize| u32_at(b, lh_off as usize + i * 4).ok_or_else(|| String::from("short load header"));
    let (os_code_offset, os_code_size, os_data_offset, os_data_size, num_apps) = (lh(0)?, lh(1)?, lh(2)?, lh(3)?, lh(4)?);
    if num_apps == 0 {
        return Err(String::from("no app in the load header"));
    }
    let img = b[h.data_offset as usize..(h.data_offset + h.data_size) as usize].to_vec();
    Ok(HsImage {
        name,
        img,
        sigs,
        sig_size,
        sig_count: cnt,
        patch_loc: loc,
        os_code_offset,
        os_code_size,
        os_data_offset,
        os_data_size,
        app_code_offset: lh(5)?,
        app_code_size: lh(6)?,
        fuse_ver: meta(0),
        engine_id: meta(1),
        ucode_id: meta(2),
    })
}

/// The GSP (RISC-V) bootloader: `RM_RISCV_UCODE_DESC` + image.
#[derive(Clone, Default)]
pub struct Bootloader {
    pub img: Vec<u8>,
    pub version: u32,
    pub bootloader_offset: u32,
    pub bootloader_size: u32,
    pub param_offset: u32,
    pub param_size: u32,
    pub app_version: u32,
    pub manifest_offset: u32,
    pub monitor_data_offset: u32,
    pub monitor_code_offset: u32,
}

fn bootloader(b: &[u8]) -> Result<Bootloader, String> {
    let h = bin_hdr(b)?;
    let d = |i: usize| u32_at(b, h.header_offset as usize + i * 4).unwrap_or(0);
    Ok(Bootloader {
        img: b[h.data_offset as usize..(h.data_offset + h.data_size) as usize].to_vec(),
        version: d(0),
        bootloader_offset: d(1),
        bootloader_size: d(2),
        param_offset: d(3),
        param_size: d(4),
        app_version: d(7),
        manifest_offset: d(8),
        monitor_data_offset: d(10),
        monitor_code_offset: d(12),
    })
}

/// GSP-RM: the `.fwimage` of the ELF and the Turing signature section.
#[derive(Clone, Default)]
pub struct GspRm {
    pub image: Vec<u8>,
    pub signature: Vec<u8>,
    pub version: String,
    pub elf_size: usize,
}

fn elf_section<'a>(b: &'a [u8], want: &str) -> Option<&'a [u8]> {
    if b.get(0..4)? != b"\x7fELF" {
        return None;
    }
    let shoff = u64_at(b, 0x28)? as usize;
    let shentsize = u16_at(b, 0x3a)? as usize;
    let shnum = u16_at(b, 0x3c)? as usize;
    let shstrndx = u16_at(b, 0x3e)? as usize;
    let shdr = |i: usize| -> Option<(usize, usize, usize)> {
        let o = shoff + i * shentsize;
        Some((u32_at(b, o)? as usize, u64_at(b, o + 0x18)? as usize, u64_at(b, o + 0x20)? as usize))
    };
    let (_, strtab, _) = shdr(shstrndx)?;
    for i in 0..shnum {
        let (name, off, size) = shdr(i)?;
        let s = &b[strtab + name..];
        let end = s.iter().position(|&c| c == 0)?;
        if &s[..end] == want.as_bytes() {
            return b.get(off..off + size);
        }
    }
    None
}

fn gsp_rm(b: &[u8]) -> Result<GspRm, String> {
    let image = elf_section(b, ".fwimage").ok_or("no .fwimage section")?.to_vec();
    let signature = elf_section(b, ".fwsignature_tu10x").ok_or("no .fwsignature_tu10x section")?.to_vec();
    let version = elf_section(b, ".fwversion").map(|v| String::from_utf8_lossy(v).trim_end_matches('\0').into()).unwrap_or_default();
    Ok(GspRm { image, signature, version, elf_size: b.len() })
}

/// FWSEC, the first falcon ucode the boot runs, from the VBIOS.
#[derive(Clone, Default)]
pub struct Fwsec {
    pub desc_version: u32,
    /// Offset of the descriptor in the ROM.
    pub desc_offset: usize,
    pub imem_load_size: u32,
    pub dmem_load_size: u32,
    pub imem_phys_base: u32,
    pub imem_virt_base: u32,
    pub imem_sec_base: u32,
    pub imem_sec_size: u32,
    /// v2: where the DMEM image starts in `ucode` (v3: right after the IMEM image).
    pub dmem_offset: u32,
    pub dmem_phys_base: u32,
    pub interface_offset: u32,
    pub pkc_data_offset: u32,
    pub engine_id_mask: u16,
    pub ucode_id: u8,
    pub signature_count: u8,
    pub signature_versions: u16,
    /// IMEM then DMEM image, as stored.
    pub ucode: Vec<u8>,
    pub signatures: Vec<u8>,
    /// Where the DMEMMAPPER interface sits in the DMEM image (for the FRTS command).
    pub dmemmapper: Option<Dmemmapper>,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Dmemmapper {
    pub dmem_base: u32,
    pub signature: u32,
    pub version: u16,
    pub cmd_in_offset: u32,
    pub cmd_in_size: u32,
    pub init_cmd: u32,
}

fn fwsec(rom: &Rom) -> Result<Fwsec, String> {
    let b = rom.bytes();
    let table = rom.fw_offset(rom.falcon_data.ok_or("no BIT 'p' falcon data token")?).ok_or("no FWSEC image to point into")?;
    let (ver, hdr, len, cnt) = (
        *b.get(table).ok_or("PMU table past the ROM")?,
        *b.get(table + 1).ok_or("PMU table")? as usize,
        *b.get(table + 2).ok_or("PMU table")? as usize,
        *b.get(table + 3).ok_or("PMU table")? as usize,
    );
    let mut desc_off = None;
    for i in 0..cnt {
        let e = table + hdr + i * len;
        if b.get(e).copied() == Some(0x85) {
            desc_off = u32_at(b, e + 2).and_then(|d| rom.fw_offset(d));
            break;
        }
    }
    let d = desc_off.ok_or_else(|| alloc::format!("no FWSEC (0x85) entry in the PMU table v{ver} ({cnt} entries)"))?;
    let hdr_word = u32_at(b, d).ok_or("descriptor past the ROM")?;
    if hdr_word & 1 == 0 {
        return Err(alloc::format!("descriptor header {hdr_word:#x} without the valid bit"));
    }
    let size = (hdr_word >> 16) as usize;
    let version = (hdr_word >> 8) & 0xFF;
    let w = |i: usize| u32_at(b, d + i * 4).unwrap_or(0);
    let mut f = Fwsec { desc_version: version, desc_offset: d, ..Default::default() };
    match version {
        2 => {
            // v2: Hdr, StoredSize, UncompressedSize, VirtualEntry, InterfaceOffset, IMEMPhysBase,
            // IMEMLoadSize, IMEMVirtBase, IMEMSecBase, IMEMSecSize, DMEMOffset, DMEMPhysBase,
            // DMEMLoadSize, altIMEMLoadSize, altDMEMLoadSize.
            f.interface_offset = w(4);
            f.imem_phys_base = w(5);
            f.imem_load_size = w(6);
            f.imem_virt_base = w(7);
            f.imem_sec_base = w(8);
            f.imem_sec_size = w(9);
            f.dmem_offset = w(10);
            f.dmem_phys_base = w(11);
            f.dmem_load_size = w(12);
        }
        3 => {
            // v3: Hdr, StoredSize, PKCDataOffset, InterfaceOffset, IMEMPhysBase, IMEMLoadSize,
            // IMEMVirtBase, DMEMPhysBase, DMEMLoadSize, EngineIdMask:u16, UcodeId:u8,
            // SignatureCount:u8, SignatureVersions:u16, Reserved:u16.
            f.pkc_data_offset = w(2);
            f.interface_offset = w(3);
            f.imem_phys_base = w(4);
            f.imem_load_size = w(5);
            f.imem_virt_base = w(6);
            f.imem_sec_base = w(4);
            f.imem_sec_size = w(5);
            f.dmem_offset = w(5);
            f.dmem_phys_base = w(7);
            f.dmem_load_size = w(8);
            f.engine_id_mask = u16_at(b, d + 36).unwrap_or(0);
            f.ucode_id = b.get(d + 38).copied().unwrap_or(0);
            f.signature_count = b.get(d + 39).copied().unwrap_or(0);
            f.signature_versions = u16_at(b, d + 40).unwrap_or(0);
            let sig_len = f.signature_count as usize * 96 * 4;
            f.signatures = b.get(d + 0x2c..d + 0x2c + sig_len).ok_or("signatures past the ROM")?.to_vec();
        }
        v => return Err(alloc::format!("FWSEC descriptor version {v} not understood")),
    }
    let total = (f.imem_load_size + f.dmem_load_size) as usize;
    f.ucode = b.get(d + size..d + size + total).ok_or("FWSEC ucode past the ROM")?.to_vec();
    // The application interface table in DMEM: find the DMEMMAPPER (id 4).
    let dmem_start = f.dmem_offset as usize;
    let dmem = &f.ucode[dmem_start.min(f.ucode.len())..];
    let ifo = f.interface_offset as usize;
    if let (Some(&1), Some(&ihdr), Some(&ilen), Some(&icnt)) = (dmem.get(ifo), dmem.get(ifo + 1), dmem.get(ifo + 2), dmem.get(ifo + 3)) {
        for i in 0..icnt as usize {
            let e = ifo + ihdr as usize + i * ilen as usize;
            if u32_at(dmem, e) == Some(4) {
                let base = u32_at(dmem, e + 4).unwrap_or(0);
                let m = base as usize;
                f.dmemmapper = Some(Dmemmapper {
                    dmem_base: base,
                    signature: u32_at(dmem, m).unwrap_or(0),
                    version: u16_at(dmem, m + 4).unwrap_or(0),
                    cmd_in_offset: u32_at(dmem, m + 8).unwrap_or(0),
                    cmd_in_size: u32_at(dmem, m + 12).unwrap_or(0),
                    init_cmd: u32_at(dmem, m + 44).unwrap_or(0),
                });
                break;
            }
        }
    }
    Ok(f)
}

/// The ACR falcon bootloader (`nvfw_bl_desc` + image): loads FWSEC through DMA.
#[derive(Clone, Default)]
pub struct AcrBl {
    /// The code, loaded at the top of IMEM with tags from `start_tag`.
    pub code: Vec<u8>,
    pub start_tag: u32,
    pub dmem_load_off: u32,
    pub data: Vec<u8>,
}

fn acr_bl(b: &[u8]) -> Result<AcrBl, String> {
    let h = bin_hdr(b)?;
    let d = |i: usize| u32_at(b, h.header_offset as usize + i * 4).unwrap_or(0);
    let (start_tag, dmem_load_off, code_off, code_size, data_off, data_size) = (d(0), d(1), d(2), d(3), d(4), d(5));
    let img = &b[h.data_offset as usize..(h.data_offset + h.data_size) as usize];
    let code = img.get(code_off as usize..(code_off + code_size) as usize).ok_or("ACR bootloader code past the image")?.to_vec();
    let data = img.get(data_off as usize..(data_off + data_size) as usize).ok_or("ACR bootloader data past the image")?.to_vec();
    if code.is_empty() || !code.len().is_multiple_of(256) {
        return Err(alloc::format!("ACR bootloader code is {} bytes, not whole 256-byte blocks", code.len()));
    }
    Ok(AcrBl { code, start_tag, dmem_load_off, data })
}

/// Everything the GSP boot needs, or what went wrong finding it.
pub struct Set {
    pub fwsec: Result<Fwsec, String>,
    pub acr_bl: Result<AcrBl, String>,
    pub booter_load: Result<HsImage, String>,
    pub booter_unload: Result<HsImage, String>,
    pub bootloader: Result<Bootloader, String>,
    pub gsp: Result<GspRm, String>,
    /// Fuse versions the signature choice depends on (SEC2 ucode 1..16, GSP ucode 1..16).
    pub fuse_sec2: [u32; 4],
    pub fuse_gsp: [u32; 4],
}

impl Default for Set {
    fn default() -> Self {
        const MISSING: &str = "not loaded";
        Set {
            fwsec: Err(String::from(MISSING)),
            acr_bl: Err(String::from(MISSING)),
            booter_load: Err(String::from(MISSING)),
            booter_unload: Err(String::from(MISSING)),
            bootloader: Err(String::from(MISSING)),
            gsp: Err(String::from(MISSING)),
            fuse_sec2: [0; 4],
            fuse_gsp: [0; 4],
        }
    }
}

/// The ramdisk, mapped read-only for the life of the service.
fn ramdisk() -> Option<&'static [u8]> {
    let (_, frames) = mem::frame_info(slots::RAMDISK).ok()?;
    let va = mem::map_frame(slots::RAMDISK, frames, Rights::READ).ok()?;
    // SAFETY: frames pages mapped read-only at va; the ramdisk lives as long as we do.
    Some(unsafe { core::slice::from_raw_parts(va as *const u8, (frames * 4096) as usize) })
}

/// Files read from the store, kept for the life of the service (parsed images borrow them).
static LOADED: spin::Mutex<Vec<(String, &'static [u8])>> = spin::Mutex::new(Vec::new());

/// A firmware or kernel file by its path in the boot image (`fw/gsp-535.113.01.bin`,
/// `cuda/hello.cubin`): the store's installed copy (`firmware:<f>` / `cuda:<f>`, which a
/// package may have replaced), else the ramdisk's.
pub fn ramdisk_file(path: &str) -> Result<&'static [u8], String> {
    if let Some((_, b)) = LOADED.lock().iter().find(|(p, _)| p == path) {
        return Ok(b);
    }
    let (prefix, rest, _) = prism_store::identity(path);
    if let Ok(Some(data)) = prism_store::Store(STORE).installed_bytes(&alloc::format!("{prefix}{rest}")) {
        let b: &'static [u8] = data.leak();
        LOADED.lock().push((String::from(path), b));
        return Ok(b);
    }
    let rd = ramdisk().ok_or("no ramdisk mapped")?;
    prism_tar::Archive::new(rd).find(path).map(|e| e.data).ok_or_else(|| alloc::format!("{path} not in the store or the ramdisk"))
}

/// The store (`casd`).
const STORE: prism_abi::CapSlot = slots::ARG2;

pub fn load(rom: &Rom, bar0: &crate::Bar, chipset: u32) -> Set {
    let mut set = Set { fwsec: fwsec(rom), ..Default::default() };
    // The fuse block answers only from Ampere on (Turing picks signatures by the falcon's
    // debug bit instead); on Turing it reads as a priv error.
    if chipset >= 0x170 {
        for i in 0..4 {
            set.fuse_sec2[i] = bar0.rd32(0x82_4140 + i as u32 * 4);
            set.fuse_gsp[i] = bar0.rd32(0x82_41C0 + i as u32 * 4);
        }
    }
    let Some(rd) = ramdisk() else {
        let e = String::from("no ramdisk mapped");
        set.acr_bl = Err(e.clone());
        set.booter_load = Err(e.clone());
        set.booter_unload = Err(e.clone());
        set.bootloader = Err(e.clone());
        set.gsp = Err(e);
        return set;
    };
    let _ = rd;
    let file = |name: &str| -> Result<&'static [u8], String> {
        ramdisk_file(&alloc::format!("fw/{name}-{VERSION}.bin")).map_err(|e| alloc::format!("{e} (run `cargo xtask firmware`)"))
    };
    set.acr_bl = ramdisk_file("fw/acr_bl.bin").map_err(|e| alloc::format!("{e} (run `cargo xtask firmware`)")).and_then(acr_bl);
    set.booter_load = file("booter_load").and_then(|b| hs_image("booter_load", b));
    set.booter_unload = file("booter_unload").and_then(|b| hs_image("booter_unload", b));
    set.bootloader = file("bootloader").and_then(bootloader);
    set.gsp = file("gsp").and_then(gsp_rm);
    set
}

impl Set {
    pub fn complete(&self) -> bool {
        self.fwsec.is_ok() && self.acr_bl.is_ok() && self.booter_load.is_ok() && self.booter_unload.is_ok() && self.bootloader.is_ok() && self.gsp.is_ok()
    }

    /// The `gpu fw` report.
    pub fn summary(&self) -> String {
        let mut s = String::new();
        s.push_str(&alloc::format!("GSP firmware set {VERSION}: {}\n", if self.complete() { "complete" } else { "INCOMPLETE" }));
        match &self.fwsec {
            Ok(f) => {
                s.push_str(&alloc::format!(
                    "  FWSEC (VBIOS): descriptor v{} at {:#x}, IMEM {:#x} @ {:#x} (virt {:#x}, secure {:#x}+{:#x}), DMEM {:#x} @ {:#x} (image offset {:#x}), interface {:#x}\n",
                    f.desc_version, f.desc_offset, f.imem_load_size, f.imem_phys_base, f.imem_virt_base, f.imem_sec_base, f.imem_sec_size, f.dmem_load_size, f.dmem_phys_base, f.dmem_offset, f.interface_offset
                ));
                if f.desc_version == 3 {
                    s.push_str(&alloc::format!(
                        "    PKC data {:#x}, engine mask {:#x}, ucode id {}, {} signature(s) of 384 bytes, fuse versions {:#x}\n",
                        f.pkc_data_offset, f.engine_id_mask, f.ucode_id, f.signature_count, f.signature_versions
                    ));
                }
                match f.dmemmapper {
                    Some(m) => s.push_str(&alloc::format!(
                        "    DMEMMAPPER at {:#x}: signature {:#x} v{}, command buffer {:#x}+{:#x}, init cmd {:#x}\n",
                        m.dmem_base, m.signature, m.version, m.cmd_in_offset, m.cmd_in_size, m.init_cmd
                    )),
                    None => s.push_str("    DMEMMAPPER interface NOT found\n"),
                }
            }
            Err(e) => s.push_str(&alloc::format!("  FWSEC (VBIOS): {e}\n")),
        }
        match &self.acr_bl {
            Ok(b) => s.push_str(&alloc::format!("  ACR bootloader: code {} bytes at tag {:#x}, data {} bytes (DMEM {:#x})\n", b.code.len(), b.start_tag, b.data.len(), b.dmem_load_off)),
            Err(e) => s.push_str(&alloc::format!("  ACR bootloader: {e}\n")),
        }
        for b in [&self.booter_load, &self.booter_unload] {
            match b {
                Ok(h) => s.push_str(&alloc::format!(
                    "  {}: image {} bytes, code {:#x}+{:#x} (app {:#x}+{:#x}), data {:#x}+{:#x}, {} sig(s) of {} bytes patched at {:#x}, fuse ver {}, engine {:#x}, ucode id {}\n",
                    h.name, h.img.len(), h.os_code_offset, h.os_code_size, h.app_code_offset, h.app_code_size, h.os_data_offset, h.os_data_size, h.sig_count, h.sig_size, h.patch_loc, h.fuse_ver, h.engine_id, h.ucode_id
                )),
                Err(e) => s.push_str(&alloc::format!("  booter: {e}\n")),
            }
        }
        match &self.bootloader {
            Ok(b) => s.push_str(&alloc::format!(
                "  bootloader: image {} bytes, desc v{}, code {:#x}+{:#x}, params {:#x}+{:#x}, manifest {:#x}, monitor code {:#x} data {:#x}, app version {}\n",
                b.img.len(), b.version, b.bootloader_offset, b.bootloader_size, b.param_offset, b.param_size, b.manifest_offset, b.monitor_code_offset, b.monitor_data_offset, b.app_version
            )),
            Err(e) => s.push_str(&alloc::format!("  bootloader: {e}\n")),
        }
        match &self.gsp {
            Ok(g) => s.push_str(&alloc::format!("  GSP-RM: ELF {} bytes, .fwimage {} bytes ({} pages), .fwsignature_tu10x {} bytes, version '{}'\n", g.elf_size, g.image.len(), g.image.len().div_ceil(4096), g.signature.len(), g.version)),
            Err(e) => s.push_str(&alloc::format!("  GSP-RM: {e}\n")),
        }
        if self.fuse_sec2 != [0; 4] || self.fuse_gsp != [0; 4] {
            s.push_str(&alloc::format!("  fuses: SEC2 ucode versions {:x?}, GSP ucode versions {:x?}\n", self.fuse_sec2, self.fuse_gsp));
        }
        s
    }
}
