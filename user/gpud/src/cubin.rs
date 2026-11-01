//! Cubins: the ELF files `nvcc -cubin` produces for one SM architecture (stage G4). What a
//! launch needs is in a few sections, as Mesa's `nv_cubin.c` reads them:
//!
//! - the symbol table names the kernels (global functions) and the `.text.<name>` section
//!   holding each one's SASS;
//! - `.nv.info` carries per-symbol attributes: register count (EIATTR_REGCOUNT) and the
//!   local-memory stack size (EIATTR_MIN_STACK_SIZE);
//! - `.nv.info.<name>` carries the kernel's: where its parameters sit in constant bank 0
//!   (EIATTR_PARAM_CBANK), each parameter's offset and size (EIATTR_KPARAM_INFO), the
//!   call-return stack size (EIATTR_CRS_STACK_SIZE) and the barrier count
//!   (EIATTR_NUM_BARRIERS; older ABIs keep it in the code section's flags);
//! - `.nv.shared.<name>` sizes the static shared memory, `.nv.constant0.<name>` is the
//!   initial image of constant bank 0.

use alloc::string::String;
use alloc::vec::Vec;

use crate::dma::{get32, get64};

const EM_CUDA: u16 = 190;
const SHT_SYMTAB: u32 = 2;
const EIATTR_PARAM_CBANK: u8 = 10;
const EIATTR_MIN_STACK_SIZE: u8 = 18;
const EIATTR_KPARAM_INFO: u8 = 23;
const EIATTR_CRS_STACK_SIZE: u8 = 30;
const EIATTR_REGCOUNT: u8 = 47;
const EIATTR_NUM_BARRIERS: u8 = 76;
const EIFMT_BVAL: u8 = 2;
const EIFMT_HVAL: u8 = 3;
const EIFMT_SVAL: u8 = 4;

#[derive(Clone, Copy, Debug)]
pub struct Param {
    pub ordinal: u16,
    pub offset: u16,
    pub size: u16,
}

pub struct Function {
    pub name: String,
    /// The whole code section; the kernel starts at `func_offset` within it.
    pub code: Vec<u8>,
    pub func_offset: usize,
    pub regs: u32,
    pub slm: u32,
    pub crs: u32,
    pub barriers: u8,
    pub params_offset: u16,
    pub params_size: u16,
    pub params: Vec<Param>,
    pub smem: u32,
    /// Initial constant bank 0 (may be empty).
    pub cb0: Vec<u8>,
}

pub struct Module {
    pub sm: u32,
    pub abi: u8,
    pub functions: Vec<Function>,
}

struct Section {
    name: String,
    stype: u32,
    flags: u64,
    addr: u64,
    off: usize,
    size: usize,
    link: u32,
    info: u32,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn cstr(b: &[u8], o: usize) -> String {
    let s = &b[o.min(b.len())..];
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}

/// Walk an `.nv.info` attribute list: (attribute, format, value or size, data offset).
fn attrs(b: &[u8]) -> Vec<(u8, u8, u16, usize)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 4 <= b.len() {
        let (fmt, attr, v) = (b[p], b[p + 1], u16_at(b, p + 2));
        p += 4;
        out.push((attr, fmt, v, p));
        if fmt == EIFMT_SVAL {
            p += v as usize;
        }
    }
    out
}

pub fn parse(b: &[u8]) -> Result<Module, String> {
    if b.len() < 64 || &b[0..4] != b"\x7fELF" || b[4] != 2 {
        return Err(String::from("not a 64-bit ELF"));
    }
    if u16_at(b, 18) != EM_CUDA {
        return Err(alloc::format!("ELF machine {} is not CUDA", u16_at(b, 18)));
    }
    let abi = b[7];
    let flags = get32(b, 48);
    let sm = if abi >= 0x41 { (flags >> 8) & 0xFF } else { (flags >> 16) & 0xFF };
    let (shoff, shentsize, shnum, shstrndx) = (get64(b, 40) as usize, u16_at(b, 58) as usize, u16_at(b, 60) as usize, u16_at(b, 62) as usize);
    type Shdr = (u32, u32, u64, u64, usize, usize, u32, u32);
    let shdr = |i: usize| -> Result<Shdr, String> {
        let o = shoff + i * shentsize;
        if o + 64 > b.len() {
            return Err(String::from("section header past the file"));
        }
        Ok((get32(b, o), get32(b, o + 4), get64(b, o + 8), get64(b, o + 16), get64(b, o + 24) as usize, get64(b, o + 32) as usize, get32(b, o + 40), get32(b, o + 44)))
    };
    let (_, _, _, _, stroff, _, _, _) = shdr(shstrndx)?;
    let mut sections = Vec::new();
    for i in 0..shnum {
        let (name, stype, flags, addr, off, size, link, info) = shdr(i)?;
        sections.push(Section { name: cstr(b, stroff + name as usize), stype, flags, addr, off, size, link, info });
    }
    let find = |name: &str| sections.iter().find(|s| s.name == name);
    let data = |s: &Section| -> &[u8] {
        if s.stype == 8 { &[] } else { b.get(s.off..s.off + s.size).unwrap_or(&[]) }
    };
    let nvinfo = find(".nv.info").map(data).unwrap_or(&[]);

    let mut functions = Vec::new();
    for symtab in sections.iter().filter(|s| s.stype == SHT_SYMTAB) {
        let strtab = sections.get(symtab.link as usize).map(data).unwrap_or(&[]);
        let syms = data(symtab);
        for (si, sym) in syms.chunks(24).enumerate() {
            if sym.len() < 24 {
                break;
            }
            let (st_name, st_info, st_other, st_shndx) = (get32(sym, 0), sym[4], sym[5], u16_at(sym, 6) as usize);
            let (value, size) = (get64(sym, 8), get64(sym, 16));
            // Global default-visibility functions with code.
            if st_info & 0xF != 2 || st_info >> 4 != 1 || st_other & 3 != 0 || size == 0 || st_shndx == 0 || st_shndx >= sections.len() {
                continue;
            }
            let name = cstr(strtab, st_name as usize);
            if name.is_empty() {
                continue;
            }
            let cs = &sections[st_shndx];
            let code = data(cs).to_vec();
            let func_offset = (value - cs.addr) as usize;
            if func_offset + size as usize > code.len() {
                return Err(alloc::format!("{name}: code past its section"));
            }
            let mut f = Function {
                name: name.clone(),
                code,
                func_offset,
                regs: cs.info >> 24,
                slm: 0,
                crs: 0,
                barriers: if abi < 0x41 { ((cs.flags >> 20) & 0xF) as u8 } else { 0 },
                params_offset: 0,
                params_size: 0,
                params: Vec::new(),
                smem: find(&alloc::format!(".nv.shared.{name}")).map(|s| s.size as u32).unwrap_or(0),
                cb0: find(&alloc::format!(".nv.constant0.{name}")).map(|s| data(s).to_vec()).unwrap_or_default(),
            };
            for (attr, fmt, _, o) in attrs(nvinfo) {
                if fmt == EIFMT_SVAL && nvinfo.len() >= o + 8 && get32(nvinfo, o) as usize == si {
                    match attr {
                        EIATTR_REGCOUNT => f.regs = get32(nvinfo, o + 4),
                        EIATTR_MIN_STACK_SIZE => f.slm = get32(nvinfo, o + 4),
                        _ => {}
                    }
                }
            }
            if let Some(fi) = find(&alloc::format!(".nv.info.{name}")) {
                let fi = data(fi);
                for (attr, fmt, v, o) in attrs(fi) {
                    match (attr, fmt) {
                        (EIATTR_PARAM_CBANK, EIFMT_SVAL) if fi.len() >= o + 8 => {
                            f.params_offset = u16_at(fi, o + 4);
                            f.params_size = u16_at(fi, o + 6);
                        }
                        (EIATTR_KPARAM_INFO, EIFMT_SVAL) if fi.len() >= o + 12 => {
                            let packed = get32(fi, o + 8);
                            f.params.push(Param { ordinal: u16_at(fi, o + 4), offset: u16_at(fi, o + 6), size: ((packed >> 18) & 0x3FFF) as u16 });
                        }
                        (EIATTR_CRS_STACK_SIZE, EIFMT_SVAL) if fi.len() >= o + 4 => f.crs = get32(fi, o),
                        (EIATTR_NUM_BARRIERS, EIFMT_BVAL) => f.barriers = v as u8,
                        (EIATTR_NUM_BARRIERS, EIFMT_HVAL) => f.barriers = v as u8,
                        _ => {}
                    }
                }
            }
            f.params.sort_by_key(|p| p.ordinal);
            functions.push(f);
        }
    }
    if functions.is_empty() {
        return Err(String::from("no kernels in the cubin"));
    }
    Ok(Module { sm, abi, functions })
}

impl Module {
    pub fn find(&self, name: &str) -> Option<&Function> {
        self.functions.iter().find(|f| f.name == name)
    }

    pub fn summary(&self) -> String {
        let mut s = alloc::format!("sm_{} (ABI {:#x}): ", self.sm, self.abi);
        for f in &self.functions {
            s.push_str(&alloc::format!(
                "{}[code {} B, {} regs, {} barrier(s), slm {} crs {} smem {}, params {}+{} B: {}] ",
                f.name,
                f.code.len() - f.func_offset,
                f.regs,
                f.barriers,
                f.slm,
                f.crs,
                f.smem,
                f.params_offset,
                f.params_size,
                f.params.iter().map(|p| alloc::format!("{}@{:#x}", p.size, p.offset)).collect::<Vec<_>>().join(",")
            ));
        }
        s
    }
}
