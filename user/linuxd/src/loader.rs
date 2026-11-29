//! Load a Linux x86_64 ELF and its optional interpreter, then build its initial stack
//! (argc/argv/envp/auxv, as the Linux kernel would).

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::PAGE_SIZE;
use prism_elf::linux::Image;

use alloc::sync::Arc;

use crate::linux::*;
use crate::mm::{self, Mm, SharedFrame};

pub struct Loaded {
    pub entry: u64,
    pub rsp: u64,
}

const PIE_BIAS: u64 = 0x4000_0000;
// The ELF interpreter sits at 256 GiB in the 1 TiB process slot, clear of the PIE base
// and of the stack and mmap area at the top.
const INTERP_BIAS: u64 = 0x0040_0000_0000;

impl Prepared<'_> {
    /// Frames an exec of this image takes at once (pages): an image without a shared
    /// backing (a root file system's) is copied whole into fresh memory, as is the
    /// interpreter; a backed one maps its file pages shared and takes its bss lazily.
    /// execve checks the pool for these before it lets go of the old address space.
    pub fn frames_needed(&self, backed: bool) -> u64 {
        let span = |i: &Image<'_>| {
            let lo = i.segments.iter().map(|s| s.vaddr).min().unwrap_or(0) & !0xfff;
            i.end.saturating_sub(lo).div_ceil(4096)
        };
        (if backed { 0 } else { span(&self.image) }) + self.interpreter.as_ref().map_or(0, span)
    }
}

/// Validate both images before execve discards the old address space.
pub struct Prepared<'a> {
    image: Image<'a>,
    interpreter: Option<Image<'a>>,
    bias: u64,
}

impl<'a> Prepared<'a> {
    pub fn new(bytes: &'a [u8], interpreter: Option<&'a [u8]>) -> Result<Self, String> {
        let image = Image::parse(bytes).map_err(|e| alloc::format!("not a loadable ELF: {e:?}"))?;
        // A static-pie image (ET_DYN with no interpreter: Rust's and Go's static musl
        // builds, `-static-pie`) is placed at the PIE base like any other and entered at
        // its own entry with AT_BASE 0: its start code finds where it was loaded from
        // _DYNAMIC and applies its own relocations, as the ELF interpreter does for itself.
        let bias = if image.pie { PIE_BIAS } else { 0 };
        image
            .end
            .checked_add(bias)
            .filter(|&v| v < INTERP_BIAS)
            .ok_or("image too high")?;
        let interpreter = match (image.interpreter, interpreter) {
            (Some(path), Some(bytes)) => {
                let i =
                    Image::parse(bytes).map_err(|e| alloc::format!("interpreter {path}: {e:?}"))?;
                if !i.pie
                    || i.interpreter.is_some()
                    || i.end
                        .checked_add(INTERP_BIAS)
                        .is_none_or(|end| end >= mm::MMAP_TOP / 2)
                {
                    return Err(String::from("unsupported ELF interpreter"));
                }
                Some(i)
            }
            (Some(path), None) => return Err(alloc::format!("missing ELF interpreter {path}")),
            (None, Some(_)) => return Err(String::from("unexpected ELF interpreter")),
            (None, None) => None,
        };
        Ok(Self {
            image,
            interpreter,
            bias,
        })
    }
}

fn map_image(m: &mut Mm, elf: &Image<'_>, bias: u64, backing: Option<&SharedFrame>) -> Result<u64, String> {
    let base = elf.start + bias;
    let size = elf.size();
    match backing {
        // The file's page cache, copy-on-write, for the file-backed part of every
        // segment; bss and the gaps between segments are anonymous and populated on
        // touch. An 80 MB ffmpeg image is neither copied nor zeroed per exec this way.
        Some(backing) => {
            m.map_lazy(Some(base), size, PROT_READ | PROT_WRITE)
                .map_err(|e| alloc::format!("image: errno {e}"))?;
            let mut segments: Vec<&prism_elf::Segment> = elf.segments.iter().collect();
            segments.sort_by_key(|s| s.vaddr);
            let mut covered = base;
            for s in segments {
                if s.filesz == 0 {
                    continue;
                }
                let (mut start, mut offset) = (mm::page_down(s.vaddr + bias), mm::page_down(s.offset));
                if (s.vaddr + bias) % PAGE_SIZE != s.offset % PAGE_SIZE {
                    return Err(String::from("segment offset and address disagree modulo the page"));
                }
                // The page shared with the previous segment is mapped already (same file page).
                if start < covered {
                    offset += covered - start;
                    start = covered;
                }
                let file_end = s.vaddr + bias + s.filesz;
                let end = mm::page_up(file_end);
                if start < end {
                    if offset + (end - start) > backing.len {
                        return Err(String::from("segment beyond the file"));
                    }
                    m.unmap(start, end - start);
                    m.map_private_file(start, backing, offset, end - start, PROT_READ | PROT_WRITE)
                        .map_err(|e| alloc::format!("image segment: errno {e}"))?;
                }
                // What the last file page holds beyond filesz must read as zero (bss).
                if file_end < end && file_end < s.vaddr + bias + s.memsz {
                    m.output_slice(file_end, end - file_end)
                        .map_err(|e| alloc::format!("bss tail: errno {e}"))?
                        .fill(0);
                }
                covered = end.max(covered);
            }
        }
        None => {
            m.map_anon(Some(base), size, PROT_READ | PROT_WRITE)
                .map_err(|e| alloc::format!("image: errno {e}"))?;
            let image = m
                .output_slice(base, size)
                .map_err(|e| alloc::format!("image slice: errno {e}"))?;
            elf.populate(image)
                .map_err(|e| alloc::format!("populate: {e:?}"))?;
        }
    }
    let pages = size / PAGE_SIZE;
    let mut run_start = 0;
    let mut run_perm = elf.page_perms(0);
    for p in 1..=pages {
        let perm = if p < pages {
            elf.page_perms(p)
        } else {
            (false, false, false)
        };
        if p == pages || perm != run_perm {
            let (r, w, x) = run_perm;
            let prot = (if r { PROT_READ } else { 0 })
                | (if w { PROT_WRITE } else { 0 })
                | (if x { PROT_EXEC } else { 0 });
            m.protect(
                base + run_start * PAGE_SIZE,
                (p - run_start) * PAGE_SIZE,
                prot,
            )
            .map_err(|e| alloc::format!("protect: errno {e}"))?;
            run_start = p;
            run_perm = perm;
        }
    }
    Ok(elf.entry + bias)
}

pub fn load(
    m: &mut Mm,
    prepared: &Prepared<'_>,
    backing: Option<&Arc<SharedFrame>>,
    argv: &[String],
    envp: &[String],
    random: &[u8; 16],
) -> Result<Loaded, String> {
    let elf = &prepared.image;
    let app_entry = map_image(m, elf, prepared.bias, backing.map(|b| b.as_ref()))?;
    let entry = if let Some(i) = &prepared.interpreter {
        map_image(m, i, INTERP_BIAS, None)?
    } else {
        app_entry
    };
    m.brk_start = elf.end + prepared.bias;
    m.brk = m.brk_start;

    // The signal trampoline (signal.rs) and the stack.
    crate::signal::map_trampoline(m).map_err(|e| alloc::format!("trampoline: errno {e}"))?;
    let stack_base = mm::STACK_TOP - mm::STACK_SIZE;
    m.map_lazy(Some(stack_base), mm::STACK_SIZE, PROT_READ | PROT_WRITE | PROT_GROWSDOWN)
        .map_err(|e| alloc::format!("stack: errno {e}"))?;

    // Strings go at the top, pointers below them.
    let mut sp = mm::STACK_TOP;
    let push_bytes = |m: &mut Mm, sp: &mut u64, b: &[u8]| -> u64 {
        *sp -= b.len() as u64;
        let _ = m.write_bytes(*sp, b);
        *sp
    };
    let _ = push_bytes(m, &mut sp, &[0]);
    let execfn = push_bytes(
        m,
        &mut sp,
        argv.first().map(|s| s.as_bytes()).unwrap_or(b"prog"),
    );
    let mut env_ptrs = Vec::new();
    for e in envp.iter().rev() {
        let _ = push_bytes(m, &mut sp, &[0]);
        env_ptrs.push(push_bytes(m, &mut sp, e.as_bytes()));
    }
    env_ptrs.reverse();
    let mut arg_ptrs = Vec::new();
    for a in argv.iter().rev() {
        let _ = push_bytes(m, &mut sp, &[0]);
        arg_ptrs.push(push_bytes(m, &mut sp, a.as_bytes()));
    }
    arg_ptrs.reverse();
    sp &= !0xF;
    let random_at = push_bytes(m, &mut sp, random);

    let auxv: [(u64, u64); 15] = [
        (AT_PHDR, elf.phdr + prepared.bias),
        (AT_PHENT, elf.phentsize),
        (AT_PHNUM, elf.phnum),
        (AT_PAGESZ, PAGE_SIZE),
        (
            AT_BASE,
            if prepared.interpreter.is_some() {
                INTERP_BIAS
            } else {
                0
            },
        ),
        (AT_FLAGS, 0),
        (AT_ENTRY, app_entry),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_SECURE, 0),
        (AT_RANDOM, random_at),
        (AT_HWCAP, 0x0f8b_fbff),
        (AT_CLKTCK, 100),
    ];
    let mut words: Vec<u64> = Vec::new();
    words.push(argv.len() as u64);
    words.extend(arg_ptrs.iter().copied());
    words.push(0);
    words.extend(env_ptrs.iter().copied());
    words.push(0);
    for (k, v) in auxv {
        words.push(k);
        words.push(v);
    }
    words.push(AT_EXECFN);
    words.push(execfn);
    words.push(AT_NULL);
    words.push(0);
    // rsp must be 16-byte aligned at entry with argc at rsp.
    sp -= (words.len() as u64) * 8;
    sp &= !0xF;
    for (i, w) in words.iter().enumerate() {
        m.write_u64(sp + i as u64 * 8, *w)
            .map_err(|e| alloc::format!("stack write: errno {e}"))?;
    }
    Ok(Loaded { entry, rsp: sp })
}
