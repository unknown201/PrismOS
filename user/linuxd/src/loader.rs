//! Load a static Linux x86_64 ELF into a foreign process and build its initial stack
//! (argc/argv/envp/auxv, as the Linux kernel would).

use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::PAGE_SIZE;

use crate::linux::*;
use crate::mm::{self, Mm};

pub struct Loaded {
    pub entry: u64,
    pub rsp: u64,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

pub fn load(m: &mut Mm, elf_bytes: &[u8], argv: &[String], envp: &[String], random: &[u8; 16]) -> Result<Loaded, String> {
    let elf = prism_elf::Elf::parse(elf_bytes).map_err(|e| alloc::format!("not a loadable ELF: {e:?}"))?;
    if elf.pie {
        return Err(String::from("static-pie binaries are not supported yet; link with -static -no-pie"));
    }
    if elf.image_end > mm::MMAP_TOP / 2 {
        return Err(String::from("image too high"));
    }
    let size = elf.image_size();
    m.map_anon(Some(elf.image_start), size, PROT_READ | PROT_WRITE).map_err(|e| alloc::format!("image: errno {e}"))?;
    let image = m.slice(elf.image_start, size).map_err(|e| alloc::format!("image slice: errno {e}"))?;
    let entry = elf.populate(image, elf.image_start).map_err(|e| alloc::format!("populate: {e:?}"))?;
    // Apply segment permissions page run by page run.
    let pages = elf.page_count();
    let mut run_start = 0u64;
    let mut run_perm = elf.page_perms(0);
    for p in 1..=pages {
        let perm = if p < pages { elf.page_perms(p) } else { (false, false, false) };
        if p == pages || perm != run_perm {
            let (r, w, x) = run_perm;
            let mut prot = 0;
            if r {
                prot |= PROT_READ;
            }
            if w {
                prot |= PROT_WRITE;
            }
            if x {
                prot |= PROT_EXEC;
            }
            m.protect(elf.image_start + run_start * PAGE_SIZE, (p - run_start) * PAGE_SIZE, prot)
                .map_err(|e| alloc::format!("protect: errno {e}"))?;
            run_start = p;
            run_perm = perm;
        }
    }
    m.brk_start = elf.image_end;
    m.brk = elf.image_end;

    // Program header table address, for AT_PHDR.
    let phoff = u64_at(elf_bytes, 32);
    let phentsize = u16_at(elf_bytes, 54) as u64;
    let phnum = u16_at(elf_bytes, 56) as u64;
    let phdr = elf
        .segments
        .iter()
        .find(|s| s.offset <= phoff && phoff < s.offset + s.filesz)
        .map(|s| s.vaddr + (phoff - s.offset))
        .ok_or_else(|| String::from("program headers not in a loaded segment"))?;

    // The signal trampoline (signal.rs) and the stack.
    crate::signal::map_trampoline(m).map_err(|e| alloc::format!("trampoline: errno {e}"))?;
    let stack_base = mm::STACK_TOP - mm::STACK_SIZE;
    m.map_anon(Some(stack_base), mm::STACK_SIZE, PROT_READ | PROT_WRITE).map_err(|e| alloc::format!("stack: errno {e}"))?;

    // Strings go at the top, pointers below them.
    let mut sp = mm::STACK_TOP;
    let push_bytes = |m: &Mm, sp: &mut u64, b: &[u8]| -> u64 {
        *sp -= b.len() as u64;
        let _ = m.write_bytes(*sp, b);
        *sp
    };
    let execfn = push_bytes(m, &mut sp, argv.first().map(|s| s.as_bytes()).unwrap_or(b"prog"));
    let _ = push_bytes(m, &mut sp, &[0]);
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
        (AT_PHDR, phdr),
        (AT_PHENT, phentsize),
        (AT_PHNUM, phnum),
        (AT_PAGESZ, PAGE_SIZE),
        (AT_BASE, 0),
        (AT_FLAGS, 0),
        (AT_ENTRY, entry),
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
        m.write_u64(sp + i as u64 * 8, *w).map_err(|e| alloc::format!("stack write: errno {e}"))?;
    }
    Ok(Loaded { entry, rsp: sp })
}
