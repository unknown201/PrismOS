//! Spawn a program from the ramdisk into a fresh process (moved here from `init`).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use spin::Mutex;

use prism_abi::{
    CapSlot, FramebufferInfo, INIT_STACK_SIZE, INIT_STACK_TOP, PAGE_SIZE, PROGRAM_INFO_ADDR,
    PROGRAM_INFO_MAGIC, ProcFlags, ProgramInfo, Rights, slots,
};
use prism_rt::{cap, mem, thread};

pub struct Grant(pub CapSlot, pub CapSlot, pub Rights);

pub struct SpawnSpec<'a> {
    pub binary: &'a str,
    pub args: &'a str,
    pub node: &'a str,
    pub framebuffer: FramebufferInfo,
    pub grants: &'a [Grant],
    /// Priority of the first thread (latency class).
    pub priority: u64,
    /// The budget its image, stack and IPC page are charged to (its owner's).
    pub pool: CapSlot,
    /// The most capability slots it may hold (0: the kernel's default; a linuxd instance
    /// gets `prism_abi::CAP_SLOTS_MAX`).
    pub cap_slots: u64,
    /// May read the kernel's diagnostics and log raw lines (ProcFlags::DIAGNOSTICS): the
    /// system's and the console's programs.
    pub diagnostics: bool,
    /// May create processes (ProcFlags::SPAWN): linuxd instances, and the system's and the
    /// console's programs.
    pub spawn: bool,
    /// May make memory executable in itself (ProcFlags::JIT): `jit = true` in its manifest.
    pub jit: bool,
    /// `jit = "write-execute"`: ProcFlags::JIT_WX.
    pub jit_wx: bool,
    /// The shared C library, for a dynamically linked program: loaded at
    /// `prism_abi::LIBC_BASE`, and the program starts at its entry point.
    pub interp: Option<&'a [u8]>,
}

/// Load an image into `process` at `load_base`: its relative relocations applied, each
/// page with the rights its segment asks for, never writable and executable at once.
/// Returns the entry point.
fn load_image(process: CapSlot, pool: CapSlot, elf: &prism_elf::Elf, load_base: u64, name: &str) -> Result<u64, String> {
    if elf.writable_code() {
        return Err(alloc::format!("{name}: a segment is writable and executable"));
    }
    let pages = elf.page_count();
    let (image, image_va) = mem::alloc_mapped_from(pool, pages).map_err(|e| alloc::format!("image frames: {e:?} (memory budget)"))?;
    // SAFETY: `pages` writable pages were just mapped at image_va.
    let image_bytes = unsafe { core::slice::from_raw_parts_mut(image_va as *mut u8, (pages * PAGE_SIZE) as usize) };
    let entry = elf.populate(image_bytes, load_base).map_err(|e| alloc::format!("relocate: {e:?}"));
    let _ = mem::unmap_from(0, image_va, pages);
    let entry = entry?;
    for page in 0..pages {
        let (r, w, x) = elf.page_perms(page);
        let mut rights = Rights::empty();
        if r {
            rights |= Rights::READ;
        }
        if w {
            rights |= Rights::WRITE;
        }
        if x {
            rights |= Rights::EXEC;
        }
        if rights.is_empty() {
            continue;
        }
        mem::map_into(process, image, load_base + page * PAGE_SIZE, rights, page, 1).map_err(|e| alloc::format!("map {name}: {e:?}"))?;
    }
    let _ = cap::delete(image);
    Ok(entry)
}

/// Map a fresh read-only ProgramInfo page into `process`.
pub fn write_program_info(process: CapSlot, framebuffer: FramebufferInfo, args: &str, node: &str) -> Result<(), String> {
    let (info_frame, info_va) = mem::alloc_mapped(1).map_err(|e| alloc::format!("info page: {e:?}"))?;
    let mut pi = ProgramInfo {
        magic: PROGRAM_INFO_MAGIC,
        framebuffer,
        ramdisk_len: 0,
        ramdisk_frames: 0,
        memory_pool_frames: 0,
        args_len: 0,
        args: [0; prism_abi::ARGS_MAX],
        node_len: 0,
        node: [0; 32],
    };
    let a = args.as_bytes();
    let n = a.len().min(prism_abi::ARGS_MAX);
    pi.args[..n].copy_from_slice(&a[..n]);
    pi.args_len = n as u32;
    let nb = node.as_bytes();
    let n = nb.len().min(32);
    pi.node[..n].copy_from_slice(&nb[..n]);
    pi.node_len = n as u32;
    // SAFETY: fresh writable page large enough for ProgramInfo.
    unsafe { (info_va as *mut ProgramInfo).write(pi) };
    let _ = mem::unmap_from(0, info_va, 1);
    mem::map_into(process, info_frame, PROGRAM_INFO_ADDR, Rights::READ, 0, 1).map_err(|e| alloc::format!("map info: {e:?}"))?;
    let _ = cap::delete(info_frame);
    Ok(())
}

/// Returns our capability to the new process, or an error message.
/// A program's image, laid out and relocated as every process of it starts with (a
/// position-independent program is always loaded at the same address, so one image
/// serves them all).
pub struct Image {
    frame: CapSlot,
    /// Where procd has it mapped.
    va: u64,
    pages: u64,
    load_base: u64,
    entry: u64,
    /// It names an interpreter (it is dynamically linked).
    pub interp: bool,
    /// Each page's rights (`Rights` bits).
    perms: Vec<u32>,
    /// Kept by procd for further processes (`kept` below): a process maps the pages it
    /// cannot write from here and gets copies of the others.
    shared: bool,
}

impl Image {
    /// From the program file. `share`: charged to procd and fit to keep, if it is large
    /// enough to be worth it; otherwise charged to `pool` and its process's alone.
    pub fn build(elf_bytes: &[u8], name: &str, pool: CapSlot, share: bool) -> Result<Image, String> {
        let elf = prism_elf::Elf::parse(elf_bytes).map_err(|e| alloc::format!("{name}: {e:?}"))?;
        let pages = elf.page_count();
        let shared = share && elf.pie && pages >= KEEP_FROM_PAGES;
        let (frame, va) = mem::alloc_mapped_from(if shared { slots::MEMORY_POOL } else { pool }, pages).map_err(|e| alloc::format!("image frames: {e:?} (memory budget)"))?;
        // SAFETY: `pages` writable pages were just mapped at va.
        let bytes = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, (pages * PAGE_SIZE) as usize) };
        let load_base = if elf.pie { prism_abi::PROGRAM_BASE } else { elf.image_start };
        let mut image = Image { frame, va, pages, load_base, entry: 0, interp: elf.interp, perms: Vec::new(), shared };
        image.entry = elf.populate(bytes, load_base).map_err(|e| alloc::format!("relocate: {e:?}"))?;
        image.perms = (0..pages)
            .map(|page| {
                let (r, w, x) = elf.page_perms(page);
                (if r { Rights::READ } else { Rights::empty() } | if w { Rights::WRITE } else { Rights::empty() } | if x { Rights::EXEC } else { Rights::empty() }).bits()
            })
            .collect();
        Ok(image)
    }

    /// Into `process`, runs of pages with the same rights at a time.
    fn map(&self, process: CapSlot, pool: CapSlot) -> Result<(), String> {
        let mut page = 0;
        while page < self.pages {
            let bits = self.perms[page as usize];
            let mut count = 1;
            while page + count < self.pages && self.perms[(page + count) as usize] == bits {
                count += 1;
            }
            let rights = Rights::from_bits_truncate(bits);
            let at = self.load_base + page * PAGE_SIZE;
            if self.shared && rights.contains(Rights::WRITE) {
                // Its own copy of what it may write, charged to it.
                let (own, own_va) = mem::alloc_mapped_from(pool, count).map_err(|e| alloc::format!("image frames: {e:?} (memory budget)"))?;
                // SAFETY: `count` pages of the image at va + page, mapped for as long as
                // `self` lives, and `count` fresh writable pages at own_va.
                unsafe { core::ptr::copy_nonoverlapping((self.va + page * PAGE_SIZE) as *const u8, own_va as *mut u8, (count * PAGE_SIZE) as usize) };
                let _ = mem::unmap_from(0, own_va, count);
                let mapped = mem::map_into(process, own, at, rights, 0, count);
                let _ = cap::delete(own);
                mapped.map_err(|e| alloc::format!("map image: {e:?}"))?;
            } else {
                // (The kernel's `protect` only ever takes rights away, and the process
                // holds no capability to these frames: a page mapped here without WRITE
                // cannot be written by it, so the pages are safe to share.)
                mem::map_into(process, self.frame, at, rights, page, count).map_err(|e| alloc::format!("map image: {e:?}"))?;
            }
            page += count;
        }
        Ok(())
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        // The processes' mappings keep the frames they use; this capability would keep
        // them past their end (and a slot of procd's table for ever).
        let _ = mem::unmap_from(0, self.va, self.pages);
        let _ = cap::delete(self.frame);
    }
}

/// Images smaller than this (1 MiB) are not kept: loading one is quick.
const KEEP_FROM_PAGES: u64 = 256;
/// How many images are kept, the most recently used ones.
const KEPT_IMAGES: usize = 3;

struct Kept {
    name: String,
    /// The installed file it was made from: its node and content digest.
    source: (u64, [u8; 32]),
    image: Arc<Image>,
    used: u64,
}

static KEPT: Mutex<Vec<Kept>> = Mutex::new(Vec::new());

/// The kept image of the installed program `name`, if it was made from the file that is
/// installed now (`source`: its node and digest).
pub fn kept(name: &str, source: (u64, [u8; 32])) -> Option<Arc<Image>> {
    let mut kept = KEPT.lock();
    let k = kept.iter_mut().find(|k| k.name == name && k.source == source)?;
    k.used = prism_rt::sys::uptime_us();
    Some(k.image.clone())
}

/// Keep `image` for further processes of `name` (a shared image only), in place of an
/// older one of that name or of the one used longest ago.
pub fn keep(name: &str, source: (u64, [u8; 32]), image: &Arc<Image>) {
    if !image.shared {
        return;
    }
    let mut kept = KEPT.lock();
    kept.retain(|k| k.name != name);
    if kept.len() >= KEPT_IMAGES
        && let Some(oldest) = (0..kept.len()).min_by_key(|&i| kept[i].used)
    {
        kept.swap_remove(oldest);
    }
    kept.push(Kept { name: String::from(name), source, image: image.clone(), used: prism_rt::sys::uptime_us() });
}

pub fn spawn(elf_bytes: &[u8], spec: &SpawnSpec) -> Result<CapSlot, String> {
    spawn_image(&Image::build(elf_bytes, spec.binary, spec.pool, false)?, spec)
}

/// A new process of `image`.
pub fn spawn_image(image: &Image, spec: &SpawnSpec) -> Result<CapSlot, String> {
    // One capability per slot: two services that share a slot (pkgd and share at ARG4; gpu,
    // gpu-buffer, gpu-detect and the internal network at ARG7) cannot both be given, and
    // which one a program got must never depend on the order.
    for (i, Grant(_, dst, _)) in spec.grants.iter().enumerate() {
        if spec.grants[..i].iter().any(|Grant(_, d, _)| d == dst) {
            return Err(alloc::format!("two of its services are given in the same slot ({dst}): it may list one of them"));
        }
    }
    let mut flags = if spec.diagnostics { ProcFlags::DIAGNOSTICS } else { ProcFlags::empty() };
    if spec.spawn {
        flags |= ProcFlags::SPAWN;
    }
    if spec.jit {
        flags |= ProcFlags::JIT;
    }
    if spec.jit && spec.jit_wx {
        flags |= ProcFlags::JIT_WX;
    }
    // Its kernel memory is its own budget's (D4), not procd's.
    let process = thread::process_create_charged(flags, spec.cap_slots, spec.pool).map_err(|e| alloc::format!("process: {e:?}"))?;
    let _ = thread::process_set_name(process, spec.binary);
    image.map(process, spec.pool)?;
    let entry_point = image.entry;
    // A dynamically linked program starts in the shared C library, which links it.
    let entry_point = match spec.interp {
        Some(bytes) if image.interp => {
            let libc = prism_elf::Elf::parse_shared(bytes).map_err(|e| alloc::format!("{}: {e:?}", prism_abi::LIBC_NAME))?;
            if !libc.pie {
                return Err(alloc::format!("{} is not a shared object", prism_abi::LIBC_NAME));
            }
            load_image(process, spec.pool, &libc, prism_abi::LIBC_BASE, prism_abi::LIBC_NAME)?
        }
        _ if image.interp => return Err(alloc::format!("{}: dynamically linked, and no shared C library was given", spec.binary)),
        _ => entry_point,
    };

    let stack_pages = INIT_STACK_SIZE / PAGE_SIZE;
    let stack = mem::alloc_frames_from(spec.pool, stack_pages, 1).map_err(|e| alloc::format!("stack: {e:?} (memory budget)"))?;
    mem::map_into(process, stack, INIT_STACK_TOP - INIT_STACK_SIZE, Rights::RW, 0, stack_pages)
        .map_err(|e| alloc::format!("map stack: {e:?}"))?;
    let _ = cap::delete(stack);

    write_program_info(process, spec.framebuffer, spec.args, spec.node)?;

    cap::copy(process, process, slots::SELF_PROCESS, Rights::ALL).map_err(|e| alloc::format!("self cap: {e:?}"))?;
    for Grant(src, dst, rights) in spec.grants {
        cap::copy(process, *src, *dst, *rights).map_err(|e| alloc::format!("grant {src}->{dst}: {e:?}"))?;
    }

    let ipc_frame = mem::alloc_frames_from(spec.pool, 1, 1).map_err(|e| alloc::format!("ipc frame: {e:?}"))?;
    let t = thread::create(process, entry_point, INIT_STACK_TOP - 8, 0, ipc_frame)
        .map_err(|e| alloc::format!("thread: {e:?}"))?;
    let _ = thread::set_priority(t, spec.priority.min(11)); // realtime is reserved for init
    thread::start(t).map_err(|e| alloc::format!("start: {e:?}"))?;
    let _ = cap::delete(t);
    // The kernel holds the thread's IPC page itself.
    let _ = cap::delete(ipc_frame);
    Ok(process)
}
