//! Spawn a program from the ramdisk into a fresh process (moved here from `init`).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use spin::Mutex;

use prism_abi::{
    CapSlot, FramebufferInfo, INIT_STACK_SIZE, INIT_STACK_TOP, PAGE_SIZE, PROGRAM_INFO_ADDR,
    PROGRAM_INFO_MAGIC, ProcFlags, ProgramInfo, Rights, slots,
};
use core::sync::atomic::{AtomicU64, Ordering};
use prism_rt::{cap, dprintln, ipc, mem, thread};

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
    /// A forked child (`link::FORK`): its parent's memory, and where its thread starts.
    pub fork: Option<&'a crate::links::Fork>,
    /// Called with the process when it is whole and before its first thread runs: what
    /// must be known about it before its first request (the store learns whose it is).
    pub before_start: Option<&'a dyn Fn(CapSlot)>,
}

/// The memory a forking process copied for its child (`link::FORK`): the table of what
/// lies where. Everything in it is the parent's word: it is checked before it is used,
/// and what it can do is put the parent's own bytes, never executable, into a process
/// of the parent's own principal.
struct Snapshot {
    cap: CapSlot,
    /// (address, the object's page, pages).
    entries: Vec<(u64, u64, u64)>,
}

impl Snapshot {
    /// `table`: the snapshot's table in a frame (review 4, H4). A frame's memory is there
    /// from its making. The snapshot itself is memory that comes as it is touched and
    /// that its maker can give back at any moment: a read of it could find none and end
    /// the reading thread with procd's tables held, so procd reads none of it.
    fn read(cap: CapSlot, table: CapSlot) -> Result<Snapshot, String> {
        let bad = || String::from("fork: the snapshot's table is not one");
        let held = match (cap::identify(table), mem::frame_info(table)) {
            (Ok((prism_abi::ObjectKind::Frame, _)), Ok((_, n))) if n >= 1 && n <= prism_abi::link::FORK_TABLE_PAGES => n,
            _ => return Err(String::from("fork: the snapshot's table is not in a frame")),
        };
        let words = |pages: u64| -> Result<Vec<u64>, String> {
            if pages > held {
                return Err(bad());
            }
            let at = mem::map_anywhere(table, Rights::READ, 0, pages).map_err(|e| alloc::format!("fork: the snapshot's table cannot be read: {e:?}"))?;
            // SAFETY: `pages` pages of a frame just mapped readable.
            let v = unsafe { core::slice::from_raw_parts(at as *const u64, (pages * PAGE_SIZE / 8) as usize) }.to_vec();
            let _ = mem::unmap_from(0, at, pages);
            Ok(v)
        };
        let head = words(1)?;
        let n = head[1];
        let pages = ((2 + 3 * n.min(1 << 20)) * 8).div_ceil(PAGE_SIZE);
        if head[0] != prism_abi::link::FORK_MAGIC || pages > prism_abi::link::FORK_TABLE_PAGES {
            return Err(bad());
        }
        let all = if pages > 1 { words(pages)? } else { head };
        let mut entries = Vec::with_capacity(n as usize);
        for e in all[2..2 + 3 * n as usize].chunks_exact(3) {
            let (at, first, count) = (e[0], e[1], e[2]);
            // In the user half below the first stack's top, whole pages, no wrap.
            let end = count.checked_mul(PAGE_SIZE).and_then(|len| at.checked_add(len)).ok_or_else(bad)?;
            if at % PAGE_SIZE != 0 || at < 0x1_0000 || count == 0 || end > INIT_STACK_TOP || first < pages || first.checked_add(count).is_none() {
                return Err(bad());
            }
            entries.push((at, first, count));
        }
        Ok(Snapshot { cap, entries })
    }

    /// The object's page that holds `at`, and how many of `count` pages from there the
    /// same entry holds.
    fn find(&self, at: u64, count: u64) -> Option<(u64, u64)> {
        self.entries.iter().find(|(a, _, c)| *a <= at && at < a + c * PAGE_SIZE).map(|(a, first, c)| {
            let skip = (at - a) / PAGE_SIZE;
            (first + skip, (c - skip).min(count))
        })
    }
}

/// Load an image into `process` at `load_base`: its relative relocations applied, each
/// page with the rights its segment asks for, never writable and executable at once.
/// Returns the entry point.
/// `snap`: a forked child's writable pages are its parent's, from the snapshot (the
/// fresh copies of those pages made here are not mapped, and go with the frame).
fn load_image(process: CapSlot, pool: CapSlot, elf: &prism_elf::Elf, load_base: u64, name: &str, snap: Option<&Snapshot>) -> Result<u64, String> {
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
        let at = load_base + page * PAGE_SIZE;
        let mapped = match snap {
            Some(snap) if w => match snap.find(at, 1) {
                Some((first, _)) => mem::map_into(process, snap.cap, at, Rights::RW, first, 1).map_err(|e| alloc::format!("fork: map the data of {name}: {e:?}")),
                None => Err(alloc::format!("fork: the snapshot lacks the writable page of {name} at {at:#x}")),
            },
            _ => mem::map_into(process, image, at, rights, page, 1).map_err(|e| alloc::format!("map {name}: {e:?}")),
        };
        if let Err(e) = mapped {
            let _ = cap::delete(image);
            return Err(e);
        }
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
    /// The pages `frame` holds: all of them, or for a shared image the first ones, which
    /// hold what came from the file. The rest (`.bss`) is zero in every process and is
    /// never kept: each process gets fresh pages of its own for it.
    held: u64,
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
    /// From the program file. `share`: it may be a shared image, charged to procd and
    /// fit to keep, beside the shared images now in use (`share`'s list); it is one if it
    /// is large enough to be worth it, no larger than `KEEP_MAX_PAGES`, there is room for
    /// it under `kept_limit` and the node's memory is not low. Otherwise it is charged to
    /// `pool` and its process's alone.
    pub fn build(elf_bytes: &[u8], name: &str, pool: CapSlot, share: Option<&[Arc<Image>]>) -> Result<Image, String> {
        let elf = prism_elf::Elf::parse(elf_bytes).map_err(|e| alloc::format!("{name}: {e:?}"))?;
        let pages = elf.page_count();
        let file_pages = elf.file_pages().min(pages);
        let shared = elf.pie && pages >= KEEP_FROM_PAGES && file_pages <= KEEP_MAX_PAGES && !low() && share.is_some_and(|in_use| make_room(file_pages, in_use));
        let held = if shared { file_pages } else { pages };
        let (frame, va) = mem::alloc_mapped_from(if shared { slots::MEMORY_POOL } else { pool }, held).map_err(|e| {
            // (`make_room` counted the pages; no image came of it.)
            if shared {
                SHARED_PAGES.fetch_sub(held, Ordering::Relaxed);
            }
            alloc::format!("image frames: {e:?} (memory budget)")
        })?;
        // SAFETY: `held` writable pages were just mapped at va.
        let bytes = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, (held * PAGE_SIZE) as usize) };
        let load_base = if elf.pie { prism_abi::PROGRAM_BASE } else { elf.image_start };
        let mut image = Image { frame, va, pages, held, load_base, entry: 0, interp: elf.interp, perms: Vec::new(), shared };
        image.entry = if shared { elf.populate_file(bytes, load_base) } else { elf.populate(bytes, load_base) }.map_err(|e| alloc::format!("relocate: {e:?}"))?;
        image.perms = (0..pages)
            .map(|page| {
                let (r, w, x) = elf.page_perms(page);
                (if r { Rights::READ } else { Rights::empty() } | if w { Rights::WRITE } else { Rights::empty() } | if x { Rights::EXEC } else { Rights::empty() }).bits()
            })
            .collect();
        Ok(image)
    }

    /// A shared image (one procd may keep, and that a process holds while it runs).
    pub fn shared(&self) -> bool {
        self.shared
    }

    /// Into `process`, runs of pages with the same rights at a time.
    /// `snap`: for a forked child, whose writable pages are its parent's as the snapshot
    /// holds them; what a process may not write is this image's, as for any process.
    fn map(&self, process: CapSlot, pool: CapSlot, snap: Option<&Snapshot>) -> Result<(), String> {
        let mut page = 0;
        while page < self.pages {
            let bits = self.perms[page as usize];
            let in_frame = page < self.held;
            let mut count = 1;
            while page + count < self.pages && self.perms[(page + count) as usize] == bits && (page + count < self.held) == in_frame {
                count += 1;
            }
            let rights = Rights::from_bits_truncate(bits);
            let at = self.load_base + page * PAGE_SIZE;
            if !in_frame && rights.is_empty() {
                // (Past the kept pages and in no segment: nothing to map.)
            } else if let Some(snap) = snap
                && rights.contains(Rights::WRITE)
            {
                // (A run of the image's pages may lie in several of the snapshot's ranges.)
                let mut done = 0;
                while done < count {
                    let here = at + done * PAGE_SIZE;
                    let (first, n) = snap.find(here, count - done).ok_or_else(|| alloc::format!("fork: the snapshot lacks the image's writable page at {here:#x}"))?;
                    mem::map_into(process, snap.cap, here, Rights::RW, first, n).map_err(|e| alloc::format!("fork: map the image's data: {e:?}"))?;
                    done += n;
                }
            } else if self.shared && (rights.contains(Rights::WRITE) || !in_frame) {
                // Its own pages, charged to it: a copy of what it may write, and fresh
                // zeroed pages for what the image does not hold (`.bss`).
                let (own, own_va) = mem::alloc_mapped_from(pool, count).map_err(|e| alloc::format!("image frames: {e:?} (memory budget)"))?;
                if in_frame {
                    // SAFETY: `count` pages of the image at va + page, mapped for as long
                    // as `self` lives, and `count` fresh writable pages at own_va.
                    unsafe { core::ptr::copy_nonoverlapping((self.va + page * PAGE_SIZE) as *const u8, own_va as *mut u8, (count * PAGE_SIZE) as usize) };
                }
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
        let _ = mem::unmap_from(0, self.va, self.held);
        let _ = cap::delete(self.frame);
        if self.shared {
            SHARED_PAGES.fetch_sub(self.held, Ordering::Relaxed);
        }
    }
}

/// Images smaller than this (1 MiB) are not kept: loading one is quick.
const KEEP_FROM_PAGES: u64 = 256;
/// Nor is one whose kept pages are more than this (128 MiB): it would be most of what
/// may be kept at all.
const KEEP_MAX_PAGES: u64 = 128 * 256;
/// How many images are kept, the most recently used ones.
const KEPT_IMAGES: usize = 3;
/// What shared images may hold together (`kept_limit`): 192 MiB, or a sixteenth of the
/// node's memory where that is less. It counts the kept images and the ones no longer
/// kept that a running process still has mapped (their pages stay until it ends).
const KEPT_TOTAL_PAGES: u64 = 192 * 256;

fn kept_limit() -> u64 {
    KEPT_TOTAL_PAGES.min(LOW_FRAMES.load(Ordering::Relaxed) / 2)
}

/// The pages of every shared image there is: kept, mapped by a running process, or being
/// built. `make_room` adds an image's pages before it is built, with `KEPT` locked, and
/// the image's end takes them off (`Drop`), so two programs starting at once cannot both
/// be given the last of the room.
static SHARED_PAGES: AtomicU64 = AtomicU64::new(0);

/// Room for a shared image of `pages` more, letting kept images no process uses go,
/// longest unused first (one in use would free nothing). True: the pages are counted
/// from now on, and the caller builds the image (or takes them off again). False: there
/// is no room.
fn make_room(pages: u64, in_use: &[Arc<Image>]) -> bool {
    let mut kept = KEPT.lock();
    loop {
        if SHARED_PAGES.load(Ordering::Relaxed) + pages <= kept_limit() {
            SHARED_PAGES.fetch_add(pages, Ordering::Relaxed);
            return true;
        }
        let Some(at) = (0..kept.len()).filter(|&i| !in_use.iter().any(|u| Arc::ptr_eq(u, &kept[i].image))).min_by_key(|&i| kept[i].used) else { return false };
        kept.swap_remove(at);
    }
}

/// (Kept images, pages of all shared images alive): for the console and the tests.
pub fn shared_state() -> (usize, u64) {
    (KEPT.lock().len(), SHARED_PAGES.load(Ordering::Relaxed))
}

struct Kept {
    name: String,
    /// The installed file it was made from: its node and content digest.
    source: (u64, [u8; 32]),
    image: Arc<Image>,
    used: u64,
}

static KEPT: Mutex<Vec<Kept>> = Mutex::new(Vec::new());

/// Kept images are memory the node could use for something else, so they are held only
/// while it has plenty: with less than an eighth of its memory free (`LOW_FRAMES`) every
/// kept image is let go and none is made. A process running from one keeps the pages it
/// has mapped until it ends; the next start reads the file again, into pages of the new
/// process's own budget, as before images were kept. procd looks at each program start
/// and every two seconds while it keeps any (`keeper_thread`): the kernel does not tell
/// anyone that memory is short.
static LOW_FRAMES: AtomicU64 = AtomicU64::new(0);
static KEEPER_NTF: AtomicU64 = AtomicU64::new(0);
const KEEPER_MS: u64 = 2000;

fn low() -> bool {
    mem::pool_remaining().is_ok_and(|free| free < LOW_FRAMES.load(Ordering::Relaxed))
}

/// `node_frames`: the node's memory, as procd found it at its start.
pub fn init(node_frames: u64) {
    LOW_FRAMES.store(node_frames / 8, Ordering::Relaxed);
    if let Ok(ntf) = ipc::notification_create() {
        KEEPER_NTF.store(ntf as u64, Ordering::Relaxed);
        let _ = thread::spawn(keeper_thread, ntf as u64);
    }
}

/// Let the kept images go if the node's memory is low. True if it is low.
pub fn release_if_low() -> bool {
    if !low() {
        return false;
    }
    let mut kept = KEPT.lock();
    for k in kept.drain(..) {
        dprintln!("procd: memory is low ({} MiB free): the kept image of {} is let go ({} MiB)", mem::pool_remaining().unwrap_or(0) / 256, k.name, k.image.pages / 256);
    }
    true
}

extern "C" fn keeper_thread(ntf: u64) -> ! {
    loop {
        // (Woken by `keep`, and by its own timer while something is kept.)
        let _ = ipc::wait(ntf as CapSlot);
        release_if_low();
        if !KEPT.lock().is_empty() {
            let _ = ipc::timer_set(ntf as CapSlot, KEEPER_MS, 1);
        }
    }
}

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
    let _ = ipc::signal(KEEPER_NTF.load(Ordering::Relaxed) as CapSlot, 1);
}

pub fn spawn(elf_bytes: &[u8], spec: &SpawnSpec) -> Result<CapSlot, String> {
    spawn_image(&Image::build(elf_bytes, spec.binary, spec.pool, None)?, spec)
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
    let snap = spec.fork.map(|f| Snapshot::read(f.snap, f.table)).transpose()?;
    // (The shared C library's pages, for the snapshot's entries below.)
    let mut library = (0, 0);
    image.map(process, spec.pool, snap.as_ref())?;
    let entry_point = image.entry;
    // A dynamically linked program starts in the shared C library, which links it.
    let entry_point = match spec.interp {
        Some(bytes) if image.interp => {
            let libc = prism_elf::Elf::parse_shared(bytes).map_err(|e| alloc::format!("{}: {e:?}", prism_abi::LIBC_NAME))?;
            if !libc.pie {
                return Err(alloc::format!("{} is not a shared object", prism_abi::LIBC_NAME));
            }
            library = (prism_abi::LIBC_BASE, prism_abi::LIBC_BASE + libc.page_count() * PAGE_SIZE);
            load_image(process, spec.pool, &libc, prism_abi::LIBC_BASE, prism_abi::LIBC_NAME, snap.as_ref())?
        }
        _ if image.interp => return Err(alloc::format!("{}: dynamically linked, and no shared C library was given", spec.binary)),
        _ => entry_point,
    };

    if let Some(snap) = &snap {
        // The parent's first stack and library heap, where they are in the parent; the
        // entries inside the image were taken above, page by page as the image allows.
        let (base, end) = (image.load_base, image.load_base + image.pages * PAGE_SIZE);
        for &(at, first, count) in &snap.entries {
            let to = at + count * PAGE_SIZE;
            if (at >= base && to <= end) || (at >= library.0 && to <= library.1) {
                continue;
            }
            if (at < end && to > base) || (at < library.1 && to > library.0) {
                return Err(String::from("fork: a range of the snapshot lies across the image's end"));
            }
            mem::map_into(process, snap.cap, at, Rights::RW, first, count).map_err(|e| alloc::format!("fork: map the parent's memory at {at:#x}: {e:?}"))?;
        }
    } else {
        let stack_pages = INIT_STACK_SIZE / PAGE_SIZE;
        let stack = mem::alloc_frames_from(spec.pool, stack_pages, 1).map_err(|e| alloc::format!("stack: {e:?} (memory budget)"))?;
        mem::map_into(process, stack, INIT_STACK_TOP - INIT_STACK_SIZE, Rights::RW, 0, stack_pages)
            .map_err(|e| alloc::format!("map stack: {e:?}"))?;
        let _ = cap::delete(stack);
    }

    write_program_info(process, spec.framebuffer, spec.args, spec.node)?;

    cap::copy(process, process, slots::SELF_PROCESS, Rights::ALL).map_err(|e| alloc::format!("self cap: {e:?}"))?;
    for Grant(src, dst, rights) in spec.grants {
        cap::copy(process, *src, *dst, *rights).map_err(|e| alloc::format!("grant {src}->{dst}: {e:?}"))?;
    }

    let ipc_frame = mem::alloc_frames_from(spec.pool, 1, 1).map_err(|e| alloc::format!("ipc frame: {e:?}"))?;
    // (A forked child's thread starts in the C library, which continues where the parent
    // forked: an address of the parent's own program, in a process that runs only that.)
    let (entry_point, stack_top, arg) = spec.fork.map_or((entry_point, INIT_STACK_TOP - 8, 0), |f| (f.entry, f.stack, f.arg));
    let t = thread::create(process, entry_point, stack_top, arg, ipc_frame)
        .map_err(|e| alloc::format!("thread: {e:?}"))?;
    let _ = thread::set_priority(t, spec.priority.min(11)); // realtime is reserved for init
    if let Some(told) = spec.before_start {
        told(process);
    }
    thread::start(t).map_err(|e| alloc::format!("start: {e:?}"))?;
    let _ = cap::delete(t);
    // The kernel holds the thread's IPC page itself.
    let _ = cap::delete(ipc_frame);
    Ok(process)
}
