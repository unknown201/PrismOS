//! `fork` for a native program (docs/proposals/2026-11-29-native-node.md, "fork for
//! native programs").
//!
//! A process cannot make a process: procd does (`link::FORK`), as for `posix_spawn`. The
//! child is a new process of the same program, principal, budget and network, started by
//! procd with this process's memory:
//!
//! - **What the program mapped** (`mmap`: its heap, its threads' stacks, its own
//!   mappings) is ranges of one anonymous-memory object (`mm.rs`). The child gets a clone
//!   of the object (`AnonClone`): every page is shared until one side writes it, and the
//!   kernel copies that one 4 KiB page then. Nothing is copied at the fork.
//! - **The rest** is copied at the fork into a second object, the snapshot: the pages of
//!   the program's image it may write (its variables), the first stack, and the heap of
//!   this library's Rust half. procd maps them in the child where they are here; what a
//!   process may not write (its code) comes from procd's own image of the program.
//! - **Descriptors** are handed over as to a spawned child, all of them: the start block
//!   names them and the child builds its table from it. So a child has what a spawned
//!   child can have (the console, files, pipes and socket pairs, TCP sockets); a
//!   descriptor of another kind is not there in the child, and the parent's log says so.
//!   An open file is opened again by its node at the parent's offset: the two do not
//!   share one offset afterwards, as they would on Linux.
//! - **What the library keeps about the process** is made again in the child
//!   (`after_fork` in each file): who it is, its link to procd and the thread that
//!   listens to it, its frames to the store and to netd. Capabilities are a process's
//!   own: the child holds none of the parent's, so everything here that names one is
//!   forgotten (never dropped: a drop would give back what is the parent's).
//!
//! Only the calling thread exists in the child, as POSIX says. The heap is held still
//! while it is copied, so its lists are whole in the child; what another thread of the
//! parent was in the middle of is as it was at that moment (the C library's own locks are
//! taken across a fork by musl's `fork`).
//!
//! Not carried over: shared mappings of files (the child has nothing at those addresses),
//! file locks (as POSIX says), timers, pending signals.
//!
//! A dynamically linked program: this library is then the shared C library, loaded by
//! procd beside the program, and both images' writable pages go into the snapshot.
//! Further libraries are mapped memory (their data: copied on write like the rest) and
//! procd's own mappings of their files (their code: the child asks for the same pages
//! at the same addresses, `mm.rs`).

use alloc::boxed::Box;

use prism_abi::{CapSlot, PAGE_SIZE, Rights, link, slots};
use prism_rt::{cap, dprintln, ipc, mem};

use crate::{EAGAIN, ENOMEM, ENOSYS, R};

/// What the child's one thread continues with: the registers a function keeps for its
/// caller, the stack pointer and the address `call` returns to, and the floating-point
/// control words.
#[repr(C)]
struct Context {
    regs: [u64; 8],
    csr: [u32; 2],
}

/// What a fork leaves in memory for the child (in the library's heap, so in the snapshot).
struct Fork {
    context: Context,
    /// The C library's thread pointer of the calling thread.
    fs: u64,
    /// The calling thread's index here (the child's one thread has index 0).
    index: u64,
    /// The calling thread's cache of small heap blocks.
    cache: u64,
    /// The parent had mapped memory (the child gets its copy at `slots::FORK_ARENA`).
    arena: bool,
}

unsafe extern "C" {
    /// Save the caller's context in `context`, then return `f(arg)`. In a forked child
    /// the same call returns 0 (`__prism_fork_resume`).
    fn __prism_fork_call(context: *mut Context, f: extern "C" fn(u64) -> i64, arg: u64) -> i64;
    /// Continue at `context` as if `__prism_fork_call` returned 0.
    fn __prism_fork_resume(context: *const Context) -> !;
}

core::arch::global_asm!(
    ".global __prism_fork_call",
    "__prism_fork_call:",
    "mov [rdi], rbx",
    "mov [rdi + 8], rbp",
    "mov [rdi + 16], r12",
    "mov [rdi + 24], r13",
    "mov [rdi + 32], r14",
    "mov [rdi + 40], r15",
    "lea rax, [rsp + 8]",
    "mov [rdi + 48], rax",
    "mov rax, [rsp]",
    "mov [rdi + 56], rax",
    // stmxcsr [rdi + 64]; fnstcw [rdi + 68] (as bytes: this library is built without SSE).
    ".byte 0x0f, 0xae, 0x5f, 0x40",
    ".byte 0xd9, 0x7f, 0x44",
    "sub rsp, 8",
    "mov rdi, rdx",
    "call rsi",
    "add rsp, 8",
    "ret",
    ".global __prism_fork_resume",
    "__prism_fork_resume:",
    "mov rbx, [rdi]",
    "mov rbp, [rdi + 8]",
    "mov r12, [rdi + 16]",
    "mov r13, [rdi + 24]",
    "mov r14, [rdi + 32]",
    "mov r15, [rdi + 40]",
    // ldmxcsr [rdi + 64]; fldcw [rdi + 68]
    ".byte 0x0f, 0xae, 0x57, 0x40",
    ".byte 0xd9, 0x6f, 0x44",
    "mov rsp, [rdi + 48]",
    "xor eax, eax",
    "jmp [rdi + 56]",
);

/// The child's first thread starts on this stack: its own may be memory that is mapped
/// only once the library has set itself up here.
const STACK: usize = 64 << 10;
#[repr(align(16))]
struct Stack(core::cell::UnsafeCell<[u8; STACK]>);
// SAFETY: one thread ever runs on it, the first of a forked child.
unsafe impl Sync for Stack {}
static CHILD_STACK: Stack = Stack(core::cell::UnsafeCell::new([0; STACK]));

/// The most ranges a snapshot has (the image's writable segments, the first stack, the
/// heap and its groups of small blocks).
const RANGES: usize = 96;

unsafe extern "C" {
    /// The program's ELF header as loaded (the linker's symbol).
    static __ehdr_start: [u8; 64];
}

/// The pages of the program's image it may write: (address, pages) of each writable
/// segment, from its own program headers. In a dynamically linked program this library
/// is an image of its own (at `LIBC_BASE`) and the program is at `PROGRAM_BASE`: both.
fn writable_segments(mut f: impl FnMut(u64, u64)) {
    let own = core::ptr::addr_of!(__ehdr_start) as *const u8;
    image_segments(own, &mut f);
    if own as u64 == prism_abi::LIBC_BASE {
        image_segments(prism_abi::PROGRAM_BASE as *const u8, &mut f);
    }
}

fn image_segments(base: *const u8, f: &mut impl FnMut(u64, u64)) {
    // SAFETY: an image procd loaded: its ELF header, and after it (at `e_phoff`,
    // inside the first segment) its program headers, readable for the program's life.
    unsafe {
        let word = |at: usize| (base.add(at) as *const u64).read_unaligned();
        let half = |at: usize| (base.add(at) as *const u16).read_unaligned() as usize;
        let (phoff, phentsize, phnum) = (word(0x20) as usize, half(0x36), half(0x38));
        // (The first segment starts at the file's start and at address 0 of the image:
        // the header's own address is where the image was loaded.)
        for i in 0..phnum {
            let ph = phoff + i * phentsize;
            let (kind, flags) = ((base.add(ph) as *const u32).read_unaligned(), (base.add(ph + 4) as *const u32).read_unaligned());
            if kind != 1 || flags & 2 == 0 {
                continue;
            }
            let (vaddr, memsz) = (word(ph + 16), word(ph + 40));
            let start = (base as u64 + vaddr) & !(PAGE_SIZE - 1);
            let end = (base as u64 + vaddr + memsz).next_multiple_of(PAGE_SIZE);
            if end > start {
                f(start, (end - start) / PAGE_SIZE);
            }
        }
    }
}

/// Copy this process's private memory outside the mapped regions into a new object: its
/// table first (`link::FORK`), then the pages. A page of zeros is not written (the
/// object's pages read zero until written, and cost nothing until then).
fn snapshot() -> Result<(CapSlot, CapSlot), i64> {
    let mut ranges = [(0u64, 0u64); RANGES];
    let mut n = 0;
    let mut full = false;
    let mut add = |at: u64, pages: u64| {
        if n < RANGES {
            ranges[n] = (at, pages);
            n += 1;
        } else {
            full = true;
        }
    };
    writable_segments(&mut add);
    add(prism_abi::INIT_STACK_TOP - prism_abi::INIT_STACK_SIZE, prism_abi::INIT_STACK_SIZE / PAGE_SIZE);
    // From here until `still` goes nothing may allocate: no thread's allocation gets
    // through, this one's would wait for itself.
    let still = mem::heap::freeze();
    still.ranges(&mut add);
    if full {
        drop(still);
        dprintln!("prism-posix: fork: the process's memory is in more than {RANGES} ranges");
        return Err(ENOMEM);
    }
    let table = ((2 + 3 * n) as u64 * 8).div_ceil(PAGE_SIZE);
    let total: u64 = table + ranges[..n].iter().map(|r| r.1).sum::<u64>();
    let made = (|| {
        let object = mem::anon_create(slots::MEMORY_POOL, total).map_err(|_| ENOMEM)?;
        let at = match mem::map_anywhere(object, Rights::RW, 0, total) {
            Ok(at) => at,
            Err(_) => {
                let _ = cap::delete(object);
                return Err(ENOMEM);
            }
        };
        // SAFETY: `total` pages just mapped writable; the ranges are this process's own
        // mapped, readable memory (its image's segments, its first stack, its heap).
        unsafe {
            let words = at as *mut u64;
            words.write(link::FORK_MAGIC);
            words.add(1).write(n as u64);
            let mut page = table;
            for (i, (from, pages)) in ranges[..n].iter().enumerate() {
                words.add(2 + 3 * i).write(*from);
                words.add(3 + 3 * i).write(page);
                words.add(4 + 3 * i).write(*pages);
                for p in 0..*pages {
                    let src = core::slice::from_raw_parts((from + p * PAGE_SIZE) as *const u64, PAGE_SIZE as usize / 8);
                    if src.iter().any(|w| *w != 0) {
                        core::ptr::copy_nonoverlapping(src.as_ptr() as *const u8, (at + (page + p) * PAGE_SIZE) as *mut u8, PAGE_SIZE as usize);
                    }
                }
                page += pages;
            }
        }
        // The table once more, in a frame: what procd reads. (A frame's memory is there
        // from its making; the object's comes as it is touched and is its maker's to
        // give back, and procd reads nothing of a client's that can be withheld.)
        let copy = mem::alloc_frames(table).ok().and_then(|frames| match mem::map_anywhere(frames, Rights::RW, 0, table) {
            Ok(to) => {
                // SAFETY: `table` pages mapped at each place, written above at `at`.
                unsafe { core::ptr::copy_nonoverlapping(at as *const u8, to as *mut u8, (table * PAGE_SIZE) as usize) };
                let _ = mem::unmap_from(0, to, table);
                Some(frames)
            }
            Err(_) => {
                let _ = cap::delete(frames);
                None
            }
        });
        let _ = mem::unmap_from(0, at, total);
        match copy {
            Some(frames) => Ok((object, frames)),
            None => {
                let _ = cap::delete(object);
                Err(ENOMEM)
            }
        }
    })();
    drop(still);
    made
}

/// The parent's part, after its context is saved: the child's process id, or `-errno`.
extern "C" fn parent(fork: u64) -> i64 {
    // SAFETY: the record `fork` below made for this call.
    let fork = unsafe { &mut *(fork as *mut Fork) };
    let made = (|| -> R {
        let _gate = crate::FORK_GATE.write();
        let (handed, fds, nfd, sockets, cwd) = crate::proc::hand_over(None)?;
        let block = crate::proc::block_frame(&handed, &fds, nfd, [0; 3], crate::proc::BLOCK_FORK, &crate::proc::block_text(cwd.as_bytes()))?;
        crate::proc::watch();
        crate::proc::offer(&sockets);
        // (`handed`, `fds` and the rest stay as they are until procd has answered:
        // nothing is freed between the snapshot and the clone that the child would miss.)
        // Shared mappings are the same memory in the child: procd keeps them for it.
        crate::with(|st| st.mm.keep_segs())?;
        let arena = crate::with(|st| st.mm.arena());
        fork.arena = arena.is_some();
        let (snap, table) = match snapshot() {
            Ok(s) => s,
            Err(e) => {
                let _ = cap::delete(block);
                return Err(e);
            }
        };
        // The clone last: the child's stack (if it is mapped memory) is as it is now.
        let clone = match arena.map(mem::anon_clone) {
            Some(Ok((clone, _))) => Some(clone),
            Some(Err(_)) => {
                let _ = cap::delete(block);
                let _ = cap::delete(snap);
                let _ = cap::delete(table);
                return Err(ENOMEM);
            }
            None => None,
        };
        let top = CHILD_STACK.0.get() as u64 + STACK as u64 - 8;
        // (Built last: a thread has one message buffer, and every request above used it.)
        let mut m = ipc::Message::new(link::FORK).word(handed.len() as u64);
        for (id, ends) in &handed {
            m = m.word(id | ends << 32);
        }
        m = m.word(child as *const () as usize as u64).word(top).word(fork as *mut Fork as u64).cap(block).cap(slots::ARG0).cap(snap).cap(table);
        if let Some(c) = clone {
            m = m.cap(c);
        }
        let r = crate::proc::ask(m);
        let _ = cap::delete(block);
        let _ = cap::delete(snap);
        let _ = cap::delete(table);
        if let Some(c) = clone {
            let _ = cap::delete(c);
        }
        Ok(r?.word(0) as i64)
    })();
    match made {
        Ok(pid) if pid > 0 => pid,
        Ok(_) => -EAGAIN,
        Err(e) => -e,
    }
}

/// The child's first thread starts here, on `CHILD_STACK`, with the parent's memory.
extern "C" fn child(fork: u64) -> ! {
    // SAFETY: the parent's record, in the heap this process got a copy of.
    let fork = unsafe { &*(fork as *const Fork) };
    // SAFETY: a forked child's first step, before anything allocates.
    unsafe { mem::heap::after_fork(fork.cache) };
    crate::after_fork(fork.index, fork.arena);
    if prism_rt::thread::set_fs_base(fork.fs).is_err() {
        dprintln!("prism-posix: a forked child could not set its thread pointer");
        crate::exit(127);
    }
    // SAFETY: the context `fork` saved on a stack this process has a copy of.
    unsafe { __prism_fork_resume(&fork.context) }
}

/// `fork()`: the child's process id in the parent, 0 in the child.
pub fn fork() -> R {
    if !crate::proc::linked() {
        dprintln!("prism-posix: fork needs `spawn` among the program's services (its manifest)");
        return Err(ENOSYS);
    }
    let fs: u64;
    // SAFETY: the C library's thread pointer: the first word of its thread block is the
    // block's own address.
    unsafe { core::arch::asm!("mov {}, fs:[0]", out(reg) fs, options(nostack, readonly, preserves_flags)) };
    let record = Box::into_raw(Box::new(Fork {
        context: Context { regs: [0; 8], csr: [0; 2] },
        fs,
        index: prism_rt::thread_block().thread_index,
        cache: 0,
        arena: false,
    }));
    // SAFETY: `record` is this call's own. In the parent the call returns what `parent`
    // returns; in the child it returns 0, on the copy of this stack, with the copy of
    // `record`.
    unsafe {
        // (After the allocation above: the cache is made by a thread's first one.)
        (*record).cache = mem::heap::thread_cache();
        let r = __prism_fork_call(&raw mut (*record).context, parent, record as u64);
        drop(Box::from_raw(record));
        if r < 0 { Err(-r) } else { Ok(r) }
    }
}
