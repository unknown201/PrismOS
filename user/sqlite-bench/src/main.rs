//! `sqlite-bench`: SQLite 3.46 built natively for PrismOS, a Rust no_std program with the
//! SQLite amalgamation linked in (tools/build_sqlite.py builds it with gcc as freestanding
//! objects). SQLite's VFS (c/prism_vfs.c) calls the store directly through the functions
//! below: no linuxd, no libc. The benchmark itself (c/bench.c) is the same file the Linux
//! twin runs under linuxd, so the two differ only in the layer under SQLite.
//!
//!   run sqlite-bench <store folder> <seconds> [cases|all] [page] [nosync]
//!
//! `nosync` makes SQLite's fsync a no-op, which is what linuxd's fsync of a store file
//! does today (casd commits on its own schedule): the like-for-like durability comparison.
//!
//! Output goes to the kernel log (serial): `sqlite-bench: {json}` per case, then
//! `sqlite-bench: done`. Locking is always exclusive (one process; see prism_vfs.c).
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::ffi::{c_char, c_int, c_void};

use prism_abi::{ProgramInfo, slots, store as s};
use prism_rt::{dprint, dprintln, sys};
use prism_store::{Entry, Store};

prism_rt::entry!(main);

fn st() -> Store {
    Store(slots::ARG6)
}

fn errno(e: prism_store::Error) -> i64 {
    -(if e.errno == 0 { 5 } else { e.errno as i64 })
}

/// # Safety
/// `p` is a NUL-terminated string.
unsafe fn cstr<'a>(p: *const c_char) -> &'a str {
    // SAFETY: the caller's contract.
    unsafe { core::ffi::CStr::from_ptr(p).to_str().unwrap_or("") }
}

// --- the store, for prism_vfs.c --------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_file_open(path: *const c_char, create: c_int, handle: *mut u64, size: *mut u64) -> i64 {
    // SAFETY: SQLite passes its full path name.
    let path = unsafe { cstr(path) };
    let id = match st().resolve(path) {
        Ok(r) => match r.entry {
            Entry::Node(n) => n,
            Entry::Folder(_) => return -21,
        },
        Err(e) if e.not_found() && create != 0 => match st().create(&[], Some(path), false) {
            Ok(n) => n,
            Err(e) => {
                dprintln!("sqlite-bench: create {path}: {} (errno {})", e.msg, e.errno);
                return errno(e);
            }
        },
        Err(e) => {
            if !e.not_found() {
                dprintln!("sqlite-bench: resolve {path}: {} (errno {})", e.msg, e.errno);
            }
            return errno(e);
        }
    };
    match st().open(id, s::OPEN_WRITE) {
        Ok((h, n)) => {
            // SAFETY: SQLite's out parameters.
            unsafe {
                *handle = h;
                *size = n;
            }
            0
        }
        Err(e) => {
            dprintln!("sqlite-bench: open {path}: {} (errno {})", e.msg, e.errno);
            errno(e)
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_file_read(h: u64, off: u64, buf: *mut c_void, n: u64) -> i64 {
    // SAFETY: SQLite's buffer of n bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, n as usize) };
    // One message carries s::MAX_BYTES; a page goes through the kept frame in one request.
    let r = if out.len() <= s::MAX_BYTES { st().read(h, off, out) } else { st().read_bulk(h, off, out) };
    r.map(|n| n as i64).unwrap_or_else(errno)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_file_write(h: u64, off: u64, buf: *const c_void, n: u64) -> i64 {
    // SAFETY: SQLite's buffer of n bytes.
    let data = unsafe { core::slice::from_raw_parts(buf as *const u8, n as usize) };
    st().write(h, off, data).map(|size| size as i64).unwrap_or_else(errno)
}

#[unsafe(no_mangle)]
pub extern "C" fn prism_file_truncate(h: u64, size: u64) -> i64 {
    st().truncate(h, size).map(|_| 0).unwrap_or_else(errno)
}

#[unsafe(no_mangle)]
pub extern "C" fn prism_file_sync(h: u64) -> i64 {
    st().fsync(h).map(|_| 0).unwrap_or_else(errno)
}

#[unsafe(no_mangle)]
pub extern "C" fn prism_file_close(h: u64) -> i64 {
    st().close(h).map(|_| 0).unwrap_or_else(errno)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_file_delete(path: *const c_char) -> i64 {
    // SAFETY: a NUL-terminated path from SQLite.
    let path = unsafe { cstr(path) };
    let id = match st().node(path) {
        Ok(n) => n,
        Err(e) if e.not_found() => return -2,
        Err(e) => return errno(e),
    };
    if let Err(e) = st().alias_del(path) {
        dprintln!("sqlite-bench: unalias {path}: {} (errno {})", e.msg, e.errno);
        return errno(e);
    }
    match st().delete(id) {
        Ok(()) => 0,
        Err(e) if e.not_found() => 0,
        Err(e) => {
            dprintln!("sqlite-bench: delete {path}: {} (errno {})", e.msg, e.errno);
            errno(e)
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_file_exists(path: *const c_char) -> c_int {
    // SAFETY: a NUL-terminated path from SQLite.
    matches!(st().resolve(unsafe { cstr(path) }), Ok(r) if matches!(r.entry, Entry::Node(_))) as c_int
}

static SYNC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

#[unsafe(no_mangle)]
pub extern "C" fn prism_sync_enabled() -> c_int {
    SYNC.load(core::sync::atomic::Ordering::Relaxed) as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn prism_now_us() -> u64 {
    sys::uptime_us()
}

#[unsafe(no_mangle)]
pub extern "C" fn prism_unix_ms() -> u64 {
    sys::wall_ms()
}

// --- hooks for bench.c -------------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn bench_now_us() -> u64 {
    sys::uptime_us()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bench_print(line: *const c_char) {
    // SAFETY: a NUL-terminated line from bench.c.
    dprint!("{}", unsafe { cstr(line) });
}

/// casd's IO_STATS lines (the same ones linuxd appends to /proc/prism-io).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bench_counters(buf: *mut c_char, cap: c_int) -> c_int {
    let Ok(text) = st().io_stats() else { return 0 };
    let n = text.len().min(cap.max(0) as usize);
    // SAFETY: bench.c's buffer of cap bytes.
    unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), buf as *mut u8, n) };
    n as c_int
}

// --- the C heap ----------------------------------------------------------------------------

const HEADER: usize = 16;

fn layout(n: usize) -> Layout {
    Layout::from_size_align(n + HEADER, 16).unwrap()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn malloc(n: usize) -> *mut c_void {
    // SAFETY: a non-zero layout; the size is kept in front of the block for free/realloc.
    unsafe {
        let p = alloc::alloc::alloc(layout(n));
        if p.is_null() {
            return p as *mut c_void;
        }
        *(p as *mut usize) = n;
        p.add(HEADER) as *mut c_void
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn free(p: *mut c_void) {
    if p.is_null() {
        return;
    }
    // SAFETY: p came from malloc/realloc above.
    unsafe {
        let base = (p as *mut u8).sub(HEADER);
        alloc::alloc::dealloc(base, layout(*(base as *const usize)));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn realloc(p: *mut c_void, n: usize) -> *mut c_void {
    if p.is_null() {
        // SAFETY: as malloc.
        return unsafe { malloc(n) };
    }
    // SAFETY: p came from malloc/realloc above.
    unsafe {
        let base = (p as *mut u8).sub(HEADER);
        let q = alloc::alloc::realloc(base, layout(*(base as *const usize)), n + HEADER);
        if q.is_null() {
            return q as *mut c_void;
        }
        *(q as *mut usize) = n;
        q.add(HEADER) as *mut c_void
    }
}

// --- main ----------------------------------------------------------------------------------

#[cfg(have_sqlite)]
unsafe extern "C" {
    fn bench_run(dir: *const c_char, seconds: c_int, cases: *const c_char, exclusive: c_int, page: c_int) -> c_int;
}

fn main(_arg: u64) {
    let args: Vec<&str> = ProgramInfo::current().args().split_whitespace().collect();
    if args.len() < 2 {
        dprintln!("usage: sqlite-bench <store folder> <seconds> [cases|all] [page] [nosync]");
        return;
    }
    let dir = args[0].trim_end_matches('/');
    let _ = st().mkdir(dir);
    let seconds: c_int = args[1].parse().unwrap_or(10);
    let cases = args.get(2).filter(|c| **c != "all").copied().unwrap_or("");
    let page: c_int = args.iter().skip(3).find_map(|p| p.parse().ok()).unwrap_or(0);
    if args.iter().skip(2).any(|a| *a == "nosync") {
        SYNC.store(false, core::sync::atomic::Ordering::Relaxed);
    }
    let mut c_dir = String::from(dir);
    c_dir.push('\0');
    let mut c_cases = String::from(cases);
    c_cases.push('\0');
    #[cfg(have_sqlite)]
    // SAFETY: NUL-terminated strings that outlive the call.
    unsafe {
        bench_run(c_dir.as_ptr() as *const c_char, seconds, c_cases.as_ptr() as *const c_char, 1, page);
    }
    #[cfg(not(have_sqlite))]
    {
        let _ = (seconds, page, c_dir, c_cases);
        dprintln!("sqlite-bench: built without SQLite (run tools/build_sqlite.py, then rebuild)");
    }
}
