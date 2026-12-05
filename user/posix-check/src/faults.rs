//! `run posix-check faults` and `run posix-jit`: a native program's own faults delivered
//! to its handler, and the W^X rule with its `jit = true` gate (M3; K3 and K4 of
//! docs/proposals/2026-11-29-native-node.md). `posix-jit` is this program started from a
//! manifest that says `jit = true`.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use prism_abi::fault as ff;
use prism_abi::{Error, Rights};
use prism_posix::nr;
use prism_rt::{mem, thread};

use crate::{Check, call};

const PAGE: i64 = 4096;
const PROT_NONE: i64 = 0;
const PROT_READ: i64 = 1;
const PROT_RW: i64 = 3;
const PROT_RX: i64 = 5;
const ANON: i64 = 0x22;

/// What the handler saw last, and what it is to do: continue at `RECOVER`, or (when
/// `REPAIR` names a page) make that page writable and run the instruction again.
static SEEN: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4]; // count, vector, error, address
static RECOVER: AtomicU64 = AtomicU64::new(0);
static REPAIR: AtomicU64 = AtomicU64::new(0);

extern "C" fn handler(frame: *mut u64) -> ! {
    // SAFETY: the kernel's frame of `ff::WORDS` words.
    let f = unsafe { core::slice::from_raw_parts_mut(frame, ff::WORDS) };
    SEEN[0].fetch_add(1, Ordering::Relaxed);
    SEEN[1].store(f[ff::VECTOR], Ordering::Relaxed);
    SEEN[2].store(f[ff::ERROR], Ordering::Relaxed);
    SEEN[3].store(f[ff::ADDRESS], Ordering::Relaxed);
    let page = REPAIR.swap(0, Ordering::Relaxed);
    if page != 0 {
        // The page becomes writable; the instruction runs again and now succeeds.
        call(nr::MPROTECT, [page as i64, PAGE, PROT_RW, 0, 0, 0]);
    } else {
        f[ff::RIP] = RECOVER.load(Ordering::Relaxed);
    }
    thread::fault_return(frame)
}

/// Store `value` at `addr` with the carry flag set before; returns the carry flag after
/// (as 0 or 1), whether the store went through or the handler continued past it.
fn store(addr: i64, value: u8) -> u64 {
    let carry: u64;
    // SAFETY: the access may fault; the handler continues at label 2 or repairs the page.
    unsafe {
        core::arch::asm!(
            "lea {t}, [rip + 2f]", "mov [{pad}], {t}",
            "stc",
            "mov byte ptr [{a}], {v}",
            "2:", "setc {c:l}", "movzx {c}, {c:l}",
            t = out(reg) _, pad = in(reg) RECOVER.as_ptr(), a = in(reg) addr, v = in(reg_byte) value, c = out(reg) carry,
        );
    }
    carry
}

fn load(addr: i64) -> u64 {
    let v: u64;
    // SAFETY: as `store`.
    unsafe {
        core::arch::asm!(
            "lea {t}, [rip + 2f]", "mov [{pad}], {t}",
            "mov {v}, 0x5555", "movzx {v}, byte ptr [{a}]",
            "2:",
            t = out(reg) _, pad = in(reg) RECOVER.as_ptr(), a = in(reg) addr, v = out(reg) v,
        );
    }
    v
}

fn seen() -> (u64, u64, u64, u64) {
    (SEEN[0].load(Ordering::Relaxed), SEEN[1].load(Ordering::Relaxed), SEEN[2].load(Ordering::Relaxed), SEEN[3].load(Ordering::Relaxed))
}

fn install(k: &mut Check) {
    let stack = call(nr::MMAP, [0, 64 << 10, PROT_RW, ANON, -1, 0]);
    let r = (thread::set_fault_handler(Some(handler)), thread::set_fault_stack((stack + (64 << 10)) as u64));
    k.step("a fault handler and a fault stack are registered", r == (Ok(()), Ok(())), format!("{r:?}"));
}

pub fn faults(k: &mut Check) {
    install(k);
    // A guard page: two pages, the second with no access.
    let m = call(nr::MMAP, [0, 2 * PAGE, PROT_RW, ANON, -1, 0]);
    let guard = m + PAGE;
    let r = call(nr::MPROTECT, [guard, PAGE, PROT_NONE, 0, 0, 0]);
    let before = seen().0;
    let carry = store(guard + 8, 1);
    let (n, vector, error, addr) = seen();
    k.step("a write to a guard page reaches the handler: page fault, a write, that address",
        r == 0 && n == before + 1 && vector == 14 && error & ff::ERROR_WRITE != 0 && error & ff::ERROR_PRESENT == 0 && addr == guard as u64 + 8,
        format!("vector {vector}, error {error:#x}, address {addr:#x}"));
    k.step("the interrupted code got its flags back (carry still set)", carry == 1, format!("{carry}"));
    let v = load(guard);
    let (n2, _, error, addr) = seen();
    k.step("a read of the guard page too, as a read", n2 == n + 1 && error & ff::ERROR_WRITE == 0 && addr == guard as u64 && v == 0x5555, format!("error {error:#x}, value {v:#x}"));
    // A read-only page: a write fault (the page may or may not have been touched since it
    // was protected, so "present" is not relied on); the handler makes it writable and the
    // same instruction runs again.
    store(m, 7);
    call(nr::MPROTECT, [m, PAGE, PROT_READ, 0, 0, 0]);
    REPAIR.store(m as u64, Ordering::Relaxed);
    let before = seen().0;
    store(m + 1, 9);
    let (n, vector, error, addr) = seen();
    // SAFETY: the first page of our mapping, readable.
    let bytes = unsafe { core::slice::from_raw_parts(m as *const u8, 2) };
    k.step("a write to a read-only page: the handler repairs it and the write is run again",
        n == before + 1 && vector == 14 && error & ff::ERROR_WRITE != 0 && addr == m as u64 + 1 && bytes == [7, 9],
        format!("error {error:#x}, bytes {bytes:?}"));
    let before = seen().0;
    let v = load(16);
    let (n, vector, _, addr) = seen();
    k.step("a null-pointer read", n == before + 1 && vector == 14 && addr == 16 && v == 0x5555, format!("address {addr:#x}"));
    // Other exceptions: an invalid opcode and a division by zero.
    let before = seen().0;
    // SAFETY: the handler continues at label 2.
    unsafe { core::arch::asm!("lea {t}, [rip + 2f]", "mov [{pad}], {t}", "ud2", "2:", t = out(reg) _, pad = in(reg) RECOVER.as_ptr()) };
    let (n, vector, _, _) = seen();
    k.step("an invalid opcode", n == before + 1 && vector == 6, format!("vector {vector}"));
    // SAFETY: as above; rax and rdx are the division's.
    unsafe {
        core::arch::asm!("lea {t}, [rip + 2f]", "mov [{pad}], {t}", "xor edx, edx", "mov eax, 1", "xor ecx, ecx", "div ecx", "2:",
            t = out(reg) _, pad = in(reg) RECOVER.as_ptr(), out("rax") _, out("rdx") _, out("rcx") _);
    }
    let (n2, vector, _, _) = seen();
    k.step("a division by zero", n2 == n + 1 && vector == 0, format!("vector {vector}"));
    call(nr::MUNMAP, [m, 2 * PAGE, 0, 0, 0, 0]);
}

/// `mov eax, <value>; ret`
fn code(value: u32) -> [u8; 6] {
    let v = value.to_le_bytes();
    [0xB8, v[0], v[1], v[2], v[3], 0xC3]
}

fn run(at: i64) -> u32 {
    // SAFETY: only called on a mapping that holds `code` and is executable.
    let f: extern "C" fn() -> u32 = unsafe { core::mem::transmute(at as *const ()) };
    f()
}

/// The kernel's own answer to a mapping that is writable and executable at once.
fn kernel_wx() -> Result<(), Error> {
    let frame = mem::alloc_frames(1)?;
    let at = mem::reserve_va(1);
    let r = mem::map_into(0, frame, at, Rights::READ | Rights::WRITE | Rights::EXEC, 0, 1);
    if r.is_ok() {
        let _ = mem::unmap_from(0, at, 1);
    }
    let _ = prism_rt::cap::delete(frame);
    r
}

/// Without `jit = true`: no executable memory, whichever way it is asked for.
pub fn no_jit(k: &mut Check) {
    let m = call(nr::MMAP, [0, PAGE, PROT_RW, ANON, -1, 0]);
    // SAFETY: our fresh read-write page.
    unsafe { core::ptr::copy_nonoverlapping(code(42).as_ptr(), m as *mut u8, 6) };
    let flip = call(nr::MPROTECT, [m, PAGE, PROT_RX, 0, 0, 0]);
    // SAFETY: still our page.
    let still = unsafe { *(m as *const u8) } == 0xB8 && store(m + 100, 1) == 1 && seen().0 == 0;
    k.step("without jit: read-write memory cannot be made executable (EACCES) and stays as it was", flip == -13 && still, format!("{flip}"));
    let direct = call(nr::MMAP, [0, PAGE, PROT_RX, ANON, -1, 0]);
    k.step("without jit: executable memory cannot be mapped (EACCES)", direct == -13, format!("{direct}"));
    let both = call(nr::MMAP, [0, PAGE, 7, ANON, -1, 0]);
    k.step("writable and executable at once is refused by the library (EACCES)", both == -13, format!("{both}"));
    let kernel = kernel_wx();
    k.step("and by the kernel itself (NoRights)", kernel == Err(Error::NoRights), format!("{kernel:?}"));
}

/// With `jit = true`: write, flip to execute, run; never both at once.
pub fn jit(k: &mut Check) {
    install(k);
    let m = call(nr::MMAP, [0, PAGE, PROT_RW, ANON, -1, 0]);
    // SAFETY: our fresh read-write page.
    unsafe { core::ptr::copy_nonoverlapping(code(42).as_ptr(), m as *mut u8, 6) };
    let flip = call(nr::MPROTECT, [m, PAGE, PROT_RX, 0, 0, 0]);
    k.step("with jit: code written to read-write memory, then made read-execute", flip == 0, format!("{flip}"));
    if flip != 0 {
        return;
    }
    let v = run(m);
    k.step("the generated code runs", v == 42, format!("returned {v}"));
    let before = seen().0;
    store(m + 1, 99);
    let (n, vector, error, addr) = seen();
    k.step("executable memory is not writable: a write faults", n == before + 1 && vector == 14 && error & ff::ERROR_WRITE != 0 && addr == m as u64 + 1 && run(m) == 42, format!("error {error:#x}"));
    // Patch it the way a runtime does: back to read-write, change, back to read-execute.
    let back = call(nr::MPROTECT, [m, PAGE, PROT_RW, 0, 0, 0]);
    // SAFETY: read-write again.
    unsafe { core::ptr::copy_nonoverlapping(code(43).as_ptr(), m as *mut u8, 6) };
    let again = call(nr::MPROTECT, [m, PAGE, PROT_RX, 0, 0, 0]);
    let v = run(m);
    k.step("flipped back, patched, flipped again: the new code runs", back == 0 && again == 0 && v == 43, format!("returned {v}"));
    let direct = call(nr::MMAP, [0, PAGE, PROT_RX, ANON, -1, 0]);
    k.step("with jit: read-execute memory can be mapped directly", direct > 0, format!("{direct:#x}"));
    let both = call(nr::MMAP, [0, PAGE, 7, ANON, -1, 0]);
    let both_flip = call(nr::MPROTECT, [m, PAGE, 7, 0, 0, 0]);
    k.step("even with jit, writable and executable at once is refused (EACCES)", both == -13 && both_flip == -13, format!("{both} {both_flip}"));
    let kernel = kernel_wx();
    k.step("and by the kernel itself (NoRights)", kernel == Err(Error::NoRights), format!("{kernel:?}"));
    two_mappings(k);
    let _ = String::new();
}

/// With `jit = "write-execute"` (`run posix-jit-wx`): memory writable and executable at
/// once, the one exception to W^X (docs/proposals/2026-11-29-native-node.md, K9).
pub fn jit_wx(k: &mut Check) {
    install(k);
    let m = call(nr::MMAP, [0, PAGE, 7, ANON, -1, 0]);
    k.step("with jit = \"write-execute\": memory can be mapped writable and executable at once", m > 0, format!("{m:#x}"));
    if m <= 0 {
        return;
    }
    // SAFETY: our fresh page, writable.
    unsafe { core::ptr::copy_nonoverlapping(code(42).as_ptr(), m as *mut u8, 6) };
    let first = run(m);
    // SAFETY: still writable while executable.
    unsafe { core::ptr::copy_nonoverlapping(code(43).as_ptr(), m as *mut u8, 6) };
    let second = run(m);
    k.step("code written there runs, and runs again after it is patched in place", first == 42 && second == 43, format!("{first} {second}"));
    let n = call(nr::MMAP, [0, PAGE, PROT_RW, ANON, -1, 0]);
    // SAFETY: our fresh read-write page.
    unsafe { core::ptr::copy_nonoverlapping(code(44).as_ptr(), n as *mut u8, 6) };
    let flip = call(nr::MPROTECT, [n, PAGE, 7, 0, 0, 0]);
    k.step("read-write memory can be made read-write-execute", flip == 0 && run(n) == 44, format!("{flip}"));
    let back = call(nr::MPROTECT, [n, PAGE, PROT_RX, 0, 0, 0]);
    let before = seen().0;
    store(n + 1, 99);
    k.step("made read-execute again, a write to it faults as for any program", back == 0 && seen().0 == before + 1 && run(n) == 44, format!("{back}"));
    let kernel = kernel_wx();
    k.step("and the kernel itself allows the mapping", kernel == Ok(()), format!("{kernel:?}"));
}

/// W^X across two mappings of the same pages, asked of the kernel directly (the libc maps
/// each page once, so it cannot ask): refused whichever comes first, allowed for different
/// pages, for read-only beside executable, and once the other mapping is gone.
fn two_mappings(k: &mut Check) {
    let (rw, rx, ro) = (Rights::READ | Rights::WRITE, Rights::READ | Rights::EXEC, Rights::READ);
    let va = |pages| mem::reserve_va(pages);
    // An anonymous memory object of four pages.
    let Ok(obj) = mem::anon_create(prism_abi::slots::MEMORY_POOL, 4) else {
        k.step("an anonymous memory object for the two-mapping cases", false, String::new());
        return;
    };
    let (a, b, c, d) = (va(2), va(2), va(2), va(2));
    let first = mem::map_into(0, obj, a, rw, 0, 2);
    let second = mem::map_into(0, obj, b, rx, 0, 2);
    let overlap = mem::map_into(0, obj, b, rx, 1, 2);
    k.step("anonymous pages mapped writable: a second, executable mapping of them is refused (NoRights)", first.is_ok() && second == Err(Error::NoRights) && overlap == Err(Error::NoRights), format!("{first:?} {second:?} {overlap:?}"));
    let other = mem::map_into(0, obj, b, rx, 2, 2);
    let back = mem::map_into(0, obj, c, rw, 2, 2);
    let reader = mem::map_into(0, obj, c, ro, 2, 2);
    k.step("other pages of the object may be executable; those then not writable elsewhere, but readable", other.is_ok() && back == Err(Error::NoRights) && reader.is_ok(), format!("{other:?} {back:?} {reader:?}"));
    // The writable mapping goes: now its pages may be executable (how a runtime flips).
    let gone = mem::unmap_from(0, a, 2);
    let flipped = mem::map_into(0, obj, d, rx, 0, 2);
    k.step("after the writable mapping is unmapped its pages may be mapped executable", gone.is_ok() && flipped.is_ok(), format!("{gone:?} {flipped:?}"));
    for (at, pages) in [(b, 2), (c, 2), (d, 2)] {
        let _ = mem::unmap_from(0, at, pages);
    }
    let _ = prism_rt::cap::delete(obj);

    // Frames: the same, also through a view of the frame.
    let Ok(frame) = mem::alloc_frames(2) else {
        k.step("frames for the two-mapping cases", false, String::new());
        return;
    };
    let (a, b, c) = (va(2), va(1), va(1));
    let first = mem::map_into(0, frame, a, rw, 0, 2);
    let second = mem::map_into(0, frame, b, rx, 1, 1);
    let view = mem::frame_sub(frame, 1, 1, rx);
    let through_view = view.and_then(|v| mem::map_into(0, v, b, rx, 0, 1));
    k.step("frames mapped writable: an executable mapping of one of their pages is refused, also through a view", first.is_ok() && second == Err(Error::NoRights) && through_view == Err(Error::NoRights), format!("{first:?} {second:?} {through_view:?}"));
    // Write access taken away from the whole first mapping: then it is allowed.
    let lowered = mem::protect(0, a, 2, ro, false);
    let now = mem::map_into(0, frame, b, rx, 1, 1);
    let again = mem::map_into(0, frame, c, rw, 1, 1);
    k.step("once the first mapping is read-only the executable one is allowed, and a new writable one is not", lowered.is_ok() && now.is_ok() && again == Err(Error::NoRights), format!("{lowered:?} {now:?} {again:?}"));
    let _ = mem::unmap_from(0, a, 2);
    let _ = mem::unmap_from(0, b, 1);
    if let Ok(v) = view {
        let _ = prism_rt::cap::delete(v);
    }

    // An object that holds a frame's pages (attach) is never executable in a native
    // program: the frame's own mapping could change what it runs.
    if let Ok(obj) = mem::anon_create(prism_abi::slots::MEMORY_POOL, 2) {
        let attached = mem::anon_attach(obj, 0, frame, 0, 1);
        let run = mem::map_into(0, obj, b, rx, 0, 1);
        let read = mem::map_into(0, obj, b, ro, 0, 1);
        k.step("an object holding a frame's pages cannot be mapped executable (readable it can)", attached.is_ok() && run == Err(Error::NoRights) && read.is_ok(), format!("{attached:?} {run:?} {read:?}"));
        let _ = mem::unmap_from(0, b, 1);
        let _ = prism_rt::cap::delete(obj);
    }
    // And the other way round: nothing is attached to an object a native program runs.
    if let Ok(obj) = mem::anon_create(prism_abi::slots::MEMORY_POOL, 2) {
        let run = mem::map_into(0, obj, b, rx, 0, 1);
        let attached = mem::anon_attach(obj, 1, frame, 0, 1);
        k.step("an object mapped executable takes no frame's pages", run.is_ok() && attached == Err(Error::NoRights), format!("{run:?} {attached:?}"));
        let _ = mem::unmap_from(0, b, 1);
        let _ = prism_rt::cap::delete(obj);
    }
    let _ = prism_rt::cap::delete(frame);
}
