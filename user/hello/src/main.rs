//! `hello`: the Milestone 2 test program. Prints its node and arguments to the console it
//! was given (which may be a proxy to another node's console), then exits, or with
//! `--loop` prints a heartbeat every two seconds until it is killed.

#![no_std]
#![no_main]

extern crate alloc;

use prism_abi::console::WRITE;
use prism_abi::{PROGRAM_INFO_MAGIC, ProgramInfo, slots};
use core::sync::atomic::{AtomicU64, Ordering};

use prism_abi::Rights;
use prism_rt::{cap, ipc, mem, sys, thread};

prism_rt::entry!(main);

fn say(s: &str) {
    // Keep each message well under the proxy limit (40 words).
    for chunk in s.as_bytes().chunks(240) {
        let _ = ipc::Message::new(WRITE).bytes(chunk).call(slots::ARG0);
    }
}

fn main(_arg: u64) {
    let info = ProgramInfo::current();
    assert_eq!(info.magic, PROGRAM_INFO_MAGIC);
    let node = info.node();
    let args = info.args();
    let looping = args.split_whitespace().any(|a| a == "--loop");
    let burning = args.split_whitespace().any(|a| a == "--burn");
    if args.split_whitespace().any(|a| a == "--anon") {
        say(&match anon_test() {
            Ok(s) => alloc::format!("\r\nanon: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nanon: FAILED {s}\r\n"),
        });
        return;
    }
    let words: alloc::vec::Vec<&str> = args.split_whitespace().collect();
    if let Some(i) = words.iter().position(|a| *a == "--share-hold") {
        share_hold(words.get(i + 1).copied().unwrap_or(""), words.get(i + 2).copied().unwrap_or(""));
        return;
    }
    if let Some(i) = words.iter().position(|a| *a == "--share-steal") {
        let n = |k: usize| words.get(i + k).and_then(|w| w.parse::<u64>().ok()).unwrap_or(0);
        say(&match share_steal(n(1), n(2), words.get(i + 3).copied().unwrap_or("")) {
            Ok(s) => alloc::format!("\r\nshare-steal: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nshare-steal: FAILED {s}\r\n"),
        });
        return;
    }
    if let Some(i) = words.iter().position(|a| *a == "--share-probe") {
        let mode = words.get(i + 1).copied().unwrap_or("");
        say(&match share_probe(mode) {
            Ok(s) => alloc::format!("\r\nshare-probe: {mode} OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nshare-probe: {mode} FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--ramdisk-view") {
        say(&match ramdisk_view_test() {
            Ok(s) => alloc::format!("\r\nramdisk-view: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nramdisk-view: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--frame-sub") {
        say(&match frame_sub_test() {
            Ok(s) => alloc::format!("\r\nframe-sub: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nframe-sub: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--capslots") {
        say(&match capslots_test() {
            Ok(s) => alloc::format!("\r\ncapslots: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\ncapslots: FAILED {s}\r\n"),
        });
        return;
    }
    let tag: alloc::string::String = args.split_whitespace().filter(|a| *a != "--loop" && *a != "--burn").collect::<alloc::vec::Vec<_>>().join(" ");
    if burning {
        say(&alloc::format!("\r\nburning CPU on {node} until killed\r\n"));
        let mut x: u64 = 1;
        loop {
            // Pure computation: no syscalls, so this thread never yields voluntarily.
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            core::hint::black_box(x);
        }
    }

    say(&alloc::format!(
        "\r\nhello v2 from {node}{}{} (build {})\r\n",
        if tag.is_empty() { "" } else { ": " },
        tag,
        option_env!("PRISM_BUILD").unwrap_or("dev")
    ));
    let _ = node;
    if !looping {
        return;
    }
    let ntf = ipc::notification_create().expect("timer notification");
    let mut n = 0u64;
    loop {
        let _ = ipc::timer_set(ntf, 2000, 1);
        let _ = ipc::wait(ntf);
        n += 1;
        // Re-read the node name each time: after a migration the ProgramInfo page says
        // where we are now, while `n` keeps counting from before the move.
        let node = ProgramInfo::current().node();
        say(&alloc::format!("[{node}{}{}] alive {n} ({} s)\r\n", if tag.is_empty() { "" } else { " " }, tag, sys::uptime_ms() / 1000));
    }
}

// --- share handles belong to their badge (`hello --share-hold`, `--share-steal`) ------------
//
// sharefsd keys a share's tree ids and open handles by the badge of the caller's
// capability (procd mints it with the program's principal). `--share-hold SERVER/SHARE
// PATH` (as a service: `run share-holder`) opens a file and holds it; `--share-steal TREE
// HANDLE SERVER/SHARE` (another principal) must get EBADF for both, while its own
// connection to the same share works.

const SHAREFS: prism_abi::CapSlot = slots::ARG4;
const EBADF: u64 = 9;

/// A share call: Ok(reply words 0..3) or Err(errno).
fn share_call(m: ipc::Message) -> Result<[u64; 3], u64> {
    let r = m.call(SHAREFS).map_err(|_| 5u64)?;
    if r.label() != 0 {
        return Err(r.word(0));
    }
    Ok([r.word(0), r.word(1), r.word(2)])
}

fn share_hold(spec: &str, path: &str) {
    use prism_abi::share;
    let r = share_call(ipc::Message::new(share::CONNECT).bytes(spec.as_bytes()))
        .and_then(|t| share_call(ipc::Message::new(share::OPEN).word(t[0]).word(0).bytes(path.as_bytes())).map(|h| (t[0], h[0])));
    match r {
        Ok((tree, handle)) => say(&alloc::format!("\r\nshare-hold: tree {tree} handle {handle} open\r\n")),
        Err(e) => {
            say(&alloc::format!("\r\nshare-hold: FAILED errno {e}\r\n"));
            return;
        }
    }
    let ntf = ipc::notification_create().expect("timer notification");
    loop {
        let _ = ipc::timer_set(ntf, 60_000, 1);
        let _ = ipc::wait(ntf);
    }
}

fn share_steal(tree: u64, handle: u64, spec: &str) -> Result<alloc::string::String, alloc::string::String> {
    use prism_abi::share;
    let mut out = alloc::string::String::new();
    for (what, r) in [
        ("STAT on its tree", share_call(ipc::Message::new(share::STAT).word(tree).bytes(b""))),
        ("READ of its handle", share_call(ipc::Message::new(share::READ).word(handle).word(0).word(16))),
        ("FSTAT of its handle", share_call(ipc::Message::new(share::FSTAT).word(handle))),
        ("CLOSE of its handle", share_call(ipc::Message::new(share::CLOSE).word(handle))),
    ] {
        if r != Err(EBADF) {
            return Err(alloc::format!("{what}: {r:?}, want EBADF ({EBADF})"));
        }
        out.push_str(what);
        out.push_str(" EBADF; ");
    }
    // Its own view of the same share works.
    let own = share_call(ipc::Message::new(share::CONNECT).bytes(spec.as_bytes())).map_err(|e| alloc::format!("own CONNECT: errno {e}"))?[0];
    share_call(ipc::Message::new(share::STAT).word(own).bytes(b"")).map_err(|e| alloc::format!("own STAT: errno {e}"))?;
    if own == tree {
        return Err(alloc::format!("got the same tree id {tree} as the other principal"));
    }
    out.push_str("own tree works");
    Ok(out)
}

// Declared shares (`share define`, `[[component.share]]`): `--share-probe ro` uses the
// record `bench-ro` (folder `sample`, read-only), `--share-probe rw` the record `bench-rw`
// (folder `prismos-scratch`, writable). sharefsd must keep each to its folder and mode.
fn share_probe(mode: &str) -> Result<alloc::string::String, alloc::string::String> {
    use prism_abi::share;
    const EACCES: u64 = 13;
    const EROFS: u64 = 30;
    let expect = |what: &str, r: Result<[u64; 3], u64>, want: Result<(), u64>| -> Result<[u64; 3], alloc::string::String> {
        match (r, want) {
            (Ok(v), Ok(())) => Ok(v),
            (Err(e), Err(w)) if e == w => Ok([0; 3]),
            (r, w) => Err(alloc::format!("{what}: {r:?}, want {w:?}")),
        }
    };
    let record = if mode == "rw" { "@bench-rw" } else { "@bench-ro" };
    let tree = expect("CONNECT", share_call(ipc::Message::new(share::CONNECT).bytes(record.as_bytes())), Ok(()))?[0];
    // A legacy connection to the same share's root is another matter (shares-legacy):
    // not tried here.
    if mode == "rw" {
        let name = alloc::format!("prismos-scratch/share-probe-{}", sys::uptime_ms());
        let h = expect("OPEN to write inside", share_call(ipc::Message::new(share::OPEN).word(tree).word(share::OPEN_WRITE | share::OPEN_CREATE | share::OPEN_TRUNC).bytes(name.as_bytes())), Ok(()))?[0];
        expect("WRITE", share_call(ipc::Message::new(share::WRITE).word(h).word(0).bytes(b"probe")), Ok(()))?;
        expect("CLOSE", share_call(ipc::Message::new(share::CLOSE).word(h)), Ok(()))?;
        expect("UNLINK inside", share_call(ipc::Message::new(share::UNLINK).word(tree).word(0).bytes(name.as_bytes())), Ok(()))?;
        expect("STAT outside its folder", share_call(ipc::Message::new(share::STAT).word(tree).bytes(b"sample/hello.txt")), Err(EACCES))?;
        expect("MKDIR outside its folder", share_call(ipc::Message::new(share::MKDIR).word(tree).bytes(b"elsewhere")), Err(EACCES))?;
        expect("READDIR of the share's root", share_call(ipc::Message::new(share::READDIR).word(tree).word(0).bytes(b"")), Err(EACCES))?;
        Ok(alloc::string::String::from("(wrote and removed a file in its folder; outside it EACCES)"))
    } else {
        let st = expect("STAT inside", share_call(ipc::Message::new(share::STAT).word(tree).bytes(b"sample/hello.txt")), Ok(()))?;
        let h = expect("OPEN to read inside", share_call(ipc::Message::new(share::OPEN).word(tree).word(0).bytes(b"sample/hello.txt")), Ok(()))?[0];
        expect("READ", share_call(ipc::Message::new(share::READ).word(h).word(0).word(16)), Ok(()))?;
        expect("CLOSE", share_call(ipc::Message::new(share::CLOSE).word(h)), Ok(()))?;
        expect("OPEN to write inside (read-only)", share_call(ipc::Message::new(share::OPEN).word(tree).word(share::OPEN_WRITE | share::OPEN_CREATE).bytes(b"sample/new.txt")), Err(EROFS))?;
        expect("MKDIR inside (read-only)", share_call(ipc::Message::new(share::MKDIR).word(tree).bytes(b"sample/d")), Err(EROFS))?;
        expect("UNLINK inside (read-only)", share_call(ipc::Message::new(share::UNLINK).word(tree).word(0).bytes(b"sample/hello.txt")), Err(EROFS))?;
        expect("STAT outside its folder", share_call(ipc::Message::new(share::STAT).word(tree).bytes(b"prismos-scratch")), Err(EACCES))?;
        expect("STAT through ..", share_call(ipc::Message::new(share::STAT).word(tree).bytes(b"sample/../prismos-scratch")), Err(EACCES))?;
        Ok(alloc::format!("(read a {}-byte file; writes EROFS; outside its folder EACCES)", st[1]))
    }
}

// --- a frame capability for part of a frame (`hello --frame-sub`) -------------------------
//
// FrameSub gives pages of a frame as a capability of their own (procd hands linuxd only a
// rootfs archive's pages of the ramdisk that way): mapping through it reaches those pages,
// no page outside them, and never with more rights than the frame's capability has.

fn frame_sub_test() -> Result<alloc::string::String, alloc::string::String> {
    use prism_abi::Error;
    let (frame, va) = mem::alloc_mapped(4).map_err(|e| alloc::format!("alloc: {e:?}"))?;
    for page in 0..4u64 {
        // SAFETY: the 4 pages are mapped read-write at va.
        unsafe { core::ptr::write_volatile((va + page * 4096) as *mut u64, 0x5155_0000 + page) };
    }
    // Pages 1 and 2, read-only.
    let sub = mem::frame_sub(frame, 1, 2, Rights::READ | Rights::MAP).map_err(|e| alloc::format!("frame_sub: {e:?}"))?;
    let (_, pages) = mem::frame_info(sub).map_err(|e| alloc::format!("frame_info: {e:?}"))?;
    if pages != 2 {
        return Err(alloc::format!("the view has {pages} pages, not 2"));
    }
    let at = mem::map_frame(sub, 2, Rights::READ).map_err(|e| alloc::format!("map the view: {e:?}"))?;
    // SAFETY: two pages mapped read-only at `at`.
    let seen = unsafe { [core::ptr::read_volatile(at as *const u64), core::ptr::read_volatile((at + 4096) as *const u64)] };
    if seen != [0x5155_0001, 0x5155_0002] {
        return Err(alloc::format!("the view shows {seen:x?}, not pages 1 and 2"));
    }
    // Past its end: one page too many, or starting at its last page with two.
    let reserve = |n: u64| mem::map_frame(sub, n, Rights::READ);
    if let Ok(v) = reserve(3) {
        return Err(alloc::format!("3 pages of a 2-page view mapped at {v:#x}"));
    }
    let va2 = mem::map_frame(frame, 1, Rights::READ).map_err(|e| alloc::format!("{e:?}"))?;
    let _ = mem::unmap_from(0, va2, 1);
    match prism_rt::mem::map_into(0, sub, va2, Rights::READ, 1, 2) {
        Err(_) => {}
        Ok(()) => return Err(String::from("pages 1..3 of a 2-page view mapped")),
    }
    // Outside the frame altogether.
    match mem::frame_sub(frame, 3, 2, Rights::READ | Rights::MAP) {
        Err(Error::InvalidArgument) => {}
        r => return Err(alloc::format!("a view of pages 3..5 of a 4-page frame: {r:?}")),
    }
    // Never wider than the source: a view of the read-only view asked for RW maps read-only
    // (its capability holds READ|MAP at most).
    let sub2 = mem::frame_sub(sub, 0, 1, Rights::RW | Rights::MAP).map_err(|e| alloc::format!("frame_sub of the view: {e:?}"))?;
    match cap::identify(sub2) {
        Ok((_, r)) if !r.contains(Rights::WRITE) => {}
        r => return Err(alloc::format!("a view of a read-only view has {r:?}")),
    }
    let _ = cap::delete(sub2);
    let _ = mem::unmap_from(0, at, 2);
    let _ = cap::delete(sub);
    let _ = mem::unmap_from(0, va, 4);
    let _ = cap::delete(frame);
    Ok(alloc::string::String::from("(2 of 4 pages seen; 3 pages, pages 1..3 and a range outside the frame refused; no wider rights)"))
}

use alloc::string::String;

/// What the boot image capability procd gave shows (`ramdisk = ["ui/"]`): its ui/ files and
/// nothing like the whole image.
fn ramdisk_view_test() -> Result<String, String> {
    let (_, pages) = mem::frame_info(slots::RAMDISK).map_err(|e| alloc::format!("no ramdisk capability: {e:?}"))?;
    let va = mem::map_frame(slots::RAMDISK, pages, Rights::READ).map_err(|e| alloc::format!("map: {e:?}"))?;
    // SAFETY: `pages` pages mapped read-only at va.
    let rd = unsafe { core::slice::from_raw_parts(va as *const u8, (pages * 4096) as usize) };
    let start = (0..rd.len() / 512)
        .map(|b| b * 512)
        .find(|&at| rd.get(at + 257..at + 262) == Some(b"ustar") && prism_tar::Archive::new(&rd[at..]).entries().next().is_some_and(|e| e.name.starts_with("ui/")))
        .ok_or("no ui/ entry in the view")?;
    let archive = prism_tar::Archive::new(&rd[start..]);
    let index = archive.find("ui/index.html").map(|e| e.data.len());
    let init = archive.find("init").is_some();
    // Copied out before the unmap: the names point into the mapping.
    let names: alloc::vec::Vec<String> = archive.entries().map(|e| String::from(e.name)).collect();
    let _ = mem::unmap_from(0, va, pages);
    let Some(index) = index else { return Err(String::from("ui/index.html not in the view")) };
    if init || names.iter().any(|n| !n.starts_with("ui/")) {
        return Err(alloc::format!("the view holds more than ui/: {names:?}"));
    }
    if pages > 2048 {
        return Err(alloc::format!("the view is {pages} pages: the whole image?"));
    }
    Ok(alloc::format!("({pages} pages; ui/index.html {index} bytes; entries {})", names.join(" ")))
}

// --- capability slot limit self-test (`hello --capslots`) ---------------------------------
//
// An ordinary process has `CAP_SLOTS_DEFAULT` slots (a slot past them: OutOfSlots), and an
// explicit destination slot may lie at most `CAP_SLOT_REACH` past the ones in use (further:
// InvalidArgument), in its own table or another process's: the kernel's table never grows
// to a far slot at once. A child it creates never gets more slots than it has itself.

fn capslots_test() -> Result<alloc::string::String, alloc::string::String> {
    use prism_abi::{CAP_SLOTS_DEFAULT, CAP_SLOTS_MAX, Error, ProcFlags};
    let me = slots::SELF_PROCESS;
    let far = 0xF_FFFF;
    // Past the default limit: no such slot here.
    match cap::copy(0, me, far, Rights::READ) {
        Err(Error::OutOfSlots) => {}
        r => return Err(alloc::format!("copy to own slot {far:#x}: {r:?}, want OutOfSlots")),
    }
    match cap::mint(0, me, far, Rights::READ, 7) {
        Err(Error::OutOfSlots) | Err(Error::NoRights) => {}
        r => return Err(alloc::format!("mint to own slot {far:#x}: {r:?}")),
    }
    // Within the limit, but far past the slots in use: refused, the table does not grow to it.
    let beyond = 20_000;
    match cap::copy(0, me, beyond, Rights::READ) {
        Err(Error::InvalidArgument) => {}
        r => return Err(alloc::format!("copy to own slot {beyond}: {r:?}, want InvalidArgument")),
    }
    match cap::copy(0, me, CAP_SLOTS_DEFAULT as u32, Rights::READ) {
        Err(Error::OutOfSlots) => {}
        r => return Err(alloc::format!("copy to slot {CAP_SLOTS_DEFAULT}: {r:?}, want OutOfSlots")),
    }
    // A slot a little past the used ones is fine.
    let near = 1000;
    let got = cap::copy(0, me, near, Rights::READ).map_err(|e| alloc::format!("copy to slot {near}: {e:?}"))?;
    let _ = cap::delete(got);
    // Another process's table: the same rules, and the creator may not ask for more than the most.
    let child = thread::process_create(ProcFlags::empty()).map_err(|e| alloc::format!("process_create: {e:?}"))?;
    let r = cap::copy(child, me, far, Rights::READ);
    let _ = thread::process_destroy(child);
    let _ = cap::delete(child);
    if r != Err(Error::OutOfSlots) {
        return Err(alloc::format!("copy to a child's slot {far:#x}: {r:?}, want OutOfSlots"));
    }
    // A child never gets more slots than its creator (we have the default).
    for ask in [CAP_SLOTS_MAX, CAP_SLOTS_MAX + 1, CAP_SLOTS_DEFAULT + 1] {
        match thread::process_create_with_slots(ProcFlags::empty(), ask) {
            Err(Error::InvalidArgument) => {}
            r => return Err(alloc::format!("process_create with {ask} slots (ours: {CAP_SLOTS_DEFAULT}): {r:?}, want InvalidArgument")),
        }
    }
    let small = thread::process_create_with_slots(ProcFlags::empty(), 8192).map_err(|e| alloc::format!("process_create with 8192 slots: {e:?}"))?;
    // Past its limit; within it but far past its (empty) table; near.
    let past = cap::copy(small, me, 8192, Rights::READ);
    let far_small = cap::copy(small, me, 6000, Rights::READ);
    let near_small = cap::copy(small, me, 3, Rights::READ);
    let _ = thread::process_destroy(small);
    let _ = cap::delete(small);
    if past != Err(Error::OutOfSlots) {
        return Err(alloc::format!("copy to slot 8192 of a child with 8192 slots: {past:?}, want OutOfSlots"));
    }
    if far_small != Err(Error::InvalidArgument) {
        return Err(alloc::format!("copy to slot 6000 of an empty child: {far_small:?}, want InvalidArgument"));
    }
    near_small.map_err(|e| alloc::format!("copy into the small child: {e:?}"))?;
    // Fill our own table: it ends at the default.
    let mut made = alloc::vec::Vec::new();
    let end = loop {
        match cap::copy(0, me, 0, Rights::READ) {
            Ok(s) => made.push(s),
            Err(e) => break e,
        }
        if made.len() as u64 > CAP_SLOTS_DEFAULT {
            break Error::InvalidArgument;
        }
    };
    let highest = made.iter().copied().max().unwrap_or(0);
    for s in &made {
        let _ = cap::delete(*s);
    }
    if end != Error::OutOfSlots || highest as u64 != CAP_SLOTS_DEFAULT - 1 {
        return Err(alloc::format!("filling the table: stopped with {end:?} at slot {highest}, want OutOfSlots at {}", CAP_SLOTS_DEFAULT - 1));
    }
    Ok(alloc::format!("(far slot refused; {} slots filled, the last {highest})", made.len()))
}

// --- anonymous memory self-test (`hello --anon`) ------------------------------------------
//
// Step 1 of docs/proposals/2026-11-16-forked-memory.md: an AnonMem object mapped twice
// (as linuxd maps a program's memory and its mirror), untouched, then three threads on
// all CPUs racing to touch the same pages through both mappings. Every page must end with
// one frame (the increments of all three threads land in the same word), the object must
// hold exactly the pages touched and charge the pool exactly that, and everything must
// return to the pool when the object goes.

const ANON_PAGES: u64 = 256;
const ANON_ROUNDS: u64 = 4;
static ANON_VA: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static ANON_DONE: AtomicU64 = AtomicU64::new(0);
static ANON_READY: AtomicU64 = AtomicU64::new(0);
static ANON_GO: AtomicU64 = AtomicU64::new(0);

fn anon_bump(base: u64, reverse: bool) {
    for round in 0..ANON_ROUNDS {
        for k in 0..ANON_PAGES {
            let i = if reverse ^ (round % 2 == 1) { ANON_PAGES - 1 - k } else { k };
            // SAFETY: the page lies in a live read-write mapping of the object.
            let word = unsafe { &*((base + i * 4096) as *const AtomicU64) };
            word.fetch_add(1, Ordering::SeqCst);
        }
    }
}

extern "C" fn anon_worker(which: u64) -> ! {
    ANON_READY.fetch_add(1, Ordering::Release);
    while ANON_GO.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    anon_bump(ANON_VA[which as usize].load(Ordering::Acquire), which == 1);
    ANON_DONE.fetch_add(1, Ordering::Release);
    sys::thread_exit()
}

fn anon_test() -> Result<alloc::string::String, alloc::string::String> {
    use alloc::format;
    let e = |what: &str, err: prism_abi::Error| format!("{what}: {err:?}");
    let a = mem::reserve_va(ANON_PAGES + 64);
    let b = mem::reserve_va(ANON_PAGES);
    ANON_VA[0].store(a, Ordering::Release);
    ANON_VA[1].store(b, Ordering::Release);
    // Threads first, held at the start line: their stacks come from the pool too.
    thread::spawn(anon_worker, 0).map_err(|x| e("spawn", x))?;
    thread::spawn(anon_worker, 1).map_err(|x| e("spawn", x))?;
    while ANON_READY.load(Ordering::Acquire) < 2 {
        sys::yield_now();
    }
    // A budget of its own: the process's pool is shared with programs starting meanwhile.
    let pool = mem::pool_split(slots::MEMORY_POOL, 1024).map_err(|x| e("pool split", x))?;
    let pool_before = mem::pool_remaining_in(pool).map_err(|x| e("pool", x))?;
    let obj = mem::anon_create(pool, ANON_PAGES + 64).map_err(|x| e("create", x))?;
    mem::map_into(0, obj, a, Rights::RW, 0, ANON_PAGES).map_err(|x| e("map a", x))?;
    mem::map_into(0, obj, b, Rights::RW, 0, ANON_PAGES).map_err(|x| e("map b", x))?;
    // Mapping over a lazily mapped range is refused even where no page is present.
    if mem::map_into(0, obj, a + 4096, Rights::RW, 0, 1).is_ok() {
        return Err(format!("a second map over an untouched anonymous page was accepted"));
    }
    let (present, pages, fills0, _) = mem::anon_stats(obj).map_err(|x| e("stats", x))?;
    let pool_mapped = mem::pool_remaining_in(pool).map_err(|x| e("pool", x))?;
    if present != 0 || pages != ANON_PAGES + 64 || pool_mapped != pool_before {
        return Err(format!("after map: {present} present of {pages}, pool {pool_before} -> {pool_mapped}"));
    }
    let started = sys::uptime_ms();
    ANON_GO.store(1, Ordering::Release);
    anon_bump(a, false);
    while ANON_DONE.load(Ordering::Acquire) < 2 {
        sys::yield_now();
    }
    let took = sys::uptime_ms() - started;
    for i in 0..ANON_PAGES {
        // SAFETY: both mappings are live; the pages hold u64 counters at offset 0.
        let (va, vb) = unsafe { (*((a + i * 4096) as *const u64), *((b + i * 4096) as *const u64)) };
        if va != 3 * ANON_ROUNDS || vb != va {
            return Err(format!("page {i}: {va} through a, {vb} through b (want {} in both: one frame per page)", 3 * ANON_ROUNDS));
        }
        // The rest of the page reads zero.
        let rest = unsafe { core::slice::from_raw_parts((a + i * 4096 + 8) as *const u8, 4088) };
        if rest.iter().any(|&x| x != 0) {
            return Err(format!("page {i} is not zero beyond its counter"));
        }
        let (pa, _) = mem::query(0, a + i * 4096).map_err(|x| e("query a", x))?;
        let (pb, _) = mem::query(0, b + i * 4096).map_err(|x| e("query b", x))?;
        if pa != pb {
            return Err(format!("page {i}: {pa:#x} through a, {pb:#x} through b"));
        }
    }
    let (present, _, fills, _) = mem::anon_stats(obj).map_err(|x| e("stats", x))?;
    let pool_used = pool_before - mem::pool_remaining_in(pool).map_err(|x| e("pool", x))?;
    if present != ANON_PAGES || pool_used != ANON_PAGES {
        return Err(format!("after the race: {present} pages present, {pool_used} charged (want {ANON_PAGES} each)"));
    }
    // Pages a record still maps are not decommitted.
    if mem::anon_decommit(obj, 0, 16) != Err(prism_abi::Error::Busy) {
        return Err(format!("decommit of mapped pages was not refused"));
    }
    // A copy into a second object (a fork's eager copy) holds the same bytes in frames
    // of its own, charged to its pool.
    let obj2 = mem::anon_create(pool, ANON_PAGES).map_err(|x| e("create 2", x))?;
    let copied = mem::anon_copy(obj2, obj, 0, ANON_PAGES).map_err(|x| e("copy", x))?;
    let d = mem::reserve_va(ANON_PAGES);
    mem::map_into(0, obj2, d, Rights::RW, 0, ANON_PAGES).map_err(|x| e("map d", x))?;
    let (v9, d9) = unsafe { (*((d + 9 * 4096) as *const u64), *((a + 9 * 4096) as *const u64)) };
    let (pd, _) = mem::query(0, d + 9 * 4096).map_err(|x| e("query d", x))?;
    let (pa9, _) = mem::query(0, a + 9 * 4096).map_err(|x| e("query a", x))?;
    let used2 = pool_before - mem::pool_remaining_in(pool).map_err(|x| e("pool", x))?;
    if copied != ANON_PAGES || v9 != d9 || pd == pa9 || used2 != 2 * ANON_PAGES {
        return Err(format!("copy: {copied} pages, page 9 {v9} vs {d9}, frames {pd:#x} vs {pa9:#x}, {used2} charged"));
    }
    mem::unmap_from(0, d, ANON_PAGES).map_err(|x| e("unmap d", x))?;
    cap::delete(obj2).map_err(|x| e("delete 2", x))?;
    // A read-only mapping of untouched pages reads zeros (and fills them).
    let c = a + ANON_PAGES * 4096;
    mem::map_into(0, obj, c, Rights::READ, ANON_PAGES, 2).map_err(|x| e("map c", x))?;
    let z = unsafe { *((c + 4096) as *const u64) };
    let (present_c, ..) = mem::anon_stats(obj).map_err(|x| e("stats", x))?;
    if z != 0 || present_c != ANON_PAGES + 1 {
        return Err(format!("read-only touch: read {z}, {present_c} present"));
    }
    // Unmapping (touched and untouched pages alike) keeps the pages in the object.
    mem::unmap_from(0, c, 2).map_err(|x| e("unmap c", x))?;
    mem::unmap_from(0, a, ANON_PAGES).map_err(|x| e("unmap a", x))?;
    mem::map_into(0, obj, a, Rights::RW, 0, ANON_PAGES).map_err(|x| e("map a again", x))?;
    let again = unsafe { *((a + 7 * 4096) as *const u64) };
    if again != 3 * ANON_ROUNDS {
        return Err(format!("after unmap and map: page 7 holds {again}"));
    }
    // A partial unmap splits the record: the rest stays mapped.
    mem::unmap_from(0, b + 16 * 4096, 16).map_err(|x| e("unmap part of b", x))?;
    let tail = unsafe { *((b + 40 * 4096) as *const u64) };
    if tail != 3 * ANON_ROUNDS {
        return Err(format!("after a partial unmap: page 40 holds {tail}"));
    }
    mem::unmap_from(0, b, 16).map_err(|x| e("unmap b head", x))?;
    mem::unmap_from(0, b + 32 * 4096, ANON_PAGES - 32).map_err(|x| e("unmap b tail", x))?;
    mem::unmap_from(0, a, ANON_PAGES).map_err(|x| e("unmap a", x))?;
    // Nothing maps the object now: its pages go, and read zero when mapped again.
    let freed = mem::anon_decommit(obj, 0, ANON_PAGES + 64).map_err(|x| e("decommit", x))?;
    let pool_freed = mem::pool_remaining_in(pool).map_err(|x| e("pool", x))?;
    mem::map_into(0, obj, a, Rights::RW, 0, ANON_PAGES).map_err(|x| e("map a after decommit", x))?;
    let zero = unsafe { *((a + 7 * 4096) as *const u64) };
    mem::unmap_from(0, a, ANON_PAGES).map_err(|x| e("unmap a", x))?;
    if freed != ANON_PAGES + 1 || pool_freed != pool_before || zero != 0 {
        return Err(format!("decommit: {freed} freed (want {}), pool {pool_freed} of {pool_before}, page 7 then read {zero}", ANON_PAGES + 1));
    }
    cap::delete(obj).map_err(|x| e("delete", x))?;
    let pool_after = mem::pool_remaining_in(pool).map_err(|x| e("pool", x))?;
    if pool_after != pool_before {
        return Err(format!("pool {pool_before} before, {pool_after} after the object went"));
    }
    Ok(format!("({ANON_PAGES} pages, 3 threads x {ANON_ROUNDS} rounds through 2 mappings in {took} ms; {} kernel fills; pool back to {pool_after})", fills - fills0))
}
