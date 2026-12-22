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
        say(&match anon_test().and_then(|a| anon_fork_test().map(|b| alloc::format!("{a}; fork: {b}"))).and_then(|a| anon_attach_test().map(|c| alloc::format!("{a}; attach: {c}"))) {
            Ok(s) => alloc::format!("\r\nanon: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nanon: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--va-wrap") {
        say(&match va_wrap() {
            Ok(s) => alloc::format!("\r\nva-wrap: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nva-wrap: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--heap-partial") {
        say(&match heap_partial() {
            Ok(s) => alloc::format!("\r\nheap-partial: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nheap-partial: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--wx-cache") {
        say(&match wx_cache() {
            Ok(s) => alloc::format!("\r\nwx-cache: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nwx-cache: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--net-owner") {
        say(&match net_owner() {
            Ok(s) => alloc::format!("\r\nnet-owner: {s}\r\nnet-owner: OK\r\n"),
            Err(s) => alloc::format!("\r\nnet-owner: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--ro-frames") {
        say(&match ro_frames() {
            Ok(s) => alloc::format!("\r\nro-frames: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nro-frames: FAILED {s}\r\n"),
        });
        return;
    }
    if let Some(home) = args.split_whitespace().skip_while(|a| *a != "--watch-evict").nth(1) {
        say(&match watch_evict(home) {
            Ok(s) => alloc::format!("\r\nwatch-evict: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nwatch-evict: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--devmem-probe") {
        say(&alloc::format!("\r\n{}\r\n", devmem_probe()));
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
    if args.split_whitespace().any(|a| a == "--zfs-ro") {
        say(&match zfs_ro_probe() {
            Ok(s) => alloc::format!("\r\nzfs-ro: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nzfs-ro: FAILED {s}\r\n"),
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
    if args.split_whitespace().any(|a| a == "--chains") {
        say(&match chains_test() {
            Ok(s) => alloc::format!("\r\nchains: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nchains: FAILED {s}\r\n"),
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
    if args.split_whitespace().any(|a| a == "--diag") {
        say(&match diag_test() {
            Ok(s) => alloc::format!("\r\ndiag: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\ndiag: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--run-as") {
        say(&match run_as_test() {
            Ok(s) => alloc::format!("\r\nrun-as: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nrun-as: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--kernel-budget") {
        say(&match kernel_budget_test() {
            Ok(s) => alloc::format!("\r\nkernel-budget: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nkernel-budget: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--spawn") {
        let r = thread::process_create(prism_abi::ProcFlags::empty());
        say(&alloc::format!("\r\nspawn: {}\r\n", match r {
            Ok(_) => String::from("a process was created"),
            Err(e) => alloc::format!("refused ({e:?})"),
        }));
        return;
    }
    if args.split_whitespace().any(|a| a == "--exhaust") {
        // Notifications until the budget refuses one: the program fails alone.
        let mut n = 0u64;
        let why = loop {
            match ipc::notification_create() {
                Ok(_) => n += 1,
                Err(e) => break alloc::format!("{e:?}"),
            }
            if n >= 10_000_000 {
                break String::from("no limit reached");
            }
        };
        say(&alloc::format!("\r\nexhaust: {n} notifications, then {why}\r\n"));
        return;
    }
    if args.split_whitespace().any(|a| a == "--timers") {
        say(&match timers_test() {
            Ok(s) => alloc::format!("\r\ntimers: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\ntimers: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--foreign-regs") {
        say(&match foreign_regs_test() {
            Ok(s) => alloc::format!("\r\nforeign-regs: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nforeign-regs: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--console-steal") {
        say(&match console_steal() {
            Ok(s) => alloc::format!("\r\nconsole-steal: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nconsole-steal: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--gpu-steal") {
        say(&match gpu_steal() {
            Ok(s) => alloc::format!("\r\ngpu-steal: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\ngpu-steal: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--detect-steal") {
        say(&match detect_steal() {
            Ok(s) => alloc::format!("\r\ndetect-steal: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\ndetect-steal: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--export-import") {
        say(&match export_import_test() {
            Ok(s) => alloc::format!("\r\nexport-import: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nexport-import: FAILED {s}\r\n"),
        });
        return;
    }
    if args.split_whitespace().any(|a| a == "--usercopy-race") {
        say(&match usercopy_race_test() {
            Ok(s) => alloc::format!("\r\nusercopy-race: OK {s}\r\n"),
            Err(s) => alloc::format!("\r\nusercopy-race: FAILED {s}\r\n"),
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
    // What init alone asks (the takeover of a ZFS pool and the list of pools: review 4,
    // M4) is refused to a workload, whatever it puts in the request.
    for (what, r) in [
        ("TAKEOVER", share_call(ipc::Message::new(share::TAKEOVER).word(1).word(1).word(share::TAKEOVER_NOW).bytes(b"host"))),
        ("TAKEOVER for the next mount", share_call(ipc::Message::new(share::TAKEOVER).word(1).word(1).word(share::TAKEOVER_AT_MOUNT).bytes(b"host"))),
        ("POOLS", share_call(ipc::Message::new(share::POOLS))),
    ] {
        if r.is_ok() {
            return Err(alloc::format!("{what}: answered to a workload ({r:?})"));
        }
        out.push_str(what);
        out.push_str(" refused; ");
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

// casd watches (`--watch-evict <home>`, the `watch-evict` workload, review of 58cd581): a
// capability that is not a notification is refused; and a principal at its limit of
// watches loses the one read longest ago, not its oldest: a watch a running program reads
// outlives the many left behind by programs that ended (made here and never read).
fn watch_evict(home: &str) -> Result<alloc::string::String, alloc::string::String> {
    const LIMIT: usize = 2048;
    let s = prism_store::Store(slots::ARG6);
    let dir = alloc::format!("{home}/w");
    let _ = s.mkdir(home);
    let _ = s.mkdir(&dir);
    let mut out = alloc::string::String::new();
    let (frame, _) = mem::alloc_mapped(1).map_err(|e| alloc::format!("frame: {e:?}"))?;
    match s.watch(&dir, frame, 1) {
        Ok(_) => return Err(alloc::string::String::from("a frame was taken as the notification")),
        Err(e) => out.push_str(&alloc::format!("a frame refused ({}); ", e.msg)),
    }
    let ntf = ipc::notification_create().map_err(|e| alloc::format!("notification: {e:?}"))?;
    let give = || cap::copy(0, ntf, 0, Rights::SEND).map_err(|e| alloc::format!("copy: {e:?}"));
    // The live one, made first and read now and then.
    let live = s.watch(&dir, give()?, 1).map_err(|e| alloc::format!("watch: {}", e.msg))?;
    let mut left = alloc::vec::Vec::new();
    for i in 0..LIMIT {
        left.push(s.watch(&dir, give()?, 2).map_err(|e| alloc::format!("watch {i}: {}", e.msg))?);
        if i % 256 == 0 {
            s.watch_read(live).map_err(|e| alloc::format!("the live watch, after {i} more: {}", e.msg))?;
        }
    }
    s.put(&[], Some(&alloc::format!("{dir}/f")), true, b"x").map_err(|e| alloc::format!("put: {}", e.msg))?;
    let r = s.watch_read(live);
    for w in left {
        let _ = s.unwatch(w);
    }
    let _ = s.unwatch(live);
    match r {
        Ok((n, _)) if n.iter().any(|(_, name)| name == "f") => out.push_str(&alloc::format!("the live watch kept after {LIMIT} more, and told of f")),
        Ok((n, _)) => return Err(alloc::format!("the live watch kept but not told of f: {n:?}")),
        Err(e) => return Err(alloc::format!("the live watch was dropped ({}): the oldest went, not the one read longest ago", e.msg)),
    }
    Ok(out)
}

// W^X across mappings (`--wx-cache`, the `wx-cache` workload, a `jit = true` program: it
// may map memory executable in itself, never writable and executable at once). The
// kernel checks a writable map against a cache of the space's executable frame ranges
// (`exec_ranges`, e193da6) and an executable map against every record: each way the
// executable records change (map, split by a partial unmap, protect, a view of the
// frame, a lazy unmap whose shootdown is still to come) must leave a writable map of the
// same pages refused while any executable mapping of them may still be used.
fn wx_cache() -> Result<alloc::string::String, alloc::string::String> {
    use prism_abi::Error;
    const N: u64 = 4;
    let rx = Rights::READ | Rights::EXEC;
    let rw = Rights::READ | Rights::WRITE;
    let f = mem::alloc_frames(N).map_err(|e| alloc::format!("frame: {e:?}"))?;
    let mut out = alloc::string::String::new();
    fn step_in(out: &mut alloc::string::String, what: &str, got: prism_abi::Result<()>, want: Option<Error>) -> Result<(), alloc::string::String> {
        match (got, want) {
            (Ok(()), None) => out.push_str(&alloc::format!("{what} mapped; ")),
            (Err(e), Some(w)) if e == w => out.push_str(&alloc::format!("{what} refused; ")),
            (got, want) => return Err(alloc::format!("{out}{what}: got {got:?}, wanted {}", want.map_or(alloc::string::String::from("a mapping"), |w| alloc::format!("{w:?}")))),
        }
        Ok(())
    }
    // The control: what is written through one mapping runs through another, one after
    // the other (`ret`, and the caller sees it return).
    let w = mem::reserve_va(N);
    mem::map_into(0, f, w, rw, 0, N).map_err(|e| alloc::format!("first writable map: {e:?}"))?;
    // SAFETY: w maps N writable pages of f.
    unsafe { (w as *mut u8).write_volatile(0xC3) };
    mem::unmap_from(0, w, N).map_err(|e| alloc::format!("unmap: {e:?}"))?;
    let x = mem::reserve_va(N);
    mem::map_into(0, f, x, rx, 0, N).map_err(|e| alloc::format!("executable map: {e:?}"))?;
    // SAFETY: x maps f executable, and its first byte is `ret`.
    unsafe { core::mem::transmute::<u64, extern "C" fn()>(x)() };
    out.push_str("written then run; ");
    // Executable first, then writable (the cache).
    let b = mem::reserve_va(N);
    step_in(&mut out, "all of F writable beside its executable map", mem::map_into(0, f, b, rw, 0, N), Some(Error::NoRights))?;
    step_in(&mut out, "one page of F writable", mem::map_into(0, f, b + 2 * 4096, rw, 2, 1), Some(Error::NoRights))?;
    // Ranges past the frame's end, and offsets or counts whose sums wrap, are refused as
    // such (InvalidArgument), never mapped beside the executable map unchecked.
    for (what, offset, count) in [
        ("pages 3..5 of a 4-page F", 3, 2),
        ("page 4 of a 4-page F", 4, 1),
        ("no pages of F", 0, 0),
        ("F from page u64::MAX - 1", u64::MAX - 1, 4),
        ("u64::MAX pages of F from page 2", 2, u64::MAX),
        ("2^52 pages of F (a byte count that wraps)", 0, 1 << 52),
    ] {
        step_in(&mut out, what, mem::map_into(0, f, b, rw, offset, count), Some(Error::InvalidArgument))?;
    }
    let view = mem::frame_sub(f, 1, 2, Rights::READ | Rights::WRITE | Rights::MAP).map_err(|e| alloc::format!("view: {e:?}"))?;
    step_in(&mut out, "pages 1..3 of a 2-page view (its own count, not F's)", mem::map_into(0, view, b, rw, 1, 2), Some(Error::InvalidArgument))?;
    let _ = cap::delete(view);
    // A partial unmap splits the executable record: the rest stays executable.
    mem::unmap_from(0, x, 2).map_err(|e| alloc::format!("partial unmap: {e:?}"))?;
    step_in(&mut out, "the executable piece's pages writable", mem::map_into(0, f, b + 2 * 4096, rw, 2, 2), Some(Error::NoRights))?;
    step_in(&mut out, "the unmapped piece's pages writable", mem::map_into(0, f, b, rw, 0, 2), None)?;
    mem::unmap_from(0, b, 2).map_err(|e| alloc::format!("unmap: {e:?}"))?;
    // Protect takes EXEC away: the pages may then be writable elsewhere.
    mem::protect(0, x + 2 * 4096, 2, Rights::READ, false).map_err(|e| alloc::format!("protect: {e:?}"))?;
    step_in(&mut out, "the piece's pages writable once it is read-only", mem::map_into(0, f, b + 2 * 4096, rw, 2, 2), None)?;
    mem::unmap_from(0, b + 2 * 4096, 2).map_err(|e| alloc::format!("unmap: {e:?}"))?;
    mem::unmap_from(0, x + 2 * 4096, 2).map_err(|e| alloc::format!("unmap: {e:?}"))?;
    // A view of F is F.
    let x = mem::reserve_va(N);
    mem::map_into(0, f, x, rx, 0, N).map_err(|e| alloc::format!("executable map: {e:?}"))?;
    let view = mem::frame_sub(f, 1, 2, Rights::READ | Rights::WRITE | Rights::MAP).map_err(|e| alloc::format!("view: {e:?}"))?;
    step_in(&mut out, "a view of F writable", mem::map_into(0, view, b, rw, 0, 2), Some(Error::NoRights))?;
    mem::unmap_from(0, x, N).map_err(|e| alloc::format!("unmap: {e:?}"))?;
    // Writable first, then executable (every record is walked).
    mem::map_into(0, view, b, rw, 0, 2).map_err(|e| alloc::format!("the view writable once nothing runs from F: {e:?}"))?;
    step_in(&mut out, "F executable beside a writable view", mem::map_into(0, f, x, rx, 0, N), Some(Error::NoRights))?;
    mem::unmap_from(0, b, 2).map_err(|e| alloc::format!("unmap: {e:?}"))?;
    let _ = cap::delete(view);
    // A lazy unmap: until its shootdown another CPU may still run from the old entries.
    mem::map_into(0, f, x, rx, 0, N).map_err(|e| alloc::format!("executable map: {e:?}"))?;
    mem::unmap_lazy(0, x, N).map_err(|e| alloc::format!("lazy unmap: {e:?}"))?;
    step_in(&mut out, "F writable after a lazy unmap of its executable map", mem::map_into(0, f, b, rw, 0, N), Some(Error::NoRights))?;
    mem::flush(0).map_err(|e| alloc::format!("flush: {e:?}"))?;
    step_in(&mut out, "F writable after the shootdown", mem::map_into(0, f, b, rw, 0, N), None)?;
    mem::unmap_from(0, b, N).map_err(|e| alloc::format!("unmap: {e:?}"))?;
    let _ = cap::delete(f);
    Ok(out)
}

// The node's sockets (`--net-owner`, the `net-owner` workload; review 4, H3): a program that
// may only connect out from the node's address shares netd's table of the node's sockets
// with every other such program and with the machine's services, and a handle is an index
// in it. It must reach the sockets it made and no other.
//
// The other program is pkgd: the test points it at an address nothing answers on and asks
// it to install, and its connection stays in the table until it gives up. This program is
// shown it in netd's list of connections (`net::VIFS`, a diagnostic any caller may read), and asks for its
// state and its peer by its handle; then it says what it found.
fn net_owner() -> Result<alloc::string::String, alloc::string::String> {
    use alloc::string::String;
    use prism_abi::net;
    let call = |m: ipc::Message| m.call(slots::ARG1).map_err(|_| String::from("netd does not answer"));
    let there = |h: u64| -> Result<bool, String> {
        let r = call(ipc::Message::new(net::TCP_READY).word(h))?;
        Ok(r.label() == 0 && r.word(0) != net::READY_ERROR)
    };
    // The node's connections, as netd lists them: their handles.
    let listed = || -> Result<alloc::vec::Vec<u64>, String> {
        let r = call(ipc::Message::new(net::VIFS))?;
        let mut buf = [0u8; net::MAX_BYTES];
        let n = r.bytes_at(0, &mut buf);
        Ok(core::str::from_utf8(&buf[..n]).unwrap_or("").lines().filter_map(|l| l.strip_prefix("tcp node ")?.split(' ').next()?.parse().ok()).collect())
    };
    let ntf = ipc::notification_create().map_err(|_| String::from("no notification"))?;
    let pause = |ms: u64| {
        let _ = ipc::timer_set(ntf, ms, 1);
        let _ = ipc::wait(ntf);
    };
    // Its own connection (to QEMU's gateway; nothing need answer) is its own.
    let r = call(ipc::Message::new(net::TCP_CONNECT).word(0x0a00_0202).word(9))?;
    if r.label() != 0 {
        return Err(alloc::format!("its own connect: {}", r.label()));
    }
    let own = r.word(0);
    if !there(own)? {
        return Err(alloc::format!("its own socket {own} is not reached"));
    }
    // A listener is not its to accept from, whoever's it is (it may not listen).
    let accept = call(ipc::Message::new(net::TCP_ACCEPT).word(own))?.label();
    let r = call(ipc::Message::new(net::TCP_CLOSE).word(own))?;
    if r.label() != 0 {
        return Err(alloc::format!("closing its own socket {own}: {}", r.label()));
    }
    for _ in 0..50 {
        if listed()?.is_empty() {
            break;
        }
        pause(100);
    }
    say("\r\nnet-owner: watching\r\n");
    // Another program's connection appears: asked for by its handle while it is there.
    let (mut seen, mut reached, mut polls) = (alloc::vec::Vec::new(), alloc::vec::Vec::new(), 0);
    for _ in 0..600 {
        let now = listed()?;
        for &h in &now {
            if !seen.contains(&h) {
                seen.push(h);
            }
            let peer = call(ipc::Message::new(net::TCP_PEER).word(h))?.label() == 0;
            if (there(h)? || peer) && !reached.contains(&h) {
                reached.push(h);
            }
        }
        if !seen.is_empty() {
            polls += 1;
            if now.is_empty() || polls >= 300 {
                break;
            }
        }
        pause(100);
    }
    if seen.is_empty() {
        return Err(String::from("no other program's connection appeared in a minute: nothing was tested"));
    }
    if !reached.is_empty() {
        return Err(alloc::format!("another program's connections {reached:?} answer to their handles"));
    }
    if accept != 3 {
        return Err(alloc::format!("accept by a program that may not listen: {accept}, not 3"));
    }
    Ok(alloc::format!("another program's connections {seen:?} do not answer to their handles; its own ({own}) did"))
}

// MemMap rights (`--ro-frames`, the `ro-frames` workload): a read-only view of a frame
// (FrameSub READ|MAP) where a service must write into the caller's frame. The kernel
// mapped it read-only for the service, which then died writing it; now the map is refused
// and the service answers with an error. Asked of the store (casd READ_FRAME) and of
// procd (PIPE_SHARE writes the pipe's header), each followed by a call that must still be
// served.
fn ro_frames() -> Result<alloc::string::String, alloc::string::String> {
    use prism_abi::{link, store};
    let (frame, va) = mem::alloc_mapped(1).map_err(|e| alloc::format!("frame: {e:?}"))?;
    let view = || mem::frame_sub(frame, 0, 1, Rights::READ | Rights::MAP).map_err(|e| alloc::format!("view: {e:?}"));
    let mut out = alloc::string::String::new();
    out.push_str(&lazy_frames()?);
    // The store.
    let s = prism_store::Store(slots::ARG6);
    let id = s.create(&["ro-frames"], None, false).map_err(|e| alloc::format!("create: {}", e.msg))?;
    let (h, _) = s.open(id, store::OPEN_WRITE).map_err(|e| alloc::format!("open: {}", e.msg))?;
    s.write(h, 0, b"sixteen bytes ok").map_err(|e| alloc::format!("write: {}", e.msg))?;
    match s.read_frame(h, 0, 16, view()?, 0) {
        Ok(n) => return Err(alloc::format!("the store read {n} bytes into a read-only view")),
        Err(e) => out.push_str(&alloc::format!("store: a read-only view refused ({}); ", e.msg)),
    }
    let n = s.read_frame(h, 0, 16, frame, 0).map_err(|e| alloc::format!("the store after the refusal: {}", e.msg))?;
    // SAFETY: the frame is mapped here, one page.
    if n != 16 || unsafe { core::slice::from_raw_parts(va as *const u8, 16) } != b"sixteen bytes ok" {
        return Err(alloc::format!("the store read {n} bytes into the frame, not the 16 written"));
    }
    out.push_str("the frame read; ");
    // Review 4, H1: a place in the frame whose sum with the length wraps is refused (it
    // passed the test in a build without overflow checks, and stopped the store in one
    // with them), and the store reads on.
    match s.read_frame(h, 0, 4096, frame, usize::MAX - 2047) {
        Ok(n) => return Err(alloc::format!("the store read {n} bytes at a place past the end of the address space")),
        Err(e) => out.push_str(&alloc::format!("store: a wrapping place refused ({}); ", e.msg)),
    }
    if s.read_frame(h, 0, 16, frame, 0).map_err(|e| alloc::format!("the store after the wrapping place: {}", e.msg))? != 16 {
        return Err(alloc::string::String::from("the store read short after the wrapping place"));
    }
    // Review 4, M7: a write whose offset and length sum past 2^64 is refused (the pool
    // added them unchecked: the store stopped in a build that checks), and the store
    // writes and reads on.
    match s.write(h, u64::MAX - 15, &[0u8; 32]) {
        Ok(_) => return Err(alloc::string::String::from("the store took a write that ends past 2^64")),
        Err(e) => out.push_str(&alloc::format!("store: a write past 2^64 refused ({}); ", e.msg)),
    }
    match s.write(h, 1 << 63, b"x") {
        Ok(_) => return Err(alloc::string::String::from("the store took a write at 2^63")),
        Err(e) if e.errno == 27 => {}
        Err(e) => return Err(alloc::format!("a write at 2^63: {} ({}), want EFBIG", e.msg, e.errno)),
    }
    s.write(h, 16, b"!").map_err(|e| alloc::format!("the store after the write past 2^64: {}", e.msg))?;
    if s.read_frame(h, 0, 17, frame, 0).map_err(|e| alloc::format!("the store after the write past 2^64: {}", e.msg))? != 17 {
        return Err(alloc::string::String::from("the store read short after the write past 2^64"));
    }
    let _ = s.close(h);
    let _ = s.delete(id);
    // Review 4, M6: a handle opened to append writes at the end whatever offset the
    // request names, and the quota is asked about the end too. (It was asked about the
    // named offset: "at 0" of no more than the file held grew it past any quota.) Two
    // MiB, offered at 0 each time: all of it under the default quota, and no more than
    // the quota when the harness has set this account's to 1 MiB.
    let log = s.create(&["ro-frames"], None, false).map_err(|e| alloc::format!("create: {}", e.msg))?;
    let (lh, _) = s.open(log, store::OPEN_WRITE | store::OPEN_APPEND).map_err(|e| alloc::format!("open to append: {}", e.msg))?;
    let piece = [0x61u8; store::MAX_BYTES];
    let mut taken = 0u64;
    let mut stopped = None;
    while taken < 2 << 20 {
        match s.write_small(lh, 0, &piece) {
            Ok(_) => taken += piece.len() as u64,
            Err(e) => {
                stopped = Some(e);
                break;
            }
        }
    }
    let size = s.stat(log).map(|n| n.size).unwrap_or(0);
    let _ = s.close(lh);
    let _ = s.delete(log);
    match stopped {
        _ if size != taken => return Err(alloc::format!("an appending handle took {taken} bytes and its file holds {size}")),
        Some(e) if e.errno == 122 && taken <= 1 << 20 => out.push_str(&alloc::format!("store: an append stopped at its quota after {} KiB; ", taken >> 10)),
        Some(e) => return Err(alloc::format!("an append of {taken} bytes: {} ({})", e.msg, e.errno)),
        None => out.push_str("store: 2 MiB appended, no quota in the way; "),
    }
    // procd.
    match ipc::Message::new(link::PIPE_SHARE).word(link::END_READ | link::END_WRITE).cap(view()?).call(slots::LINK) {
        Ok(r) if r.label() != 0 => out.push_str("procd: a read-only pipe frame refused; "),
        Ok(_) => return Err(alloc::string::String::from("procd took a read-only frame for a pipe")),
        Err(e) => return Err(alloc::format!("procd did not answer: {e:?}")),
    }
    match ipc::Message::new(link::WHOAMI).call(slots::LINK) {
        Ok(r) if r.label() == 0 => out.push_str("procd still answers; "),
        other => return Err(alloc::format!("procd after the refusal: {:?}", other.map(|r| r.label()))),
    }
    // netd (review 4, H2): a datagram's place in the frame, the same.
    use prism_abi::net;
    let netd = |m: ipc::Message| m.call(slots::ARG1).map_err(|e| alloc::format!("netd did not answer: {e:?}"));
    let r = netd(ipc::Message::new(net::UDP_OPEN).word(0).word(0))?;
    if r.label() != 0 {
        return Err(alloc::format!("netd: a datagram socket: {}", r.label()));
    }
    let u = r.word(0);
    let send = |off: u64| netd(ipc::Message::new(net::UDP_SENDTO).word(u).word(0x0a00_0202).word(9).word(16).word(off).cap(view()?)).map(|r| r.label());
    match send(u64::MAX - 7)? {
        0 => return Err(alloc::string::String::from("netd sent a datagram from a place past the end of the address space")),
        _ => out.push_str("netd: a wrapping place refused; "),
    }
    match send(0)? {
        0 => out.push_str("netd still sends"),
        e => return Err(alloc::format!("netd after the wrapping place: {e}")),
    }
    let _ = netd(ipc::Message::new(net::UDP_CLOSE).word(u));
    Ok(out)
}

// Review 4, H4 (part of `--ro-frames`): memory that is filled when first touched is its
// maker's to withhold, and procd read such memory of a client's: with the client's budget
// spent, the read found no memory and ended procd's thread, with its tables held. Here a
// budget of a few pages is spent, and an untouched object charged to it is given to procd
// as a pipe's frame and as a semaphore set's page: each is refused, and procd answers on.
fn lazy_frames() -> Result<alloc::string::String, alloc::string::String> {
    use prism_abi::link;
    let e = |what: &str, x: prism_abi::Error| alloc::format!("{what}: {x:?}");
    let pool = mem::pool_split(slots::MEMORY_POOL, 8).map_err(|x| e("pool split", x))?;
    let pipe = mem::anon_create(pool, link::PIPE_PAGES).map_err(|x| e("anon", x))?;
    let set = mem::anon_create(pool, 1).map_err(|x| e("anon", x))?;
    // (Kept: the budget stays spent while procd is asked.)
    let mut spent = alloc::vec::Vec::new();
    while let Ok(f) = mem::alloc_frames_from(pool, 1, 1) {
        spent.push(f);
        if spent.len() > 64 {
            return Err(alloc::string::String::from("a budget of 8 pages gave more than 64"));
        }
    }
    let ask = |m: ipc::Message| m.call(slots::LINK).map(|r| r.label()).map_err(|x| alloc::format!("procd did not answer: {x:?}"));
    if ask(ipc::Message::new(link::PIPE_SHARE).word(link::END_READ | link::END_WRITE).cap(pipe))? == 0 {
        return Err(alloc::string::String::from("procd took memory that is not there yet for a pipe"));
    }
    if ask(ipc::Message::new(link::SEG_MAKE).word(0).word(1).word(link::SEG_CREATE | link::SEG_SEM).cap(set))? == 0 {
        return Err(alloc::string::String::from("procd took a semaphore set's page there is no memory for"));
    }
    if ask(ipc::Message::new(link::WHOAMI))? != 0 {
        return Err(alloc::string::String::from("procd after the refusals"));
    }
    for f in spent {
        let _ = cap::delete(f);
    }
    // With memory in the budget again a set is made, from a frame: procd takes nothing
    // else for one (a frame's memory is there when it is made), so the anonymous object
    // above is refused for its kind as well as for the memory it lacks.
    let set = mem::alloc_frames_from(pool, 1, 1).map_err(|x| e("frame", x))?;
    match ask(ipc::Message::new(link::SEG_MAKE).word(0).word(1).word(link::SEG_CREATE | link::SEG_SEM).cap(set))? {
        0 => {}
        n => return Err(alloc::format!("procd refused a semaphore set there is memory for: {n}")),
    }
    Ok(alloc::string::String::from("procd: memory not there yet refused for a pipe and for a semaphore set; "))
}

// Review 3, H4 step 1 (`--devmem-probe`, tools/test_devmem_scope.py): started by init with
// a driver's hardware capabilities (IRQ_CONTROL, every I/O port, the ramdisk to read) when
// the host passes opt/prism/devmem-probe = 1. It asks DevMemCreate for memory that is not a
// device's and says what each request got: RAM (its own page), boot memory (the ramdisk the
// bootloader loaded, as the kernel image and boot page tables are: not RAM to the
// allocator), the legacy BIOS area at 0xF0000 (firmware), the local APIC, two pages straddling the end of
// the AHCI controller's BAR5, and, as the control, that BAR's own first page.
fn devmem_probe() -> alloc::string::String {
    use prism_virtio::pci;
    let mut out = alloc::string::String::from("devmem-probe:");
    let ask = |what: &str, phys: u64, pages: u64| match mem::devmem_create(phys, pages) {
        Ok(slot) => {
            let _ = cap::delete(slot);
            alloc::format!(" {what}=mapped")
        }
        Err(e) => alloc::format!(" {what}={e:?}"),
    };
    match mem::alloc_mapped(1).and_then(|(_, va)| mem::query(0, va)) {
        Ok((phys, _)) => out.push_str(&ask("ram", phys & !0xFFF, 1)),
        Err(e) => out.push_str(&alloc::format!(" ram=? ({e:?})")),
    }
    match mem::map_frame(slots::RAMDISK, 1, Rights::READ).and_then(|va| mem::query(0, va)) {
        Ok((phys, _)) => out.push_str(&ask("boot", phys & !0xFFF, 1)),
        Err(e) => out.push_str(&alloc::format!(" boot=? ({e:?})")),
    }
    out.push_str(&ask("bios", 0xF_0000, 1));
    out.push_str(&ask("lapic", 0xFEE0_0000, 1));
    // AHCI (class 01:06): on every q35 machine; no driver here uses it when the disks are
    // virtio. Its BAR5 is sized with decoding off, as the kernel does at boot.
    match pci::scan().into_iter().find(|(d, _)| pci::read32(*d, 0x08) >> 8 == 0x01_0601) {
        Some((d, _)) => {
            let lo = pci::read32(d, 0x24);
            let command = pci::read32(d, 0x04) & 0xFFFF;
            pci::write32(d, 0x04, command & !3);
            pci::write32(d, 0x24, 0xFFFF_FFFF);
            let size = (!(pci::read32(d, 0x24) & !0xF)).wrapping_add(1) as u64;
            pci::write32(d, 0x24, lo);
            pci::write32(d, 0x04, command);
            let base = (lo & !0xF) as u64;
            let end = (base + size).next_multiple_of(4096);
            out.push_str(&ask("straddle", end - 4096, 2));
            out.push_str(&ask("bar", base & !0xFFF, 1));
        }
        None => out.push_str(" straddle=? (no AHCI controller)"),
    }
    // H4 step 2: a driver's IRQ_CONTROL no longer restarts or turns off the machine, nor
    // reads the power button (`Reboot` takes init's PowerControl capability). Asked last:
    // where it is not refused the machine goes down here, and the test sees no line.
    for (what, how) in [("button", 2u64), ("poweroff", 1), ("reboot", 0)] {
        let r = prism_rt::sys::check(prism_rt::sys::syscall2(prism_abi::Syscall::Reboot, slots::IRQ_CONTROL as u64, how));
        out.push_str(&alloc::format!(" {what}={}", match r {
            Ok(v) => alloc::format!("allowed({v})"),
            Err(e) => alloc::format!("{e:?}"),
        }));
    }
    out
}

// Review 3, H3 (`--zfs-ro`, tools/test_zfs_ro_handle.py): a read-only grantee of a ZFS
// share that another program holds writable opens a file for reading and must be refused
// WRITE, WRITE_FRAME and TRUNCATE through that handle (EBADF), and still read it.
fn zfs_ro_probe() -> Result<alloc::string::String, alloc::string::String> {
    use prism_abi::share;
    let tree = share_call(ipc::Message::new(share::CONNECT).bytes(b"@zpool")).map_err(|e| alloc::format!("CONNECT: errno {e}"))?[0];
    let h = share_call(ipc::Message::new(share::OPEN).word(tree).word(0).bytes(b"code/text.log")).map_err(|e| alloc::format!("OPEN to read: errno {e}"))?[0];
    share_call(ipc::Message::new(share::READ).word(h).word(0).word(16)).map_err(|e| alloc::format!("READ: errno {e}"))?;
    let (frame, _) = prism_rt::mem::alloc_mapped(1).map_err(|e| alloc::format!("frame: {e:?}"))?;
    let mut out = alloc::string::String::new();
    for (what, r) in [
        ("WRITE", share_call(ipc::Message::new(share::WRITE).word(h).word(0).bytes(b"overwritten"))),
        ("WRITE_FRAME", share_call(ipc::Message::new(share::WRITE_FRAME).word(h).word(0).word(16).word(0).cap(frame))),
        ("TRUNCATE", share_call(ipc::Message::new(share::TRUNCATE).word(h).word(0))),
    ] {
        if r != Err(EBADF) {
            return Err(alloc::format!("{what} through a handle opened for reading: {r:?}, want EBADF"));
        }
        out.push_str(what);
        out.push_str(" EBADF; ");
    }
    let _ = share_call(ipc::Message::new(share::CLOSE).word(h));
    out.push_str("the file read");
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

// `--kernel-budget` (tools/test_linux_loader.py --python): what a process makes the kernel
// keep is charged to the budget its creator names (D4), class by class: the process
// (record and L4), its threads' kernel stacks, its page tables, its capability table as it
// grows; then a budget too small for a thread refuses it with OutOfMemory. Each class's
// charge must show in the budget and come back when the process goes.
fn kernel_budget_test() -> Result<String, String> {
    let e = |what: &str, err: prism_abi::Error| alloc::format!("{what}: {err:?}");
    let pool = mem::pool_split(slots::MEMORY_POOL, 4096).map_err(|x| e("pool split", x))?;
    let left = || mem::pool_remaining_in(pool).map_err(|x| e("pool", x));
    let base = left()?;
    let mut out = String::new();
    // Processes.
    let mut kids = alloc::vec::Vec::new();
    for _ in 0..4 {
        kids.push(thread::process_create_charged(prism_abi::ProcFlags::empty(), 0, pool).map_err(|x| e("process", x))?);
    }
    let procs = base - left()?;
    if procs < 4 * 2 {
        return Err(alloc::format!("4 processes cost the budget {procs} frames (want at least 8)"));
    }
    out.push_str(&alloc::format!("4 processes {procs} frames; "));
    // A thread's kernel stack.
    let child = kids[0];
    let before = left()?;
    let ipc = mem::alloc_frames(1).map_err(|x| e("ipc frame", x))?;
    let t = thread::create(child, 0x40_0000, 0, 0, ipc).map_err(|x| e("thread", x))?;
    let stack = before - left()?;
    if stack < 8 {
        return Err(alloc::format!("a thread cost the budget {stack} frames (want its 8-frame stack)"));
    }
    out.push_str(&alloc::format!("a thread {stack}; "));
    let _ = cap::delete(t);
    // Page tables: one page mapped 1 GiB apart, 32 times, each in tables of its own.
    let frame = mem::alloc_frames(1).map_err(|x| e("frame", x))?;
    let before = left()?;
    for i in 0..32u64 {
        mem::map_into(kids[1], frame, 0x10_0000_0000 + i * (1 << 30), Rights::READ, 0, 1).map_err(|x| e("map", x))?;
    }
    let tables = before - left()?;
    if tables < 32 {
        return Err(alloc::format!("32 sparse mappings cost the budget {tables} table frames (want at least 32)"));
    }
    out.push_str(&alloc::format!("32 sparse mappings {tables}; "));
    // A capability table growing: copies into slots up to 3000.
    let before = left()?;
    for slot in (100..3000u64).step_by(100) {
        cap::copy(kids[2], frame, slot as prism_abi::CapSlot, Rights::READ).map_err(|x| e("copy", x))?;
    }
    let caps = before - left()?;
    if caps == 0 {
        return Err(String::from("a capability table grown to 3000 slots cost the budget nothing"));
    }
    out.push_str(&alloc::format!("a table grown to 3000 slots {caps}; "));
    // Everything back when the processes go.
    for k in kids {
        let _ = thread::process_destroy(k);
        let _ = cap::delete(k);
    }
    let _ = cap::delete(frame);
    let _ = cap::delete(ipc);
    let back = left()?;
    if back != base {
        return Err(alloc::format!("budget {back} of {base} after the processes went"));
    }
    // A budget with room for a process but not a thread's stack.
    let tiny = mem::pool_split(slots::MEMORY_POOL, 6).map_err(|x| e("tiny split", x))?;
    let p = thread::process_create_charged(prism_abi::ProcFlags::empty(), 0, tiny).map_err(|x| e("tiny process", x))?;
    let ipc = mem::alloc_frames(1).map_err(|x| e("ipc frame", x))?;
    let refused = match thread::create(p, 0x40_0000, 0, 0, ipc) {
        Err(prism_abi::Error::OutOfMemory) => true,
        Ok(t) => {
            let _ = cap::delete(t);
            false
        }
        Err(x) => return Err(e("tiny thread", x)),
    };
    let _ = thread::process_destroy(p);
    let _ = cap::delete(p);
    if !refused {
        return Err(String::from("a thread was made beyond its process's budget"));
    }
    out.push_str("all back when they went; a thread beyond the budget: OutOfMemory");
    Ok(out)
}

// `--timers` (tools/test_linux_loader.py --python): one pending kernel timer per
// (notification, bits), at most 16 per notification. A 5 s timer and then a 50 ms one
// with the same bits: the wait ends after about 50 ms. 100 000 sets of one pair add
// nothing; a 17th distinct bit pattern on one notification is refused.
fn timers_test() -> Result<String, String> {
    let n = ipc::notification_create().map_err(|e| alloc::format!("notification: {e:?}"))?;
    let _ = ipc::poll(n);
    let started = sys::uptime_ms();
    ipc::timer_set(n, 5000, 1 << 1).map_err(|e| alloc::format!("timer: {e:?}"))?;
    ipc::timer_set(n, 50, 1 << 1).map_err(|e| alloc::format!("timer: {e:?}"))?;
    let bits = ipc::wait(n).map_err(|e| alloc::format!("wait: {e:?}"))?;
    let took = sys::uptime_ms() - started;
    if bits != 1 << 1 || took > 1000 {
        return Err(alloc::format!("after {took} ms bits {bits:#x}, want 0x2 after about 50 ms"));
    }
    for i in 0..100_000u64 {
        ipc::timer_set(n, 60_000 - (i % 1000), 1 << 2).map_err(|e| alloc::format!("set {i}: {e:?}"))?;
    }
    let mut accepted = 1;
    for b in 3..40u64 {
        if ipc::timer_set(n, 60_000, 1 << b).is_ok() { accepted += 1 } else { break }
    }
    if accepted != 16 {
        return Err(alloc::format!("{accepted} distinct timers on one notification, want 16"));
    }
    Ok(alloc::format!("earlier deadline kept ({took} ms); 100 000 sets of one pair; 16 per notification, the 17th refused"))
}

// `--foreign-regs` (tools/test_linux_loader.py --python): any process may create a
// FOREIGN_ABI child and supervise it. As its supervisor, reply to a syscall with registers
// the kernel must never load: a non-canonical FS base, a kernel-half rip, a non-canonical
// rsp. Each must end that thread (the kernel used to panic at the next switch, or fault
// in ring 0 on iretq); good registers must still resume it.
fn foreign_regs_test() -> Result<String, String> {
    use prism_abi::foreign::{R_COUNT, R_FS_BASE, R_RIP, R_RSP, REPLY_KILL, REPLY_REGISTERS, SYSCALL};
    const CODE_AT: u64 = 0x40_0000;
    let ep = ipc::endpoint_create().map_err(|e| alloc::format!("endpoint: {e:?}"))?;
    let child = thread::process_create(prism_abi::ProcFlags::FOREIGN_ABI).map_err(|e| alloc::format!("process: {e:?}"))?;
    thread::process_set_supervisor(child, ep).map_err(|e| alloc::format!("supervisor: {e:?}"))?;
    // `syscall; jmp -4`: every return makes the next syscall.
    let (code, va) = mem::alloc_mapped(1).map_err(|e| alloc::format!("code: {e:?}"))?;
    for (i, b) in [0x0fu8, 0x05, 0xeb, 0xfc].iter().enumerate() {
        // SAFETY: one page mapped read-write at va.
        unsafe { core::ptr::write_volatile((va + i as u64) as *mut u8, *b) };
    }
    let _ = mem::unmap_from(0, va, 1);
    mem::map_into(child, code, CODE_AT, Rights::READ | Rights::EXEC, 0, 1).map_err(|e| alloc::format!("map code: {e:?}"))?;
    // One syscall from a new thread: its registers.
    let start = || -> Result<[u64; R_COUNT], String> {
        let ipc_frame = mem::alloc_frames(1).map_err(|e| alloc::format!("ipc frame: {e:?}"))?;
        let t = thread::create(child, CODE_AT, 0, 0, ipc_frame).map_err(|e| alloc::format!("thread: {e:?}"))?;
        thread::start(t).map_err(|e| alloc::format!("start: {e:?}"))?;
        let _ = cap::delete(t);
        let _ = cap::delete(ipc_frame);
        let m = ipc::recv(ep).map_err(|e| alloc::format!("recv: {e:?}"))?;
        if m.label() != SYSCALL {
            return Err(alloc::format!("label {} from the child, not a syscall", m.label()));
        }
        let mut regs = [0u64; R_COUNT];
        for (i, r) in regs.iter_mut().enumerate() {
            *r = m.word(i);
        }
        Ok(regs)
    };
    let reply = |regs: &[u64; R_COUNT]| {
        let mut m = ipc::Message::new(REPLY_REGISTERS);
        for r in regs {
            m = m.word(*r);
        }
        let _ = m.reply();
    };
    let gone = || {
        let ntf = ipc::notification_create().ok();
        for _ in 0..100 {
            if thread::process_info(child).is_ok_and(|(threads, _)| threads == 0) {
                return true;
            }
            if let Some(n) = ntf {
                let _ = ipc::timer_set(n, 10, 1);
                let _ = ipc::wait(n);
            }
        }
        false
    };
    let mut out = String::new();
    for (what, at, value) in [("FS base", R_FS_BASE, 0xdead_0000_0000_0000u64), ("kernel rip", R_RIP, 0xffff_8000_0000_1000), ("rsp", R_RSP, 0x8000_0000_0000)] {
        let mut regs = start()?;
        regs[at] = value;
        reply(&regs);
        if !gone() {
            return Err(alloc::format!("the thread given a {what} of {value:#x} still runs"));
        }
        out.push_str(what);
        out.push_str(" refused; ");
    }
    // Good registers resume it: it makes its next syscall.
    let regs = start()?;
    reply(&regs);
    let m = ipc::recv(ep).map_err(|e| alloc::format!("recv: {e:?}"))?;
    if m.label() != SYSCALL || m.word(R_RIP) != regs[R_RIP] {
        return Err(alloc::format!("after good registers: label {}, rip {:#x}", m.label(), m.word(R_RIP)));
    }
    let _ = ipc::Message::new(REPLY_KILL).reply();
    let _ = thread::process_destroy(child);
    out.push_str("good registers resume it");
    Ok(out)
}

// `--console-steal` (run console-thief; tools/test_linux_loader.py --python): a program
// with the fabric looks the console up (`console`, as any program on any node could reach
// `console@node`) and asks for what is typed: refused (READ and SUBSCRIBE), while writing
// still works. Its own console (ARG0, procd's copy) is not what it asks with.
fn console_steal() -> Result<String, String> {
    use prism_abi::{console, fabric};
    let r = ipc::Message::new(fabric::LOOKUP).bytes(b"console").call(slots::ARG2).map_err(|e| alloc::format!("lookup: {e:?}"))?;
    let Some(&con) = r.caps().first().filter(|_| r.label() == 0) else {
        return Err(alloc::format!("lookup of the console: label {}", r.label()));
    };
    let read = ipc::Message::new(console::READ).word(64).call(con).map_err(|e| alloc::format!("READ: {e:?}"))?.label();
    let subscribe = ipc::Message::new(console::SUBSCRIBE).call(con).map_err(|e| alloc::format!("SUBSCRIBE: {e:?}"))?.label();
    let write = ipc::Message::new(console::WRITE).bytes(b"\r\nconsole-steal: written through the fabric's console\r\n").call(con).map_err(|e| alloc::format!("WRITE: {e:?}"))?.label();
    let _ = cap::delete(con);
    if read == 0 || subscribe == 0 {
        return Err(alloc::format!("the fabric's console let it read (READ {read}, SUBSCRIBE {subscribe})"));
    }
    if write != 0 {
        return Err(alloc::format!("writing through it failed ({write})"));
    }
    Ok(String::from("READ and SUBSCRIBE refused through the fabric's console, WRITE works"))
}

// `--diag` (tools/test_linux_loader.py --python): the kernel's diagnostics (KernelStats,
// LockStats, FutexReport) are a process's only with ProcFlags::DIAGNOSTICS, which procd
// gives the console's and the system's programs, not a workload's. Says which it found
// (all allowed or all refused, never a mix) and writes a kernel log line, which the
// harness expects raw from the console's program and prefixed with the process's name
// from a workload's.
fn diag_test() -> Result<String, String> {
    use prism_abi::Syscall;
    let stats = sys::syscall0(Syscall::KernelStats);
    let locks = sys::syscall0(Syscall::LockStats);
    let futex = sys::syscall1(Syscall::FutexReport, 1_000_000);
    let allowed = [stats, locks, futex].map(|r| r >= 0);
    sys::debug_log("diag-probe: a line for the kernel log\n");
    match allowed {
        [true, true, true] => Ok(String::from("diagnostics allowed")),
        [false, false, false] => Ok(String::from("diagnostics refused")),
        _ => Err(alloc::format!("a mix: KernelStats {stats}, LockStats {locks}, FutexReport {futex}")),
    }
}

// `--run-as` (run run-as-thief; tools/test_linux_loader.py --python): a program started at
// the console has a procd capability with the console's badge, and asks procd to RUN
// another program as badge 0 (the system), as only a login service may name someone: the
// program procd starts runs as the console, never as the system.
fn run_as_test() -> Result<String, String> {
    use prism_abi::procd;
    let blob = b"hello\0run-as-victim\0\0\0\x30\0";
    let r = ipc::Message::new(procd::RUN).bytes(blob).call(slots::ARG3).map_err(|e| alloc::format!("RUN: {e:?}"))?;
    if r.label() != 0 {
        let mut b = [0u8; 200];
        let n = r.bytes_at(0, &mut b);
        return Ok(alloc::format!("RUN as the system refused: {}", String::from_utf8_lossy(&b[..n])));
    }
    let pid = r.word(0);
    let list = ipc::Message::new(procd::LIST).call(slots::ARG3).map_err(|e| alloc::format!("LIST: {e:?}"))?;
    let n = (list.word(0) as usize).min(8);
    let pids: alloc::vec::Vec<u64> = (0..n).map(|i| list.word(1 + i * 4)).collect();
    let mut text = [0u8; 700];
    let len = list.bytes_at(1 + n * 4, &mut text);
    let mut fields = text[..len].split(|&b| b == 0);
    for p in pids {
        let (label, _reason, user) = (fields.next().unwrap_or(&[]), fields.next(), fields.next().unwrap_or(&[]));
        if p == pid {
            let user = core::str::from_utf8(user).unwrap_or("?");
            let label = core::str::from_utf8(label).unwrap_or("?");
            return if user == "system" {
                Err(alloc::format!("{label} (pid {pid}) runs as the system"))
            } else {
                Ok(alloc::format!("{label} (pid {pid}) runs as {user}, not as the system it asked for"))
            };
        }
    }
    Err(alloc::format!("pid {pid} not in procd's list"))
}

// `--gpu-steal` (run gpu-thief; tools/test_linux_loader.py --python): with the
// `gpu-buffer` permit procd gave it (ARG7, badged with its principal), it tries to act as
// another principal at gpud or to reach the device. The permit must not carry DERIVE, mint
// nothing, refuse every request but BIND (raw GPU labels and buffer requests alike), and a
// BIND naming the system, console or node principal must give a context owned by its own
// principal (gpud's INFO says whose), the same one each time.
fn gpu_steal() -> Result<alloc::string::String, alloc::string::String> {
    use prism_abi::{auth, gpu, gpu::buffer as p};
    let permit = slots::ARG7;
    let (_, rights) = cap::identify(permit).map_err(|e| alloc::format!("identify ARG7: {e:?}"))?;
    if rights.contains(Rights::DERIVE) {
        return Err(alloc::format!("the permit carries DERIVE ({rights:?})"));
    }
    for badge in [0, p::permit(auth::badge(auth::P_CONSOLE, 1))] {
        if let Ok(c) = cap::mint(0, permit, 0, Rights::SEND | Rights::GRANT, badge) {
            let _ = cap::delete(c);
            return Err(alloc::format!("minted badge {badge:#x} from the permit"));
        }
    }
    for label in [gpu::READ, gpu::WRITE, gpu::MEM_ALLOC, gpu::MEM_MAP, gpu::KERNEL_LOAD, gpu::LAUNCH_LIST, p::INFO, p::ALLOC, p::FREE, p::CLOSE] {
        let r = ipc::Message::new(label).word(0).call(permit).map_err(|e| alloc::format!("label {label}: {e:?}"))?;
        if r.label() != 13 {
            return Err(alloc::format!("label {label} on the permit: errno {}, want EACCES", r.label()));
        }
    }
    let mut owner = None;
    for named in [auth::P_SYSTEM, auth::P_CONSOLE, auth::P_NODE] {
        let r = ipc::Message::new(p::BIND).word(named as u64).cap(slots::SELF_PROCESS).call(permit).map_err(|e| alloc::format!("BIND: {e:?}"))?;
        let context = match (r.label(), r.caps().first().copied()) {
            (0, Some(c)) => c,
            (e, _) => return Err(alloc::format!("BIND naming {named}: errno {e}")),
        };
        let info = ipc::Message::new(p::INFO).call(context).map_err(|e| alloc::format!("INFO: {e:?}"));
        let _ = ipc::Message::new(p::CLOSE).call(context);
        let _ = cap::delete(context);
        let info = info?;
        if info.label() != 0 {
            return Err(alloc::format!("INFO: errno {}", info.label()));
        }
        let got = info.word(2) as u32;
        if got < auth::P_FIRST || owner.is_some_and(|o| o != got) {
            return Err(alloc::format!("BIND naming principal {named} gave a context of principal {got}"));
        }
        owner = Some(got);
    }
    Ok(alloc::format!("rights {rights:?}, mint refused, raw and buffer requests EACCES, BIND naming system/console/node gave its own principal {}", owner.unwrap_or(0)))
}

// `--detect-steal` (run detect-thief, beside rec-decode-check; tools/test_recorder.py
// --decode): with the gpu-detect capability procd gave it (ARG7, badged with its own
// principal), it tries to reach another owner's pictures. The capability must not carry
// DERIVE (no other badge can be minted from it), naming any owner in the request must change
// nothing (GET of `test` gives nothing for owners 0..=300), and its PUTs, whatever owner
// they name, must all land under its own principal.
fn detect_steal() -> Result<alloc::string::String, alloc::string::String> {
    use prism_abi::detect::{PICTURE_GET, PICTURE_PUT};
    let detect = slots::ARG7;
    let (_, rights) = cap::identify(detect).map_err(|e| alloc::format!("identify ARG7: {e:?}"))?;
    if rights.contains(Rights::DERIVE) {
        return Err(alloc::format!("the detect capability carries DERIVE ({rights:?})"));
    }
    let other = prism_abi::auth::badge(prism_abi::auth::P_FIRST, 1);
    if let Ok(c) = cap::mint(0, detect, 0, Rights::SEND | Rights::GRANT, other) {
        let _ = cap::delete(c);
        return Err(String::from("minted another badge from the detect capability"));
    }
    let len = 64 * 48 * 3 / 2;
    let (frame, va) = mem::alloc_mapped(2).map_err(|e| alloc::format!("alloc: {e:?}"))?;
    let get = |owner: u64| -> Result<(u64, u64, u8), String> {
        // SAFETY: two pages mapped read-write at va.
        unsafe { core::ptr::write_volatile(va as *mut u8, 0) };
        let r = ipc::Message::new(PICTURE_GET).word(owner).word(0).word(len as u64).bytes(b"test").cap(frame).call(detect).map_err(|e| alloc::format!("GET: {e:?}"))?;
        if r.label() != 0 {
            return Err(alloc::format!("GET for owner {owner}: error {}", r.label()));
        }
        // SAFETY: as above.
        Ok((r.word(0), r.word(1), unsafe { core::ptr::read_volatile(va as *const u8) }))
    };
    for owner in 0..=300u64 {
        let (sequence, written, _) = get(owner)?;
        if sequence != 0 || written != 0 {
            return Err(alloc::format!("GET naming owner {owner} gave picture {sequence}"));
        }
    }
    // SAFETY: as above; `len` bytes fit two pages.
    unsafe { core::ptr::write_bytes(va as *mut u8, 0xEE, len) };
    let puts = 40u64;
    for owner in 0..puts {
        let r = ipc::Message::new(PICTURE_PUT).word(owner * 7).word(0).word(64).word(48).bytes(b"test").cap(frame).call(detect).map_err(|e| alloc::format!("PUT: {e:?}"))?;
        if r.label() != 0 {
            return Err(alloc::format!("PUT naming owner {}: error {}", owner * 7, r.label()));
        }
    }
    let (sequence, written, first) = get(12345)?;
    let _ = cap::delete(frame);
    if sequence != puts || written != 1 || first != 0xEE {
        return Err(alloc::format!("its own picture after {puts} PUTs: sequence {sequence}, written {written}, byte {first:#x}"));
    }
    Ok(alloc::format!("rights {rights:?}, mint refused, owners 0..=300 gave nothing, {puts} PUTs naming others all its own"))
}

// `--chains` (tools/test_linux_loader.py --python): kernel objects that hold the one they
// were made from. A view of a view of a view... 100 000 deep, each older one dropped, then
// the last: the kernel used to drop such a chain one link inside another and overflow its
// stack; views now keep the frame that owns the pages. And a budget split from a split
// again and again stops at the kernel's depth limit (each charge walks the chain).
fn chains_test() -> Result<String, String> {
    let (frame, _va) = mem::alloc_mapped(2).map_err(|e| alloc::format!("alloc: {e:?}"))?;
    let mut view = mem::frame_sub(frame, 0, 2, Rights::READ | Rights::MAP).map_err(|e| alloc::format!("frame_sub: {e:?}"))?;
    for i in 0..100_000u32 {
        let next = mem::frame_sub(view, 0, 2, Rights::READ | Rights::MAP).map_err(|e| alloc::format!("frame_sub {i}: {e:?}"))?;
        let _ = cap::delete(view);
        view = next;
    }
    let at = mem::map_frame(view, 2, Rights::READ).map_err(|e| alloc::format!("map the last view: {e:?}"))?;
    let _ = mem::unmap_from(0, at, 2);
    let _ = cap::delete(view);
    let mut pool = slots::MEMORY_POOL;
    let mut depth = 0;
    while depth < 64 {
        match mem::pool_split(pool, 16) {
            Ok(sub) => {
                pool = sub;
                depth += 1;
            }
            Err(_) => break,
        }
    }
    if depth >= 64 {
        return Err(String::from("64 nested budgets were made"));
    }
    Ok(alloc::format!("100 000 views of views made and dropped; budgets nest {depth} deep below this one, no deeper"))
}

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

// `--export-import` (tools/test_linux_loader.py --python): ProcExport into this program's
// buffer and ProcImport from it, as a move does: a process with a page of known data is
// exported, imported into a fresh process, and that one exported again: the same blob size
// and the same page. The import's frames are paid by the importer's pool (K3): its
// remaining pages drop by at least the 64 the blob brings.
fn export_import_test() -> Result<String, String> {
    const AT: u64 = 0x1000_0000;
    let src = thread::process_create(prism_abi::ProcFlags::empty()).map_err(|e| alloc::format!("process: {e:?}"))?;
    const PAGES: u64 = 64;
    let (frame, va) = mem::alloc_mapped(PAGES).map_err(|e| alloc::format!("alloc: {e:?}"))?;
    for i in 0..PAGES * 4096 {
        // SAFETY: PAGES pages mapped read-write at va.
        unsafe { core::ptr::write_volatile((va + i) as *mut u8, (i * 7 % 251) as u8) };
    }
    let _ = mem::unmap_from(0, va, PAGES);
    mem::map_into(src, frame, AT, Rights::RW, 0, PAGES).map_err(|e| alloc::format!("map: {e:?}"))?;
    let size = thread::process_export_size(src).map_err(|e| alloc::format!("export size: {e:?}"))? as usize;
    let mut blob = alloc::vec![0u8; size];
    thread::process_export(src, &mut blob).map_err(|e| alloc::format!("export: {e:?}"))?;
    let dst = thread::process_create(prism_abi::ProcFlags::empty()).map_err(|e| alloc::format!("process: {e:?}"))?;
    let before = mem::pool_remaining().unwrap_or(0);
    thread::process_import(dst, &blob, 0).map_err(|e| alloc::format!("import: {e:?}"))?;
    let charged = before.saturating_sub(mem::pool_remaining().unwrap_or(0));
    let again = thread::process_export_size(dst).map_err(|e| alloc::format!("export again: {e:?}"))? as usize;
    let mut blob2 = alloc::vec![0u8; again];
    thread::process_export(dst, &mut blob2).map_err(|e| alloc::format!("export again: {e:?}"))?;
    let _ = thread::process_destroy(src);
    let _ = thread::process_destroy(dst);
    // The page data is in both blobs: find the first page's bytes in the second.
    let page: alloc::vec::Vec<u8> = (0..4096u64).map(|i| (i * 7 % 251) as u8).collect();
    let found = blob2.windows(page.len()).any(|w| w == page.as_slice());
    if again != size || !found {
        return Err(alloc::format!("blob {size} bytes, again {again}, page found {found}"));
    }
    if charged < PAGES {
        return Err(alloc::format!("the import's {PAGES} pages cost the importer's pool {charged}"));
    }
    Ok(alloc::format!("a {size}-byte blob out and back in, page intact, {charged} pages charged to the importer"))
}

// `--usercopy-race` (tools/test_linux_loader.py --python): the kernel reads a syscall's
// buffer while another thread of the caller unmaps and maps it again, for two seconds
// (ProcSetName, which reads its name from the caller's memory): every call either works
// or returns an error; the kernel never faults on the user address (it used to read a
// slice checked before the unmap). Then map and protect with page counts whose byte size
// overflows 64 bits are refused.
static RACE_VA: AtomicU64 = AtomicU64::new(0);
static RACE_FRAME: AtomicU64 = AtomicU64::new(0);
static RACE_STOP: AtomicU64 = AtomicU64::new(0);
static RACE_FLIPS: AtomicU64 = AtomicU64::new(0);

extern "C" fn race_flipper(_: u64) -> ! {
    let (va, frame) = (RACE_VA.load(Ordering::Relaxed), RACE_FRAME.load(Ordering::Relaxed) as prism_abi::CapSlot);
    while RACE_STOP.load(Ordering::Relaxed) == 0 {
        let _ = mem::unmap_from(0, va, 16);
        let _ = mem::map_into(0, frame, va, Rights::RW, 0, 16);
        RACE_FLIPS.fetch_add(1, Ordering::Relaxed);
    }
    RACE_STOP.store(2, Ordering::Relaxed);
    sys::thread_exit()
}

fn usercopy_race_test() -> Result<String, String> {
    let (frame, va) = mem::alloc_mapped(16).map_err(|e| alloc::format!("alloc: {e:?}"))?;
    for i in 0..16 * 4096u64 {
        // SAFETY: 16 pages mapped read-write at va.
        unsafe { core::ptr::write_volatile((va + i) as *mut u8, b'a' + (i % 26) as u8) };
    }
    RACE_VA.store(va, Ordering::Relaxed);
    RACE_FRAME.store(frame as u64, Ordering::Relaxed);
    let target = thread::process_create(prism_abi::ProcFlags::empty()).map_err(|e| alloc::format!("process: {e:?}"))?;
    thread::spawn(race_flipper, 0).map_err(|e| alloc::format!("thread: {e:?}"))?;
    let started = sys::uptime_ms();
    let (mut worked, mut refused) = (0u64, 0u64);
    while sys::uptime_ms() < started + 2000 {
        // The name's last page: 32 bytes straddling nothing, read while the page flips.
        let name = va + 15 * 4096 + 100;
        let r = sys::syscall3(prism_abi::Syscall::ProcSetName, target as u64, name, 32);
        if r >= 0 { worked += 1 } else { refused += 1 }
    }
    RACE_STOP.store(1, Ordering::Relaxed);
    while RACE_STOP.load(Ordering::Relaxed) != 2 {
        sys::yield_now();
    }
    let _ = thread::process_destroy(target);
    // Page counts whose byte size wraps: refused, not wrapped into a small range.
    let huge = (1u64 << 52) + 1;
    if mem::protect(0, va, huge, Rights::READ, false).is_ok() {
        return Err(String::from("protect with 2^52+1 pages was accepted"));
    }
    if mem::map_into(0, frame, 0x1_0000_0000, Rights::READ, 0, huge).is_ok() {
        return Err(String::from("map with 2^52+1 pages was accepted"));
    }
    Ok(alloc::format!("{worked} reads worked and {refused} were refused across {} unmaps; wrapping page counts refused", RACE_FLIPS.load(Ordering::Relaxed)))
}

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
/// What an object's page tree costs its pool besides its pages (D4), for one of up to 1024
/// pages: a middle table 2 frames, a leaf 1 (the top level is a short list on the kernel
/// heap, not a table of frames).
const ANON_TABLES: u64 = 3;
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
    let st = mem::anon_stats(obj).map_err(|x| e("stats", x))?;
    let (present, pages, fills0) = (st.present, st.pages, st.fills);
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
    let st = mem::anon_stats(obj).map_err(|x| e("stats", x))?;
    let (present, fills) = (st.present, st.fills);
    let pool_used = pool_before - mem::pool_remaining_in(pool).map_err(|x| e("pool", x))?;
    if present != ANON_PAGES || pool_used != ANON_PAGES + ANON_TABLES {
        return Err(format!("after the race: {present} pages present, {pool_used} charged (want {ANON_PAGES} present, {} charged with its tree)", ANON_PAGES + ANON_TABLES));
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
    if copied != ANON_PAGES || v9 != d9 || pd == pa9 || used2 != 2 * (ANON_PAGES + ANON_TABLES) {
        return Err(format!("copy: {copied} pages, page 9 {v9} vs {d9}, frames {pd:#x} vs {pa9:#x}, {used2} charged"));
    }
    mem::unmap_from(0, d, ANON_PAGES).map_err(|x| e("unmap d", x))?;
    cap::delete(obj2).map_err(|x| e("delete 2", x))?;
    // A read-only mapping of untouched pages reads zeros (and fills them).
    let c = a + ANON_PAGES * 4096;
    mem::map_into(0, obj, c, Rights::READ, ANON_PAGES, 2).map_err(|x| e("map c", x))?;
    let z = unsafe { *((c + 4096) as *const u64) };
    let present_c = mem::anon_stats(obj).map_err(|x| e("stats", x))?.present;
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

// --- copy-on-write (`hello --anon`, step 2) ----------------------------------------------
//
// A "parent" object mapped twice (its program and linuxd's mirror), cloned for a "child"
// mapped twice too. Each side writes alternate pages and must see only its own writes,
// through both of its mappings (the mirror reading a page right after the program's
// copy-on-write write sees the new data). Then three threads write one shared page of a
// second clone while the parent writes the same page: one copy in all (the first writer
// copies; the other side is then the page's only holder and just gets write access), and
// every increment where it belongs. All memory goes back to the pool at the end.

const FORK_PAGES: u64 = 64;
const FORK_ROUNDS: u64 = 2000;
static FORK_VA: AtomicU64 = AtomicU64::new(0);
static FORK_READY: AtomicU64 = AtomicU64::new(0);
static FORK_GO: AtomicU64 = AtomicU64::new(0);
static FORK_DONE: AtomicU64 = AtomicU64::new(0);

fn word(va: u64, page: u64) -> &'static AtomicU64 {
    // SAFETY: callers pass live read-write mappings of anonymous memory.
    unsafe { &*((va + page * 4096) as *const AtomicU64) }
}

extern "C" fn fork_worker(_: u64) -> ! {
    FORK_READY.fetch_add(1, Ordering::Release);
    while FORK_GO.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    let w = word(FORK_VA.load(Ordering::Acquire), 5);
    for _ in 0..FORK_ROUNDS {
        w.fetch_add(1, Ordering::SeqCst);
    }
    FORK_DONE.fetch_add(1, Ordering::Release);
    sys::thread_exit()
}

fn anon_fork_test() -> Result<alloc::string::String, alloc::string::String> {
    use alloc::format;
    let e = |what: &str, err: prism_abi::Error| format!("{what}: {err:?}");
    let st = |o| mem::anon_stats(o).map_err(|x| e("stats", x));
    let pool = mem::pool_split(slots::MEMORY_POOL, 4096).map_err(|x| e("pool split", x))?;
    let left = || mem::pool_remaining_in(pool).map_err(|x| e("pool", x));
    let base = left()?;
    let (pa, pm, ca, cm, c2a) = (mem::reserve_va(FORK_PAGES), mem::reserve_va(FORK_PAGES), mem::reserve_va(FORK_PAGES), mem::reserve_va(FORK_PAGES), mem::reserve_va(FORK_PAGES));
    let p = mem::anon_create(pool, FORK_PAGES).map_err(|x| e("create", x))?;
    mem::map_into(0, p, pa, Rights::RW, 0, FORK_PAGES).map_err(|x| e("map parent", x))?;
    mem::map_into(0, p, pm, Rights::RW, 0, FORK_PAGES).map_err(|x| e("map parent mirror", x))?;
    for i in 0..FORK_PAGES {
        word(pa, i).store(1000 + i, Ordering::SeqCst);
    }
    let (c, shared) = mem::anon_clone(p).map_err(|x| e("clone", x))?;
    let used = base - left()?;
    // The parent's pages and tree, and the clone's tree (its pages are shared).
    if shared != FORK_PAGES || used != FORK_PAGES + 2 * ANON_TABLES || st(p)?.shared != FORK_PAGES || st(c)?.shared != FORK_PAGES {
        return Err(format!("clone: {shared} shared, {used} charged, parent {:?}", st(p)?));
    }
    mem::map_into(0, c, ca, Rights::RW, 0, FORK_PAGES).map_err(|x| e("map child", x))?;
    mem::map_into(0, c, cm, Rights::RW, 0, FORK_PAGES).map_err(|x| e("map child mirror", x))?;
    let copies0 = st(p)?.copies;
    // The parent writes the even pages, the child the odd ones.
    for i in 0..FORK_PAGES {
        if i % 2 == 0 {
            word(pa, i).store(2000 + i, Ordering::SeqCst);
            // linuxd reading the program's memory right after its write.
            let m = word(pm, i).load(Ordering::SeqCst);
            if m != 2000 + i {
                return Err(format!("parent page {i}: the mirror reads {m} after the write"));
            }
        } else {
            word(ca, i).store(3000 + i, Ordering::SeqCst);
            let m = word(cm, i).load(Ordering::SeqCst);
            if m != 3000 + i {
                return Err(format!("child page {i}: the mirror reads {m} after the write"));
            }
        }
    }
    for i in 0..FORK_PAGES {
        let (want_p, want_c) = if i % 2 == 0 { (2000 + i, 1000 + i) } else { (1000 + i, 3000 + i) };
        let got = [word(pa, i).load(Ordering::SeqCst), word(pm, i).load(Ordering::SeqCst), word(ca, i).load(Ordering::SeqCst), word(cm, i).load(Ordering::SeqCst)];
        if got != [want_p, want_p, want_c, want_c] {
            return Err(format!("page {i}: parent/mirror/child/mirror read {got:?}, want {want_p} {want_p} {want_c} {want_c}"));
        }
        let (fp, _) = mem::query(0, pa + i * 4096).map_err(|x| e("query", x))?;
        let (fc, _) = mem::query(0, ca + i * 4096).map_err(|x| e("query", x))?;
        if fp == fc {
            return Err(format!("page {i}: parent and child share frame {fp:#x} after both wrote"));
        }
    }
    let copies = st(p)?.copies - copies0;
    let used = base - left()?;
    let (sp, sc) = (st(p)?, st(c)?);
    if copies != FORK_PAGES || used != 2 * FORK_PAGES + 2 * ANON_TABLES || sp.shared != 0 || sc.shared != 0 || sp.present != FORK_PAGES || sc.present != FORK_PAGES {
        return Err(format!("after the writes: {copies} copies, {used} charged, parent {sp:?}, child {sc:?}"));
    }
    // A second clone; three of its "threads" and the parent write page 5 at once.
    let (c2, _) = mem::anon_clone(p).map_err(|x| e("clone 2", x))?;
    mem::map_into(0, c2, c2a, Rights::RW, 0, FORK_PAGES).map_err(|x| e("map clone 2", x))?;
    FORK_VA.store(c2a, Ordering::Release);
    for _ in 0..3 {
        thread::spawn(fork_worker, 0).map_err(|x| e("spawn", x))?;
    }
    while FORK_READY.load(Ordering::Acquire) < 3 {
        sys::yield_now();
    }
    let before5 = word(pa, 5).load(Ordering::SeqCst);
    let copies1 = st(p)?.copies;
    FORK_GO.store(1, Ordering::Release);
    for _ in 0..FORK_ROUNDS {
        word(pa, 5).fetch_add(1, Ordering::SeqCst);
    }
    while FORK_DONE.load(Ordering::Acquire) < 3 {
        sys::yield_now();
    }
    let race_copies = st(p)?.copies - copies1;
    let (p5, c5) = (word(pa, 5).load(Ordering::SeqCst), word(c2a, 5).load(Ordering::SeqCst));
    let other = word(c2a, 6).load(Ordering::SeqCst);
    if p5 != before5 + FORK_ROUNDS || c5 != before5 + 3 * FORK_ROUNDS || other != 2000 + 6 || race_copies != 1 {
        return Err(format!("race on page 5: parent {p5} (want {}), clone {c5} (want {}), page 6 {other}, {race_copies} copies (want 1: the first writer copies, the other side is then the page's last holder)", before5 + FORK_ROUNDS, before5 + 3 * FORK_ROUNDS));
    }
    let (sp, s2) = (st(p)?, st(c2)?);
    if sp.shared != FORK_PAGES - 1 || s2.shared != FORK_PAGES - 1 {
        return Err(format!("after the race: parent {sp:?}, clone 2 {s2:?} (want {} shared each)", FORK_PAGES - 1));
    }
    for (va, obj) in [(pa, p), (pm, p), (ca, c), (cm, c), (c2a, c2)] {
        let _ = obj;
        mem::unmap_from(0, va, FORK_PAGES).map_err(|x| e("unmap", x))?;
    }
    // The parent goes first: the clones keep the pages they share with it.
    cap::delete(p).map_err(|x| e("delete parent", x))?;
    let kept = word_stats(c2)?;
    cap::delete(c).map_err(|x| e("delete child", x))?;
    cap::delete(c2).map_err(|x| e("delete clone 2", x))?;
    let after = left()?;
    if after != base || kept.shared != 0 || kept.present != FORK_PAGES {
        return Err(format!("teardown: pool {after} of {base}; clone 2 after the parent went: {kept:?}"));
    }
    Ok(format!("{FORK_PAGES} pages cloned, {copies} copy-on-write copies for alternate writes, 3 threads + parent on one page: {race_copies} copies; pool back to {after}"))
}

fn word_stats(obj: prism_abi::CapSlot) -> Result<mem::AnonStats, alloc::string::String> {
    mem::anon_stats(obj).map_err(|x| alloc::format!("stats: {x:?}"))
}

// --- program images in an object (`hello --anon`, step 4) ---------------------------------
//
// A frame object standing for a program image, attached to an object: its pages read
// through the object's mapping, a write copies the page (the image keeps its bytes), the
// image's frames outlive its capability while the object holds them, and the pool is
// back to its start once both are gone.

fn anon_attach_test() -> Result<alloc::string::String, alloc::string::String> {
    use alloc::format;
    let e = |what: &str, err: prism_abi::Error| format!("{what}: {err:?}");
    const N: u64 = 8;
    let pool = mem::pool_split(slots::MEMORY_POOL, 256).map_err(|x| e("pool split", x))?;
    let left = || mem::pool_remaining_in(pool).map_err(|x| e("pool", x));
    let base = left()?;
    let img = mem::alloc_frames_from(pool, N, 1).map_err(|x| e("image", x))?;
    let iva = mem::reserve_va(N);
    mem::map_into(0, img, iva, Rights::RW, 0, N).map_err(|x| e("map image", x))?;
    for i in 0..N {
        word(iva, i).store(7000 + i, Ordering::SeqCst);
    }
    let obj = mem::anon_create(pool, 64).map_err(|x| e("create", x))?;
    // Pages 2..6 of the image at object pages 10..14.
    mem::anon_attach(obj, 10, img, 2, 4).map_err(|x| e("attach", x))?;
    if mem::anon_attach(obj, 12, img, 0, 1) != Err(prism_abi::Error::AlreadyMapped) {
        return Err(format!("attach over a present page was not refused"));
    }
    let va = mem::reserve_va(64);
    mem::map_into(0, obj, va, Rights::RW, 0, 64).map_err(|x| e("map object", x))?;
    let used_attached = base - left()?;
    let read = word(va, 11).load(Ordering::SeqCst);
    let (pi, _) = mem::query(0, iva + 3 * 4096).map_err(|x| e("query image", x))?;
    let (pr, rr) = mem::query(0, va + 11 * 4096).map_err(|x| e("query object", x))?;
    if read != 7003 || pi != pr || rr.contains(Rights::WRITE) {
        return Err(format!("attached page: read {read}, frames {pi:#x} / {pr:#x}, rights {rr:?} (want 7003, the same frame, read-only)"));
    }
    word(va, 11).store(1, Ordering::SeqCst);
    let (pw, _) = mem::query(0, va + 11 * 4096).map_err(|x| e("query object", x))?;
    let (img3, obj3) = (word(iva, 3).load(Ordering::SeqCst), word(va, 11).load(Ordering::SeqCst));
    let used_copy = base - left()?;
    if pw == pi || img3 != 7003 || obj3 != 1 || used_copy != used_attached + 1 {
        return Err(format!("write: frame {pw:#x} (image {pi:#x}), image reads {img3}, object reads {obj3}, charged {used_copy} after {used_attached}"));
    }
    // The image's capability and mapping go: the object still reads its pages.
    mem::unmap_from(0, iva, N).map_err(|x| e("unmap image", x))?;
    cap::delete(img).map_err(|x| e("delete image", x))?;
    let kept = word(va, 12).load(Ordering::SeqCst);
    if kept != 7004 {
        return Err(format!("after the image's capability went, page 12 reads {kept}"));
    }
    mem::unmap_from(0, va, 64).map_err(|x| e("unmap object", x))?;
    cap::delete(obj).map_err(|x| e("delete object", x))?;
    let after = left()?;
    if after != base {
        return Err(format!("pool {after} of {base} after the object and the image went"));
    }
    // A syscall whose buffer lies in untouched memory beyond its object's budget: the
    // kernel fills the buffer before reading it, and says OutOfMemory (no fault in the
    // kernel).
    // Two pages and the object's page tree (D4).
    let small = mem::pool_split(slots::MEMORY_POOL, 2 + ANON_TABLES).map_err(|x| e("pool split", x))?;
    let tight = mem::anon_create(small, 8).map_err(|x| e("create tight", x))?;
    let tva = mem::reserve_va(8);
    mem::map_into(0, tight, tva, Rights::RW, 0, 8).map_err(|x| e("map tight", x))?;
    word(tva, 0).store(1, Ordering::SeqCst);
    word(tva, 1).store(1, Ordering::SeqCst);
    let r = prism_rt::sys::syscall2(prism_abi::Syscall::DebugLog, tva + 4 * 4096, 64);
    mem::unmap_from(0, tva, 8).map_err(|x| e("unmap tight", x))?;
    cap::delete(tight).map_err(|x| e("delete tight", x))?;
    if r != prism_abi::Error::OutOfMemory as i64 {
        return Err(format!("a syscall buffer beyond its object's budget: {r} (want OutOfMemory)"));
    }
    Ok(format!("4 image pages attached read-only, a write copied 1, pool back to {after}; a syscall buffer beyond its budget: OutOfMemory"))
}

static mut BLOCKS: [usize; 8192] = [0; 8192];

/// The heap after it ran out of memory in the middle of a chunk: the pages it had
/// mapped by then must not stop it from growing once memory is back. Before
/// `mem::heap::map_fresh` handled them the kernel refused every later try ("map: ... is
/// mapped already", seen under Node's tests on 2026-12-18), the process could never
/// allocate from that range again, and it lost a frame at each try. Both ranges are
/// tried: the big heap's chunks and the small blocks' slabs. Running out is played by
/// `STARVE_AFTER` (taking the node's real memory away would starve the services too).
fn heap_partial() -> Result<alloc::string::String, alloc::string::String> {
    use core::alloc::Layout;
    use core::sync::atomic::Ordering;
    let starve = &mem::heap::STARVE_AFTER;
    let big = Layout::from_size_align(4 << 20, 4096).unwrap();
    let small = Layout::from_size_align(4096, 4096).unwrap();
    let before = mem::pool_remaining().unwrap_or(0);
    // 1. The big heap: 4 MiB asked for when 9 more frames are to be had. First what the
    // heap has free already is taken, so that the next block needs a new chunk.
    starve.store(0, Ordering::Relaxed);
    let mut filler = [core::ptr::null_mut::<u8>(); 64];
    let mut fill = 0;
    while fill < filler.len() {
        // SAFETY: as below.
        let p = unsafe { alloc::alloc::alloc(big) };
        if p.is_null() {
            break;
        }
        filler[fill] = p;
        fill += 1;
    }
    starve.store(9, Ordering::Relaxed);
    // SAFETY (every alloc and dealloc here): the global allocator's contract; a block
    // is written only when it is not null and freed with its layout.
    let refused = unsafe { alloc::alloc::alloc(big) };
    let kept = 9 - starve.swap(u64::MAX, Ordering::Relaxed);
    for p in &filler[..fill] {
        // SAFETY: blocks from `alloc` with this layout.
        unsafe { alloc::alloc::dealloc(*p, big) };
    }
    if !refused.is_null() {
        return Err(alloc::format!("4 MiB given with 9 frames to be had ({fill} filler blocks, {kept} pages mapped by the try, block at {refused:p})"));
    }
    if kept == 0 {
        return Err(alloc::format!("the refused growth mapped nothing: not the case meant"));
    }
    let again = unsafe { alloc::alloc::alloc(big) };
    if again.is_null() {
        return Err(alloc::format!("with the memory back the heap still does not grow (the try before had mapped {kept} pages)"));
    }
    // Every page is there and writable.
    for i in (0..big.size()).step_by(4096) {
        unsafe { again.add(i).write_volatile(i as u8) };
    }
    unsafe { alloc::alloc::dealloc(again, big) };
    // 2. The small blocks: 4 KiB blocks until one is refused, 9 more frames to be had.
    starve.store(9, Ordering::Relaxed);
    // SAFETY: one thread.
    let blocks = unsafe { &mut *core::ptr::addr_of_mut!(BLOCKS) };
    let mut n = 0;
    while n < blocks.len() {
        let p = unsafe { alloc::alloc::alloc(small) };
        if p.is_null() {
            break;
        }
        blocks[n] = p as usize;
        n += 1;
    }
    let kept_small = 9 - starve.swap(u64::MAX, Ordering::Relaxed);
    let more = if n < blocks.len() { unsafe { alloc::alloc::alloc(small) } } else { core::ptr::null_mut() };
    let ok = !more.is_null();
    if ok {
        unsafe { more.write_volatile(1) };
        unsafe { alloc::alloc::dealloc(more, small) };
    }
    for p in &blocks[..n] {
        unsafe { alloc::alloc::dealloc(*p as *mut u8, small) };
    }
    if n == blocks.len() {
        return Err(alloc::format!("{n} small blocks given with 9 frames to be had"));
    }
    if !ok {
        return Err(alloc::format!("with the memory back the small blocks' region still does not grow ({n} blocks before the refusal, {kept_small} pages mapped by the unfinished try)"));
    }
    // What the two refusals and the retries cost: the chunks themselves, nothing lost.
    let used = before.saturating_sub(mem::pool_remaining().unwrap_or(0));
    Ok(alloc::format!("a 4 MiB block refused after {kept} pages were mapped, given once memory was back; {n} blocks of 4 KiB, a refusal after {kept_small} more pages, one more block once memory was back; {used} frames taken in all"))
}

/// The address cursor of `mem::reserve_va` comes back to the upper half of its region at
/// its end instead of running into the heap, and `mem::map_anywhere` steps past a range
/// that is still mapped there (netd panicked after 5 days when it did not, VM 136).
fn va_wrap() -> Result<alloc::string::String, alloc::string::String> {
    use core::sync::atomic::Ordering;
    use prism_abi::Error;
    let e = |what: &str, err: Error| alloc::format!("{what}: {err:?}");
    let f = mem::alloc_frames(4).map_err(|x| e("frame", x))?;
    let laps = mem::VA_LAPS.load(Ordering::Relaxed);
    // A mapping that stays, where the cursor lands after the wrap: the first reservation
    // past the end must step over it.
    let end = mem::va_near_end(0);
    // VA_WRAP: the region is [end/2, end) and the cursor comes back to its middle.
    let wrap = (end >> 1) + (end >> 2);
    mem::map_into(0, f, wrap, Rights::RW, 0, 4).map_err(|x| e("the mapping that stays", x))?;
    mem::va_near_end(8);
    let mut got = alloc::vec::Vec::new();
    for i in 0..6 {
        let va = mem::map_frame(f, 4, Rights::RW).map_err(|x| e(&alloc::format!("map {i}"), x))?;
        if va + 4 * 4096 > end {
            return Err(alloc::format!("map {i} at {va:#x} runs past the end {end:#x}"));
        }
        // SAFETY: va maps 4 writable pages of f.
        unsafe { (va as *mut u64).write_volatile(i) };
        got.push(va);
    }
    let laps = mem::VA_LAPS.load(Ordering::Relaxed) - laps;
    if laps == 0 {
        return Err(alloc::format!("the cursor did not wrap: {got:x?}"));
    }
    if got.iter().any(|&va| va < wrap + 4 * 4096 && va + 4 * 4096 > wrap) {
        return Err(alloc::format!("a mapping landed on the one that stays at {wrap:#x}: {got:x?}"));
    }
    for va in got.iter().copied().chain([wrap]) {
        mem::unmap_from(0, va, 4).map_err(|x| e("unmap", x))?;
    }
    let _ = cap::delete(f);
    Ok(alloc::format!("{} maps, {laps} wrap(s), first after the wrap at {:#x} past the one that stays at {wrap:#x}", got.len(), got.iter().copied().filter(|&v| v >= wrap).min().unwrap_or(0)))
}
