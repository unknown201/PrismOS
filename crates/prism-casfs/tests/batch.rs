//! A commit's writes in batches that complete in any order (`BlockDev::write_many`, blkd's
//! WRITE_VEC), with power cut at every point from its first write to its superblock: a
//! mount afterwards finds the previous commit or the new one, never a mix of the two, and
//! the pool works on. `CrashDev` completes a batch in reverse order and drops every write
//! after its budget.
use prism_casfs::dev::{Budget, CrashDev, MemDev};
use prism_casfs::layout::ChunkProfile;
use prism_casfs::pool::OpenFlags;
use prism_casfs::{FormatOptions, Pool};

const SECRET: &[u8] = b"a long host-supplied pool secret";
const FILES: usize = 12;

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn w() -> OpenFlags {
    OpenFlags { write: true, ..OpenFlags::default() }
}

fn content(state: u64, f: usize) -> Vec<u8> {
    noise(20_000 + f * 3_000, state * 1000 + f as u64)
}

/// Every file as the pool has it (None: no such file).
fn read_files(p: &mut Pool) -> Vec<Option<Vec<u8>>> {
    (0..FILES)
        .map(|f| {
            let id = match p.resolve(&format!("/b/{f}")) {
                Ok(prism_casfs::pool::Entry::Node(id)) => id,
                _ => return None,
            };
            let h = p.open(id, OpenFlags::default()).ok()?;
            let size = p.stat(id).ok()?.size as usize;
            let b = p.read(h, 0, size).ok();
            let _ = p.close(h);
            b
        })
        .collect()
}

/// Rewrite every file with `state`'s content (creating the missing ones) and commit. The
/// handles stay open until after the commit: a close is a durability point of its own (the
/// intent log), and the commit must be the only one here.
fn apply(p: &mut Pool, state: u64) {
    let mut handles = Vec::new();
    for f in 0..FILES {
        let path = format!("/b/{f}");
        let id = match p.resolve(&path) {
            Ok(prism_casfs::pool::Entry::Node(id)) => id,
            _ => p.create(1, &["t"], Some(&path)).unwrap(),
        };
        let h = p.open(id, w()).unwrap();
        p.truncate(h, 0).unwrap();
        p.write(h, 0, &content(state, f)).unwrap();
        handles.push(h);
    }
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    for h in handles {
        p.close(h).unwrap();
    }
}

#[test]
fn a_commit_cut_anywhere_is_the_old_or_the_new() {
    let (m, d) = (MemDev::new(16384), MemDev::new(32768));
    let opts = FormatOptions {
        pool_id: [3; 16],
        profile: ChunkProfile::from_avg(16 << 10).unwrap(),
        seg_blocks: 256,
        time: 1000,
        encrypt: Some((SECRET.to_vec(), [42; 28])),
    };
    let mut p = Pool::format(Box::new(m.clone()), Box::new(d.clone()), opts).unwrap();
    apply(&mut p, 1);
    drop(p);
    let want_old: Vec<Option<Vec<u8>>> = (0..FILES).map(|f| Some(content(1, f))).collect();
    let want_new: Vec<Option<Vec<u8>>> = (0..FILES).map(|f| Some(content(2, f))).collect();
    let mut cut = 0u64;
    let mut runs = 0;
    loop {
        let (m1, d1) = (m.snapshot(), d.snapshot());
        let budget = Budget::blocks(cut);
        let mut q = Pool::mount_with(
            Box::new(CrashDev { inner: m1.clone(), budget: budget.clone() }),
            Box::new(CrashDev { inner: d1.clone(), budget: budget.clone() }),
            5000,
            Some(SECRET),
        )
        .unwrap();
        apply(&mut q, 2);
        let completed = !budget.exhausted();
        drop(q);
        let mut r = Pool::mount_with(Box::new(m1.clone()), Box::new(d1.clone()), 6000, Some(SECRET)).unwrap();
        let got = read_files(&mut r);
        assert!(got == want_old || got == want_new, "power cut after {cut} blocks: a mix of the old and the new commit");
        if completed {
            assert!(got == want_new, "a completed commit is not what the mount finds");
        }
        // The pool works on after the cut.
        apply(&mut r, 3);
        let after: Vec<Option<Vec<u8>>> = (0..FILES).map(|f| Some(content(3, f))).collect();
        assert!(read_files(&mut r) == after, "after a cut at {cut} blocks the pool does not take a new commit");
        runs += 1;
        if completed {
            break;
        }
        cut += if cut < 400 { 1 } else { 5 };
        assert!(runs < 3000, "the commit never completes");
    }
    println!("{runs} cuts, the commit complete after {cut} blocks");
}
