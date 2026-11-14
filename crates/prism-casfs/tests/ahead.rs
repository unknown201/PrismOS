//! Materializing ahead of the commit (`Pool::materialize_ahead`): five files growing in
//! 64 KiB writes, a step of at most 4 MiB taken every 1 MiB written (casd's tick), then
//! the commit. Every byte reads back as written, before and after the commit, and the
//! commit's own materialize is left with a small part of the data.
use prism_casfs::dev::MemDev;
use prism_casfs::layout::ChunkProfile;
use prism_casfs::pool::OpenFlags;
use prism_casfs::{FormatOptions, Pool};

const PIECE: usize = 64 << 10;
const FILE: usize = 6 << 20;
const FILES: usize = 5;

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

fn pool() -> Pool {
    let opts = FormatOptions {
        pool_id: [7; 16],
        profile: ChunkProfile::from_avg(512 << 10).unwrap(),
        seg_blocks: 1024,
        time: 1000,
        encrypt: Some((b"a long host-supplied pool secret".to_vec(), [42; 28])),
    };
    let mut p = Pool::format(Box::new(MemDev::new(16384)), Box::new(MemDev::new(65536)), opts).unwrap();
    // No commit by the policy during the test: only the final one.
    p.policy.dirty_bytes = u64::MAX;
    // Files open for writing are taken ahead at once (these tests are about the step itself).
    p.ahead_open_bytes = 0;
    p
}

/// Writes the files (stepping ahead every 1 MiB when `ahead`), commits, checks every byte;
/// returns (bytes taken ahead, bytes the commit itself materialized).
fn run(ahead: bool) -> (u64, u64) {
    let mut p = pool();
    let w = OpenFlags { write: true, ..OpenFlags::default() };
    let mut files = Vec::new();
    for f in 0..FILES {
        let id = p.create(0, &["recording"], Some(&format!("/media/cache/{f}.mp4"))).unwrap();
        files.push((id, p.open(id, w).unwrap()));
    }
    let mut taken = 0;
    for k in 0..FILE / PIECE {
        for (f, &(_, h)) in files.iter().enumerate() {
            p.write(h, (k * PIECE) as u64, &noise(PIECE, (f * 100_000 + k) as u64)).unwrap();
        }
        if ahead && (k + 1) % 16 == 0 {
            taken += p.materialize_ahead(4 << 20).unwrap();
        }
    }
    let check = |p: &mut Pool| {
        for (f, &(_, h)) in files.iter().enumerate() {
            for k in 0..FILE / PIECE {
                let got = p.read(h, (k * PIECE) as u64, PIECE).unwrap();
                assert!(got == noise(PIECE, (f * 100_000 + k) as u64), "file {f} piece {k} differs");
            }
        }
    };
    check(&mut p);
    let before = p.phases.materialized_bytes;
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    let committed = p.phases.materialized_bytes - before;
    check(&mut p);
    for (_, h) in files {
        p.close(h).unwrap();
    }
    (taken, committed)
}

#[test]
fn materialize_ahead_keeps_content_and_shrinks_the_commit() {
    let (_, without) = run(false);
    let (taken, with) = run(true);
    println!("commit materialized {with} bytes after {taken} taken ahead (without stepping ahead: {without})");
    assert!(taken > 0, "nothing was taken ahead");
    assert!(with < without / 2, "the commit still materialized {with} of {without} bytes");
}

const SECRET: &[u8] = b"a long host-supplied pool secret";

fn pool_on(m: &MemDev, d: &MemDev) -> Pool {
    let opts = FormatOptions {
        pool_id: [7; 16],
        profile: ChunkProfile::from_avg(512 << 10).unwrap(),
        seg_blocks: 1024,
        time: 1000,
        encrypt: Some((SECRET.to_vec(), [42; 28])),
    };
    let mut p = Pool::format(Box::new(m.clone()), Box::new(d.clone()), opts).unwrap();
    p.policy.dirty_bytes = u64::MAX;
    p.ahead_open_bytes = 0;
    p
}

fn read_all(p: &mut Pool, id: u64) -> Vec<u8> {
    let h = p.open(id, OpenFlags::default()).unwrap();
    let size = p.stat(id).unwrap().size as usize;
    let b = p.read(h, 0, size).unwrap();
    p.close(h).unwrap();
    b
}

/// Bytes taken ahead and then overwritten before the commit: the commit holds the new
/// bytes (the work ahead is only wasted, never what the file reads).
#[test]
fn overwrite_after_ahead() {
    let (m, d) = (MemDev::new(16384), MemDev::new(65536));
    let mut p = pool_on(&m, &d);
    let id = p.create(0, &["recording"], Some("/media/a.mp4")).unwrap();
    let h = p.open(id, OpenFlags { write: true, ..OpenFlags::default() }).unwrap();
    let mut want = noise(FILE, 1);
    p.write(h, 0, &want).unwrap();
    assert!(p.materialize_ahead(u64::MAX).unwrap() > 0);
    let patch = noise(300_000, 2);
    p.write(h, 1_000_000, &patch).unwrap();
    want[1_000_000..1_300_000].copy_from_slice(&patch);
    p.close(h).unwrap();
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    assert!(read_all(&mut p, id) == want, "the commit does not hold the overwrite");
}

/// Bytes taken ahead, then the file truncated and grown again before the commit.
#[test]
fn truncate_after_ahead() {
    let (m, d) = (MemDev::new(16384), MemDev::new(65536));
    let mut p = pool_on(&m, &d);
    let id = p.create(0, &["recording"], Some("/media/t.mp4")).unwrap();
    let h = p.open(id, OpenFlags { write: true, ..OpenFlags::default() }).unwrap();
    p.write(h, 0, &noise(FILE, 3)).unwrap();
    assert!(p.materialize_ahead(u64::MAX).unwrap() > 0);
    p.truncate(h, 2_000_000).unwrap();
    let tail = noise(500_000, 4);
    p.write(h, 2_000_000, &tail).unwrap();
    p.close(h).unwrap();
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    let mut want = noise(FILE, 3)[..2_000_000].to_vec();
    want.extend_from_slice(&tail);
    assert!(read_all(&mut p, id) == want, "the commit does not hold the truncation and the new tail");
}

/// Power lost after steps ahead and before the commit: mounted again, the file reads as
/// its last commit left it (nothing taken ahead is visible), and the pool works.
#[test]
fn crash_between_ahead_and_commit() {
    let (m, d) = (MemDev::new(16384), MemDev::new(65536));
    let mut p = pool_on(&m, &d);
    let id = p.create(0, &["recording"], Some("/media/c.mp4")).unwrap();
    let h = p.open(id, OpenFlags { write: true, ..OpenFlags::default() }).unwrap();
    let committed = noise(FILE, 5);
    p.write(h, 0, &committed).unwrap();
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    p.write(h, 0, &noise(FILE, 6)).unwrap();
    p.write(h, FILE as u64, &noise(FILE, 7)).unwrap();
    assert!(p.materialize_ahead(u64::MAX).unwrap() > 0);
    // The devices as they are now, steps ahead written, no commit.
    let (m2, d2) = (m.snapshot(), d.snapshot());
    drop(p);
    let mut q = Pool::mount_with(Box::new(m2), Box::new(d2), 5000, Some(SECRET)).unwrap();
    assert!(read_all(&mut q, id) == committed, "a mount after the crash sees bytes taken ahead");
    let id2 = q.create(0, &["recording"], Some("/media/after.mp4")).unwrap();
    let h2 = q.open(id2, OpenFlags { write: true, ..OpenFlags::default() }).unwrap();
    q.write(h2, 0, &noise(FILE, 8)).unwrap();
    q.close(h2).unwrap();
    q.commit(prism_casfs::Trigger::Explicit).unwrap();
    assert!(read_all(&mut q, id2) == noise(FILE, 8));
}

/// ffmpeg's `-movflags +faststart` (Frigate's copy of each kept recording): the file is
/// written, read back, and written again from offset 0 shifted by the index, then closed,
/// with casd stepping ahead throughout. Returns (file size, new chunk bytes).
fn faststart(take_open: bool) -> (u64, u64) {
    let (m, d) = (MemDev::new(16384), MemDev::new(65536));
    let mut p = pool_on(&m, &d);
    p.ahead_open_bytes = if take_open { 0 } else { 16 << 20 };
    let id = p.create(0, &["recording"], Some("/media/f.mp4")).unwrap();
    let h = p.open(id, OpenFlags { write: true, ..OpenFlags::default() }).unwrap();
    let body = noise(FILE, 9);
    let index = noise(40_000, 10);
    let before = p.flow;
    for k in 0..FILE / PIECE {
        p.write(h, (k * PIECE) as u64, &body[k * PIECE..(k + 1) * PIECE]).unwrap();
        if (k + 1) % 16 == 0 {
            p.materialize_ahead(4 << 20).unwrap();
        }
    }
    p.write(h, FILE as u64, &index).unwrap();
    // The shift: read back, written again after the index, the index at the front.
    assert!(p.read(h, 0, FILE).unwrap() == body);
    let mut want = index.clone();
    want.extend_from_slice(&body);
    for k in 0..want.len().div_ceil(PIECE) {
        let end = ((k + 1) * PIECE).min(want.len());
        p.write(h, (k * PIECE) as u64, &want[k * PIECE..end]).unwrap();
        if (k + 1) % 16 == 0 {
            p.materialize_ahead(4 << 20).unwrap();
        }
    }
    p.close(h).unwrap();
    p.materialize_ahead(u64::MAX).unwrap();
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    assert!(read_all(&mut p, id) == want, "the file does not read back as written");
    let new = p.flow.since(&before).chunk_new;
    drop(p);
    let mut q = Pool::mount_with(Box::new(m), Box::new(d), 5000, Some(SECRET)).unwrap();
    assert!(read_all(&mut q, id) == want, "after a remount the file differs");
    (want.len() as u64, new)
}

#[test]
fn faststart_rewrite_is_chunked_once() {
    let (size, new) = faststart(false);
    let (_, eager) = faststart(true);
    println!("faststart: {size} bytes; new chunk bytes {new} left until close, {eager} taken while open");
    assert!(new <= size + size / 10, "{new} new chunk bytes for a {size}-byte file");
    assert!(eager > new, "taking the open file ahead cost nothing extra ({eager} against {new})");
}
