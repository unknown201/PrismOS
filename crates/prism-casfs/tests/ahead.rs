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
