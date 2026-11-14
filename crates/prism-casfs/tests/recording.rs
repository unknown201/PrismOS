//! Frigate's recording pattern on an in-memory pool (not run by default):
//! `cargo test -p prism-casfs --release --test recording -- --ignored --nocapture`.
//!
//! Five recorders append 64 KiB writes to a segment file each (about 1 MB/s apiece), close
//! it at 10 MB and move it into place, while the oldest segments are deleted once the pool
//! is 70% full; between requests casd's tick runs (a commit when the policy says so, the
//! cleaner when nothing is dirty). casd's settings: encrypted, 8 MiB of dirty data before a
//! commit. Each request kind's worst latency is printed with the phases of the slowest
//! request (`Pool::phases`), and the test fails if any single request takes over 2 s: on
//! piper one write took 25.7 s of casd's work and stopped a camera's recording.
use std::time::Instant;

use prism_casfs::dev::MemDev;
use prism_casfs::layout::ChunkProfile;
use prism_casfs::pool::{OpenFlags, Phases};
use prism_casfs::{FormatOptions, Pool};

const META: u64 = 16384; // 64 MiB of metadata pages
const DATA: u64 = 131072; // 512 MiB of data
const PIECE: usize = 64 << 10;
const SEGMENT: usize = 10 << 20;
const RECORDERS: usize = 5;
const LIMIT_US: u64 = 2_000_000;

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

static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
fn clock() -> u64 {
    START.get_or_init(Instant::now).elapsed().as_micros() as u64
}

fn w() -> OpenFlags {
    OpenFlags { write: true, ..OpenFlags::default() }
}

/// The worst request of each kind: (microseconds, phases).
#[derive(Default)]
struct Worst(Vec<(&'static str, u64, Phases)>);

impl Worst {
    fn note(&mut self, kind: &'static str, us: u64, p: Phases) {
        match self.0.iter_mut().find(|e| e.0 == kind) {
            Some(e) if e.1 >= us => {}
            Some(e) => *e = (kind, us, p),
            None => self.0.push((kind, us, p)),
        }
    }
}

/// Runs one request, with its phases.
fn timed<T>(pool: &mut Pool, worst: &mut Worst, kind: &'static str, f: impl FnOnce(&mut Pool) -> T) -> T {
    pool.phases = Phases::default();
    let t = clock();
    let r = f(pool);
    let us = clock() - t;
    worst.note(kind, us, pool.phases);
    r
}

#[test]
#[ignore]
fn recording_pattern() {
    let opts = FormatOptions {
        pool_id: [9; 16],
        profile: ChunkProfile::from_avg(512 << 10).unwrap(),
        seg_blocks: 1024, // 4 MiB segments
        time: 1000,
        encrypt: Some((b"a long host-supplied pool secret".to_vec(), [42; 28])),
    };
    let mut pool = Pool::format(Box::new(MemDev::new(META)), Box::new(MemDev::new(DATA)), opts).unwrap();
    pool.clock = clock;
    pool.policy.dirty_bytes = 8 << 20;
    let piece = noise(PIECE, 3);
    let mut worst = Worst::default();
    let mut now_ms = 1000u64;

    // The pool 60% full of older recordings.
    let mut kept: Vec<u64> = Vec::new();
    let fill = (DATA * 4096) as usize * 60 / 100;
    let mut filled = 0;
    let mut n = 0;
    while filled < fill {
        let id = pool.create(0, &["recording"], Some(&format!("/media/old/{n}.mp4"))).unwrap();
        let h = pool.open(id, w()).unwrap();
        for k in 0..SEGMENT / PIECE {
            pool.write(h, (k * PIECE) as u64, &noise(PIECE, (n * 1000 + k) as u64)).unwrap();
        }
        pool.close(h).unwrap();
        kept.push(id);
        filled += SEGMENT;
        n += 1;
    }
    pool.commit(prism_casfs::Trigger::Explicit).unwrap();
    println!("prefilled {} files, {:?}", kept.len(), pool.info().segments_used);

    // Recording: each "second", every recorder appends 1 MB (16 pieces).
    let mut open: Vec<(u64, prism_casfs::Handle, usize, String)> = Vec::new();
    for r in 0..RECORDERS {
        let alias = format!("/media/cache/{r}-0.mp4");
        let id = pool.create(0, &["recording"], Some(&alias)).unwrap();
        let h = pool.open(id, w()).unwrap();
        open.push((id, h, 0, alias));
    }
    let mut segments = 0;
    for second in 0..240 {
        now_ms += 1000;
        pool.set_time(now_ms);
        for r in 0..RECORDERS {
            for _ in 0..16 {
                let (_, h, at, _) = open[r];
                let piece = &piece;
                timed(&mut pool, &mut worst, "write", |p| p.write(h, at as u64, piece).unwrap());
                open[r].2 += PIECE;
            }
            if open[r].2 >= SEGMENT {
                let (id, h, _, alias) = open[r].clone();
                timed(&mut pool, &mut worst, "close", |p| p.close(h).unwrap());
                let to = format!("/media/recordings/{segments}.mp4");
                timed(&mut pool, &mut worst, "rename", |p| p.alias_move(&alias, &to, false).unwrap());
                kept.push(id);
                segments += 1;
                let alias = format!("/media/cache/{r}-{second}.mp4");
                let id = pool.create(0, &["recording"], Some(&alias)).unwrap();
                let h = pool.open(id, w()).unwrap();
                open[r] = (id, h, 0, alias);
            }
        }
        // Frigate's cleanup: the oldest recordings go once the pool is 70% full.
        let i = pool.info();
        if i.segments_used * 100 / i.segments_total.max(1) >= 70 && !kept.is_empty() {
            let id = kept.remove(0);
            timed(&mut pool, &mut worst, "delete", |p| p.delete(id).unwrap());
        }
        // casd's tick: a commit if due, the cleaner when nothing waits.
        timed(&mut pool, &mut worst, "tick", |p| {
            let _ = p.tick().unwrap();
            if p.next_deadline().is_none() && p.clean(1).unwrap().0 > 0 {
                p.commit(prism_casfs::Trigger::Explicit).unwrap();
            }
        });
    }
    let i = pool.info();
    println!("{segments} segments recorded; pool {}/{} segments used; cleaner emptied {}, moved {} MiB", i.segments_used, i.segments_total, i.cleaned_segments, i.cleaned_bytes >> 20);
    let mut over = Vec::new();
    for (kind, us, p) in &worst.0 {
        println!("{kind:<7} worst {:>8} us: {p:?}", us);
        if *us > LIMIT_US {
            over.push(format!("{kind} {} ms", us / 1000));
        }
    }
    assert!(over.is_empty(), "requests over {} ms: {over:?}", LIMIT_US / 1000);
}
