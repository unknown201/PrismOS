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

/// The recording pattern with no idle gaps on a small pool, writing six times its capacity:
/// the cleaner must keep up from `Pool::maintain` alone (an NVR's steady state, every old
/// segment deleted as a new one is written), no write may fail for space that dead data
/// holds (`Pool::ensure_free`, as casd calls it before a write), and no request may take
/// long. The pool's free and reclaimable space are printed as it goes.
#[test]
#[ignore]
fn recording_never_fills() {
    const DATA_SMALL: u64 = 16384; // 64 MiB
    let opts = FormatOptions {
        pool_id: [5; 16],
        profile: ChunkProfile::from_avg(64 << 10).unwrap(),
        seg_blocks: 256, // 1 MiB segments: 64 of them
        time: 1000,
        encrypt: Some((b"a long host-supplied pool secret".to_vec(), [42; 28])),
    };
    let mut pool = Pool::format(Box::new(MemDev::new(4096)), Box::new(MemDev::new(DATA_SMALL)), opts).unwrap();
    pool.clock = clock;
    pool.policy.dirty_bytes = 8 << 20;
    let capacity = DATA_SMALL * 4096;
    let seg_size = 2 << 20; // 2 MB recordings
    let mut worst = Worst::default();
    let mut now_ms = 1000u64;
    let mut live: std::collections::VecDeque<(u64, u64)> = std::collections::VecDeque::new();
    let mut live_bytes = 0u64;
    let mut clips: std::collections::VecDeque<(u64, u64)> = std::collections::VecDeque::new();
    let mut clip_bytes = 0u64;
    let db_id = pool.create(0, &["database"], Some("/config/frigate.db")).unwrap();
    let db = pool.open(db_id, w()).unwrap();
    let mut db_size = 0u64;
    let mut written = 0u64;
    let mut open: Vec<(u64, prism_casfs::Handle, usize)> = Vec::new();
    for r in 0..RECORDERS {
        let id = pool.create(0, &["recording"], Some(&format!("/media/cache/{r}-start.mp4"))).unwrap();
        open.push((id, pool.open(id, w()).unwrap(), 0));
    }
    let mut n = 0u64;
    let mut step = 0u64;
    while written < 6 * capacity {
        step += 1;
        now_ms += 50;
        pool.set_time(now_ms);
        for r in 0..RECORDERS {
            let (_, h, at) = open[r];
            let piece = noise(PIECE, step * 31 + r as u64);
            timed(&mut pool, &mut worst, "write", |p| {
                // casd before a write (main.rs): a free segment, from dead data if need be.
                if p.free_segments().0 < 2 {
                    p.ensure_free(2).unwrap();
                }
                p.write(h, at as u64, &piece).unwrap_or_else(|e| panic!("write failed after {written} bytes: {e:?}"))
            });
            open[r].2 += PIECE;
            written += PIECE as u64;
            if open[r].2 >= seg_size {
                let (id, h, size) = open[r];
                timed(&mut pool, &mut worst, "close", |p| p.close(h).unwrap());
                n += 1;
                // Every tenth recording is an event clip, kept far longer: it keeps the
                // segments it shares with ordinary recordings part-live after those go.
                if n % 10 == 0 {
                    clips.push_back((id, size as u64));
                    clip_bytes += size as u64;
                } else {
                    live.push_back((id, size as u64));
                    live_bytes += size as u64;
                }
                let id = pool.create(0, &["recording"], Some(&format!("/media/cache/{r}-{n}.mp4"))).unwrap();
                open[r] = (id, pool.open(id, w()).unwrap(), 0);
            }
        }
        // The database grows a page a step and is cut back now and then (a checkpoint).
        let page = noise(4096, step);
        timed(&mut pool, &mut worst, "write", |p| {
            if p.free_segments().0 < 2 {
                p.ensure_free(2).unwrap();
            }
            p.write(db, db_size, &page).unwrap_or_else(|e| panic!("database write failed after {written} bytes: {e:?}"))
        });
        db_size += 4096;
        if db_size >= 2 << 20 {
            timed(&mut pool, &mut worst, "truncate", |p| p.truncate(db, 0).unwrap());
            db_size = 0;
        }
        // Retention: recordings beyond 45% of the pool go, clips beyond 15%, oldest first.
        while live_bytes > capacity * 45 / 100 {
            let (id, size) = live.pop_front().unwrap();
            timed(&mut pool, &mut worst, "delete", |p| p.delete(id).unwrap());
            live_bytes -= size;
        }
        while clip_bytes > capacity * 15 / 100 {
            let (id, size) = clips.pop_front().unwrap();
            timed(&mut pool, &mut worst, "delete", |p| p.delete(id).unwrap());
            clip_bytes -= size;
        }
        // casd's tick, never idle: a commit when due, the cleaner by pressure.
        timed(&mut pool, &mut worst, "tick", |p| {
            let _ = p.tick().unwrap();
            p.maintain(false).unwrap();
        });
        if step % 400 == 0 {
            let (free, total) = pool.free_segments();
            let reclaimable = pool.reclaimable().unwrap();
            println!("{:>4} MiB written: {free}/{total} segments free, {} MiB reclaimable, {} MiB recordings, {} MiB clips", written >> 20, reclaimable >> 20, live_bytes >> 20, clip_bytes >> 20);
        }
    }
    let i = pool.info();
    println!("{} MiB written ({}x the pool); cleaner emptied {} segments, moved {} MiB", written >> 20, written / capacity, i.cleaned_segments, i.cleaned_bytes >> 20);
    let mut over = Vec::new();
    for (kind, us, p) in &worst.0 {
        println!("{kind:<7} worst {:>8} us: cleaner {} us ({} KiB), commits {}", us, p.clean_us, p.cleaned_bytes >> 10, p.commits);
        if *us > LIMIT_US {
            over.push(format!("{kind} {} ms", us / 1000));
        }
    }
    assert!(over.is_empty(), "requests over {} ms: {over:?}", LIMIT_US / 1000);
}
