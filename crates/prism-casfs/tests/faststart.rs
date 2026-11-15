//! Frigate's recording moves as VM 135 makes them (not run by default):
//! `cargo test -p prism-casfs --release --test faststart -- --ignored --nocapture`.
//!
//! Frigate moves each finished segment from its cache into the store with
//! `ffmpeg -c copy -movflags +faststart`: the file is written front to back, then read back
//! and written again shifted, with its index (`moov`) in front. Five cameras do that at
//! once while casd's tick runs between requests (a commit when the policy says so,
//! materialize-ahead, the cleaner under pressure), and a reader stands for Frigate's API:
//! SQLite's stat and a page read of its database between the writers' requests.
//!
//! casd serves one request at a time, so a reader waits as long as the request it
//! arrived behind: the figures are each request's own time (reads' wait is the writers'
//! and the tick's), the per-commit materialize time, and the amplification: chunks
//! stored, and bytes re-read from the device to materialize, per byte written.
use std::time::Instant;

use prism_casfs::dev::MemDev;
use prism_casfs::layout::ChunkProfile;
use prism_casfs::pool::OpenFlags;
use prism_casfs::{FormatOptions, Pool};

const META: u64 = 16384; // 64 MiB of metadata pages
const DATA: u64 = 524288; // 2 GiB of data
const PIECE: usize = 64 << 10;
const CAMERAS: usize = 5;
const MOOV: usize = 48 << 10;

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

fn pct(v: &mut [u64], p: f64) -> u64 {
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    v[((v.len() - 1) as f64 * p) as usize]
}

/// One camera's move: (handle, size of the segment, bytes written so far, phase).
/// Phase 0: writing front to back; 1: reading back; 2: writing again with moov in front.
struct Move {
    h: prism_casfs::Handle,
    size: usize,
    done: usize,
    phase: u8,
    seed: u64,
}

#[test]
#[ignore]
fn faststart_moves_with_api_reads() {
    let opts = FormatOptions {
        pool_id: [9; 16],
        profile: ChunkProfile::from_avg(64 << 10).unwrap(),
        seg_blocks: 8192, // 32 MiB segments, as on VM 135
        time: 1000,
        encrypt: Some((b"a long host-supplied pool secret".to_vec(), [42; 28])),
    };
    let mut pool = Pool::format(Box::new(MemDev::new(META)), Box::new(MemDev::new(DATA)), opts).unwrap();
    pool.clock = clock;
    pool.policy.dirty_bytes = 8 << 20;
    let w = OpenFlags { write: true, ..OpenFlags::default() };
    // Frigate's database, read a page at a time; a checkpoint writes pages into it after
    // each segment (FASTSTART_DB_PAGES of them, scattered; 0: none).
    let db_mb: usize = std::env::var("FASTSTART_DB_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(64);
    let db_pages: u64 = std::env::var("FASTSTART_DB_PAGES").ok().and_then(|v| v.parse().ok()).unwrap_or(32);
    let db = pool.create(0, &["frigate"], Some("/config/frigate.db")).unwrap();
    let h = pool.open(db, w).unwrap();
    pool.write(h, 0, &noise(db_mb << 20, 7)).unwrap();
    pool.close(h).unwrap();
    let dbw = pool.open(db, w).unwrap();
    pool.commit(prism_casfs::Trigger::Explicit).unwrap();
    let dbh = pool.open(db, OpenFlags::default()).unwrap();

    let before = pool.flow;
    let io0 = *pool.io_data.borrow();
    let (mut writes, mut reads, mut ticks, mut commits_us) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut moves: Vec<Option<Move>> = (0..CAMERAS).map(|_| None).collect();
    // Retention: the oldest recordings go once 250 MB are kept (Frigate's storage maintainer).
    let mut kept: std::collections::VecDeque<(u64, u64)> = std::collections::VecDeque::new();
    let mut kept_bytes = 0u64;
    let mut n = 0u64;
    let mut now_ms = 2000u64;
    let mut written = 0u64;
    let target: u64 = std::env::var("FASTSTART_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(400) << 20;
    let t_start = clock();
    while written < target {
        now_ms += 20;
        pool.set_time(now_ms);
        for cam in 0..CAMERAS {
            if moves[cam].is_none() {
                n += 1;
                let size = (2 << 20) + ((n * 7919) % 4 << 20) as usize; // 2-6 MB
                let id = pool.create(0, &["frigate"], Some(&format!("/media/frigate/recordings/{cam}/{n}.mp4"))).unwrap();
                kept.push_back((id, (size + MOOV) as u64));
                kept_bytes += (size + MOOV) as u64;
                moves[cam] = Some(Move { h: pool.open(id, w).unwrap(), size, done: 0, phase: 0, seed: n });
            }
            let m = moves[cam].as_mut().unwrap();
            let t0 = clock();
            // casd before a write: a free segment, from dead data if need be.
            if pool.free_segments().0 < 2 {
                pool.ensure_free(2).unwrap();
            }
            match m.phase {
                0 => {
                    let len = PIECE.min(m.size - m.done);
                    pool.write(m.h, (MOOV + m.done) as u64, &noise(len, m.seed * 1000 + m.done as u64)).unwrap();
                    written += len as u64;
                    m.done += len;
                    if m.done == m.size {
                        m.phase = 1;
                        m.done = 0;
                    }
                }
                1 => {
                    let len = PIECE.min(m.size - m.done);
                    let _ = pool.read(m.h, (MOOV + m.done) as u64, len).unwrap();
                    m.done += len;
                    if m.done == m.size {
                        m.phase = 2;
                        m.done = 0;
                    }
                }
                _ => {
                    // The shift: moov in front, then the data again (ffmpeg rewrites in place).
                    let len = if m.done == 0 { MOOV } else { PIECE.min(m.size + MOOV - m.done) };
                    pool.write(m.h, m.done as u64, &noise(len, m.seed * 1000 + 7 + m.done as u64)).unwrap();
                    written += len as u64;
                    m.done += len;
                    if m.done == m.size + MOOV {
                        let h = m.h;
                        moves[cam] = None;
                        pool.close(h).unwrap();
                        // The segment's rows reach the database: a checkpoint's pages.
                        for k in 0..db_pages {
                            let page = (n * 2654435761 + k * 40503) % ((db_mb as u64) << 8);
                            pool.write(dbw, page * 4096, &noise(4096, n * 100 + k)).unwrap();
                        }
                    }
                }
            }
            writes.push(clock() - t0);
            // The API between the writers' requests: a stat and a page of the database.
            let t0 = clock();
            pool.stat(db).unwrap();
            let page = (now_ms * 31 + cam as u64) % 1024;
            let _ = pool.read(dbh, page * 4096, 4096).unwrap();
            reads.push(clock() - t0);
        }
        while kept_bytes > 250 << 20 && kept.len() > CAMERAS {
            let (id, size) = kept.pop_front().unwrap();
            pool.delete(id).unwrap();
            kept_bytes -= size;
        }
        // casd's tick: a commit when due, materialize-ahead, the cleaner under pressure.
        let t0 = clock();
        let c0 = pool.phases.commits;
        let m0 = pool.phases.materialize_us;
        pool.tick().unwrap();
        let _ = pool.materialize_ahead(1 << 20).unwrap();
        let _ = pool.maintain(false).unwrap();
        if pool.phases.commits > c0 {
            commits_us.push(pool.phases.materialize_us - m0);
        }
        ticks.push(clock() - t0);
    }
    let secs = (clock() - t_start) as f64 / 1e6;
    let f = pool.flow.since(&before);
    let mb = |b: u64| b as f64 / 1048576.0;
    let all: Vec<u64> = writes.iter().chain(ticks.iter()).copied().collect();
    let worst_wait = *all.iter().max().unwrap_or(&0);
    println!("faststart: {:.0} MB written in {secs:.1} s of casd work ({:.1} MB/s); {} commits", mb(written), mb(written) / secs, commits_us.len());
    let io = *pool.io_data.borrow();
    println!("  data device: {} writes ({:.0} KiB avg), {} reads ({:.0} KiB avg) for {:.0} MB written",
        io.writes - io0.writes, (io.write_blocks - io0.write_blocks) as f64 * 4.0 / (io.writes - io0.writes).max(1) as f64,
        io.reads - io0.reads, (io.read_blocks - io0.read_blocks) as f64 * 4.0 / (io.reads - io0.reads).max(1) as f64, mb(written));
    println!("  chunk cache: {} hits; device misses for clients {:.0} MB, materialize {:.0} MB, other {:.0} MB",
        f.cache_hits, mb(f.miss_bytes[0]), mb(f.miss_bytes[1]), mb(f.miss_bytes[2]));
    let ph = pool.phases;
    let io = *pool.io_data.borrow();
    let per_mb = |us: u64| us as f64 / 1000.0 / mb(written);
    println!("  materialize {:.1} ms per MB written: cut {:.1}, hash {:.1}, seal {:.1}, re-read {:.1}, chunk tree {:.1}, data writes {:.1} (ms per MB)",
        per_mb(ph.materialize_us), per_mb(ph.cut_us), per_mb(ph.hash_us), per_mb(ph.seal_us), per_mb(ph.reread_us), per_mb(ph.chunk_tree_us), per_mb(io.write_us - io0.write_us));
    println!("  files moved to fixed pages: {}; db chunk_avg {:#x}", f.paged_files, pool.stat(db).unwrap().chunk_avg);
    println!("  amplification: chunks stored {:.2}x, re-read to materialize {:.2}x, client reads {:.2}x of written",
        f.chunk_new as f64 / written as f64, f.miss_bytes[1] as f64 / written as f64, f.read as f64 / written as f64);
    println!("  materialize per commit: median {} ms, p95 {} ms, max {} ms", pct(&mut commits_us.clone(), 0.5) / 1000, pct(&mut commits_us.clone(), 0.95) / 1000, pct(&mut commits_us, 1.0) / 1000);
    println!("  writer request: median {} us, p95 {} us, max {} ms; tick: median {} us, p95 {} ms, max {} ms",
        pct(&mut writes.clone(), 0.5), pct(&mut writes.clone(), 0.95), pct(&mut writes, 1.0) / 1000,
        pct(&mut ticks.clone(), 0.5), pct(&mut ticks.clone(), 0.95) / 1000, pct(&mut ticks, 1.0) / 1000);
    println!("  API read (stat + page): median {} us, max {} us; worst wait behind one request {} ms",
        pct(&mut reads.clone(), 0.5), pct(&mut reads, 1.0), worst_wait / 1000);
}
