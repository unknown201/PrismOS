//! Re-chunking only what changed (`Pool::rechunk`): after any mix of writes, appends and
//! truncations, a file's chunk list is exactly the one chunking its final content from
//! scratch would give (so dedup across files and versions is unchanged), it reads back as
//! written after a remount, and small writes in a large file re-chunk a few chunks, not
//! the rest of the file.
use prism_casfs::dev::MemDev;
use prism_casfs::layout::ChunkProfile;
use prism_casfs::pool::OpenFlags;
use prism_casfs::{FormatOptions, Pool};

const SECRET: &[u8] = b"a long host-supplied pool secret";

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn pool(m: &MemDev, d: &MemDev, avg: u32) -> Pool {
    let opts = FormatOptions {
        pool_id: [5; 16],
        profile: ChunkProfile::from_avg(avg).unwrap(),
        seg_blocks: 1024,
        time: 1000,
        encrypt: Some((SECRET.to_vec(), [7; 28])),
    };
    let mut p = Pool::format(Box::new(m.clone()), Box::new(d.clone()), opts).unwrap();
    p.policy.dirty_bytes = u64::MAX;
    p
}

fn w() -> OpenFlags {
    OpenFlags { write: true, ..OpenFlags::default() }
}

fn read_all(p: &mut Pool, id: u64) -> Vec<u8> {
    let h = p.open(id, OpenFlags::default()).unwrap();
    let size = p.stat(id).unwrap().size as usize;
    let b = p.read(h, 0, size).unwrap();
    p.close(h).unwrap();
    b
}

/// The chunk list a fresh pool makes from `content` written at once.
fn fresh_chunks(content: &[u8], avg: u32) -> prism_casfs::pool::ChunkList {
    let (m, d) = (MemDev::new(16384), MemDev::new(65536));
    let mut p = pool(&m, &d, avg);
    let id = p.create(0, &["t"], Some("/f")).unwrap();
    let h = p.open(id, w()).unwrap();
    p.write(h, 0, content).unwrap();
    p.close(h).unwrap();
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    p.chunk_digests(id).unwrap().unwrap_or_default()
}

/// One random round of changes to the file (mirrored in `want`).
fn change(p: &mut Pool, id: u64, want: &mut Vec<u8>, rng: &mut Rng) {
    let h = p.open(id, w()).unwrap();
    match rng.below(5) {
        // A few small writes anywhere (a database's pages).
        0 | 1 => {
            for _ in 0..1 + rng.below(6) {
                let len = 1 + rng.below(8192) as usize;
                let at = rng.below(want.len() as u64 + 1) as usize;
                let data = rng.bytes(len);
                if want.len() < at + len {
                    want.resize(at + len, 0);
                }
                want[at..at + len].copy_from_slice(&data);
                p.write(h, at as u64, &data).unwrap();
            }
        }
        // An append.
        2 => {
            let data = { let n = 1 + rng.below(300_000) as usize; rng.bytes(n) };
            let at = want.len();
            want.extend_from_slice(&data);
            p.write(h, at as u64, &data).unwrap();
        }
        // A truncation, sometimes grown again with a write past it.
        3 => {
            let to = rng.below(want.len() as u64 + 1) as usize;
            want.truncate(to);
            p.truncate(h, to as u64).unwrap();
            if rng.below(2) == 0 {
                let data = { let n = 1 + rng.below(100_000) as usize; rng.bytes(n) };
                let at = to + rng.below(50_000) as usize;
                want.resize(at, 0);
                want.extend_from_slice(&data);
                p.write(h, at as u64, &data).unwrap();
            }
        }
        // A rewrite from offset 0 shifted (ffmpeg's faststart).
        _ => {
            let mut shifted = { let n = 1 + rng.below(40_000) as usize; rng.bytes(n) };
            shifted.extend_from_slice(want);
            p.write(h, 0, &shifted).unwrap();
            *want = shifted;
        }
    }
    p.close(h).unwrap();
}

#[test]
fn a_ranged_rechunk_equals_a_full_one() {
    for (seed, avg) in [(1u64, 16 << 10), (2, 16 << 10), (3, 64 << 10), (4, 32 << 10)] {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let (m, d) = (MemDev::new(16384), MemDev::new(65536));
        let mut p = pool(&m, &d, avg);
        let id = p.create(0, &["t"], Some("/f")).unwrap();
        let mut want = { let n = 600_000 + rng.below(800_000) as usize; rng.bytes(n) };
        let h = p.open(id, w()).unwrap();
        p.write(h, 0, &want).unwrap();
        p.close(h).unwrap();
        p.commit(prism_casfs::Trigger::Explicit).unwrap();
        for round in 0..30 {
            change(&mut p, id, &mut want, &mut rng);
            // Sometimes two rounds go into one commit (several changes in one materialize).
            if rng.below(3) == 0 {
                change(&mut p, id, &mut want, &mut rng);
            }
            p.commit(prism_casfs::Trigger::Explicit).unwrap();
            assert!(read_all(&mut p, id) == want, "seed {seed} round {round}: content differs");
            let got = p.chunk_digests(id).unwrap().unwrap_or_default();
            if want.len() > 4096 {
                assert!(got == fresh_chunks(&want, avg), "seed {seed} round {round}: chunks differ from a full re-chunk ({} bytes)", want.len());
            }
        }
        drop(p);
        let mut q = Pool::mount_with(Box::new(m), Box::new(d), 9000, Some(SECRET)).unwrap();
        assert!(read_all(&mut q, id) == want, "seed {seed}: after a remount the content differs");
    }
}

#[test]
fn small_writes_in_a_large_file_rechunk_a_little() {
    let mut rng = Rng(77);
    let (m, d) = (MemDev::new(16384), MemDev::new(131072));
    let mut p = pool(&m, &d, 16 << 10);
    let id = p.create(0, &["t"], Some("/db")).unwrap();
    let size = 24 << 20;
    let mut want = rng.bytes(size);
    let h = p.open(id, w()).unwrap();
    p.write(h, 0, &want).unwrap();
    p.close(h).unwrap();
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    // 200 pages of 4 KiB at random places, then one commit.
    let before = p.flow;
    let h = p.open(id, w()).unwrap();
    for _ in 0..200 {
        let at = (rng.below((size / 4096) as u64) * 4096) as usize;
        let data = rng.bytes(4096);
        want[at..at + 4096].copy_from_slice(&data);
        p.write(h, at as u64, &data).unwrap();
    }
    p.close(h).unwrap();
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    let f = p.flow.since(&before);
    println!("200 writes of 4 KiB in a {size}-byte file: {} new chunk bytes, {} re-read for materialize", f.chunk_new, f.miss_bytes[1]);
    // Each write re-chunks about the chunks around it (16 KiB average, 64 KiB at most):
    // far below the file (whole-file re-chunking made ~24 MiB per commit).
    assert!(f.chunk_new < 200 * 160 << 10, "{} new chunk bytes", f.chunk_new);
    assert!(read_all(&mut p, id) == want);
    assert!(p.chunk_digests(id).unwrap().unwrap_or_default() == fresh_chunks(&want, 16 << 10));
}

/// A file overwritten in place commit after commit (a database's pages) moves to fixed
/// 16 KiB pages after three such commits: then every chunk is one page of its content, and a
/// 4 KiB write rewrites the page it touched, not a content-defined chunk around it.
#[test]
fn a_database_file_moves_to_pages() {
    const PAGE: usize = 16 << 10;
    let mut rng = Rng(99);
    let (m, d) = (MemDev::new(16384), MemDev::new(131072));
    let mut p = pool(&m, &d, 512 << 10);
    let id = p.create(0, &["t"], Some("/db")).unwrap();
    let size = 4 << 20;
    let mut want = rng.bytes(size);
    let h = p.open(id, w()).unwrap();
    p.write(h, 0, &want).unwrap();
    p.close(h).unwrap();
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    let page_write = |p: &mut Pool, want: &mut Vec<u8>, rng: &mut Rng| {
        let at = (rng.below((size / 4096) as u64) * 4096) as usize;
        let data = rng.bytes(4096);
        want[at..at + 4096].copy_from_slice(&data);
        let h = p.open(id, w()).unwrap();
        p.write(h, at as u64, &data).unwrap();
        p.close(h).unwrap();
        p.commit(prism_casfs::Trigger::Explicit).unwrap();
    };
    for _ in 0..3 {
        page_write(&mut p, &mut want, &mut rng);
    }
    let pages = |p: &mut Pool, want: &[u8]| {
        let list = p.chunk_digests(id).unwrap().unwrap_or_default();
        assert_eq!(list.len(), want.len().div_ceil(PAGE), "not in pages");
        for (i, (digest, len)) in list.iter().enumerate() {
            let page = &want[i * PAGE..((i + 1) * PAGE).min(want.len())];
            assert_eq!(*len as usize, page.len());
            assert_eq!(*digest, *blake3::hash(page).as_bytes(), "page {i} is not the content's");
        }
    };
    pages(&mut p, &want);
    // From here a 4 KiB write rewrites one page (two when it straddles none: aligned here).
    let before = p.flow;
    for _ in 0..50 {
        page_write(&mut p, &mut want, &mut rng);
    }
    let f = p.flow.since(&before);
    println!("50 commits of one 4 KiB page write each: {} new chunk bytes ({} per write)", f.chunk_new, f.chunk_new / 50);
    assert!(f.chunk_new <= 50 * PAGE as u64, "{} new chunk bytes", f.chunk_new);
    pages(&mut p, &want);
    assert!(read_all(&mut p, id) == want);
    drop(p);
    let mut q = Pool::mount_with(Box::new(m), Box::new(d), 9000, Some(SECRET)).unwrap();
    assert!(read_all(&mut q, id) == want);
}

/// A file that grows (a log, a WAL) never moves to pages, however small its writes.
#[test]
fn an_appending_file_keeps_its_chunks() {
    let mut rng = Rng(5);
    let (m, d) = (MemDev::new(16384), MemDev::new(131072));
    let mut p = pool(&m, &d, 512 << 10);
    let id = p.create(0, &["t"], Some("/wal")).unwrap();
    let mut want = rng.bytes(2 << 20);
    let h = p.open(id, w()).unwrap();
    p.write(h, 0, &want).unwrap();
    p.close(h).unwrap();
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    for _ in 0..10 {
        let data = rng.bytes(4096);
        let at = want.len();
        want.extend_from_slice(&data);
        let h = p.open(id, w()).unwrap();
        p.write(h, at as u64, &data).unwrap();
        p.close(h).unwrap();
        p.commit(prism_casfs::Trigger::Explicit).unwrap();
    }
    assert_eq!(p.flow.paged_files, 0);
    assert!(read_all(&mut p, id) == want);
    assert!(p.chunk_digests(id).unwrap().unwrap_or_default() == fresh_chunks(&want, 512 << 10));
}
