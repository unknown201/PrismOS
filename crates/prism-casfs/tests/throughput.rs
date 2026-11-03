//! Throughput of the store's CPU path (not run by default):
//! `cargo test -p prism-casfs --release --test throughput -- --ignored --nocapture`.
//! Each line is one stage over 16 MiB of noise in 512 KiB pieces, then a whole encrypted
//! pool write (64 KiB writes, FastCDC, BLAKE3, ChaCha20-Poly1305) and read back.

use std::time::Instant;

use prism_casfs::cdc;
use prism_casfs::crypt::PoolKey;
use prism_casfs::dev::MemDev;
use prism_casfs::layout::ChunkProfile;
use prism_casfs::pool::OpenFlags;
use prism_casfs::{FormatOptions, Pool, Trigger};

const TOTAL: usize = 16 << 20;
const PIECE: usize = 512 << 10;

fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn rate(what: &str, t: Instant, bytes: usize) {
    let s = t.elapsed().as_secs_f64();
    println!("{what:<28} {:>8.1} MB/s", bytes as f64 / s / 1e6);
}

#[test]
#[ignore]
fn store_cpu_path() {
    let data = noise(TOTAL);
    let key = PoolKey::from_cluster_secret(b"throughput");

    let t = Instant::now();
    for p in data.chunks(PIECE) {
        std::hint::black_box(blake3::hash(p));
    }
    rate("blake3", t, TOTAL);

    let prof = ChunkProfile::DEFAULT;
    let t = Instant::now();
    let mut at = 0;
    while at < data.len() {
        at += cdc::cut(&prof, &data[at..], true).unwrap();
    }
    rate("fastcdc", t, TOTAL);

    let id = [5u8; 32];
    let mut sealed = Vec::new();
    let t = Instant::now();
    for p in data.chunks(PIECE) {
        let mut b = p.to_vec();
        key.seal_content(b"chunk", &id, &mut b);
        sealed.push(b);
    }
    rate("chacha20poly1305 seal", t, TOTAL);
    let t = Instant::now();
    for b in &mut sealed {
        key.open_content(b"chunk", &id, b).unwrap();
    }
    rate("chacha20poly1305 open", t, TOTAL);

    let o = FormatOptions {
        pool_id: [1; 16],
        profile: ChunkProfile::DEFAULT,
        seg_blocks: 1024,
        time: 1,
        encrypt: Some((b"throughput".to_vec(), [9; 28])),
    };
    let mut pool = Pool::format(Box::new(MemDev::new(8192)), Box::new(MemDev::new(16384)), o).unwrap();
    let id = pool.create(1, &[], Some("/big")).unwrap();
    let h = pool.open(id, OpenFlags { write: true, ..Default::default() }).unwrap();
    let t = Instant::now();
    for (i, p) in data.chunks(64 << 10).enumerate() {
        pool.write(h, (i * (64 << 10)) as u64, p).unwrap();
    }
    pool.close(h).unwrap();
    pool.commit(Trigger::Explicit).unwrap();
    rate("pool write + commit", t, TOTAL);
    let h = pool.open(id, OpenFlags::default()).unwrap();
    let t = Instant::now();
    let mut n = 0;
    for i in 0..TOTAL / (64 << 10) {
        n += pool.read(h, (i * (64 << 10)) as u64, 64 << 10).unwrap().len();
    }
    rate("pool read (64 KiB reads)", t, TOTAL);
    assert_eq!(n, TOTAL);
}
