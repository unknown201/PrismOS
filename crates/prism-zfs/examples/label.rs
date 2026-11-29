//! Decode the labels in files holding the first 512 KiB of a pool's disks:
//! `cargo run -p prism-zfs --example label -- <file>...`
use prism_zfs::label::{LABEL_BYTES, Label};

fn main() {
    for path in std::env::args().skip(1) {
        let data = std::fs::read(&path).expect("read");
        for (i, raw) in data.chunks_exact(LABEL_BYTES).enumerate() {
            match Label::parse(raw) {
                Ok(l) => {
                    let ubs = l.uberblocks(raw, 0);
                    println!("{path} label {i}: pool {:?} guid {:#x}, vdev {} of {}, ashift {}, label txg {}, features for read {:?}", l.pool, l.pool_guid, l.vdev_id, l.vdev_children, l.ashift, l.txg, l.features_for_read);
                    println!("  {} uberblocks, txg {}..{}", ubs.len(), ubs.last().map_or(0, |u| u.txg), ubs.first().map_or(0, |u| u.txg));
                    if let Some(u) = ubs.first() {
                        println!("  newest: txg {} version {} time {} root {:?} lsize {} psize {} compression {} checksum {} type {} level {}", u.txg, u.version, u.timestamp, u.root.kind, u.root.lsize, u.root.psize, u.root.compression, u.root.checksum_kind, u.root.object_type, u.root.level);
                    }
                }
                Err(e) => println!("{path} label {i}: {e:?}"),
            }
        }
    }
}
