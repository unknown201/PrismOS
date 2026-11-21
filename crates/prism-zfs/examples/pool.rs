//! Read a live pool over ssh, read-only, to develop the reader against the real thing:
//! each block read is one `dd` of the device on the far side (cached here).
//!
//!   cargo run -p prism-zfs --example pool -- "<ssh command>" <vdev 0 device>,<vdev 1 device> <command>
//!
//! With PRISM_ZFS_RECORD=<folder>, every block read is also kept as
//! `<folder>/vdev<N>/<byte offset>.bin`: what one run looked at, from which a partial image
//! of the pool is assembled for tests that need real disks (`walk` reads several paths in
//! one run, so under one uberblock).
//!
//! Commands: `walk <dataset> <path>...` (stat each; list a folder and stat its entries;
//! read a file whole), `datasets [path]`, `ls <dataset> <folder>`, `stat <dataset> <path>`,
//! `cat <dataset> <path> <local file>` (writes the file's contents locally).
//! The pool may be imported and in use there: a reader sees the tree of the newest
//! uberblock it read, whose blocks are not reused for some transaction groups.
use std::collections::HashMap;
use std::process::Command;

use prism_zfs::pool::Pool;
use prism_zfs::{Disks, Error, Result};

struct Ssh {
    ssh: Vec<String>,
    devices: Vec<String>,
    cache: HashMap<(u64, u64, usize), Vec<u8>>,
    record: Option<std::path::PathBuf>,
    reads: u64,
    bytes: u64,
}

impl Disks for Ssh {
    fn read(&mut self, vdev: u64, offset: u64, buf: &mut [u8]) -> Result<()> {
        if let Some(hit) = self.cache.get(&(vdev, offset, buf.len())) {
            buf.copy_from_slice(hit);
            return Ok(());
        }
        let device = self.devices.get(vdev as usize).ok_or(Error::Io(format!("no device for vdev {vdev}")))?;
        if offset % 512 != 0 || buf.len() % 512 != 0 {
            return Err(Error::Io("an unaligned read".into()));
        }
        let remote = format!("dd if={device} bs=512 skip={} count={} status=none", offset / 512, buf.len() / 512);
        let out = Command::new(&self.ssh[0]).args(&self.ssh[1..]).arg(remote).output().map_err(|e| Error::Io(e.to_string()))?;
        if out.stdout.len() != buf.len() {
            return Err(Error::Io(format!("{} of {} bytes: {}", out.stdout.len(), buf.len(), String::from_utf8_lossy(&out.stderr))));
        }
        buf.copy_from_slice(&out.stdout);
        if let Some(dir) = &self.record {
            // One file per block, named by its place: a pool's disks are larger than a file
            // may be on some file systems, so the image is assembled from these (qcow2).
            let folder = dir.join(format!("vdev{vdev}"));
            std::fs::create_dir_all(&folder).expect("create the folder");
            std::fs::write(folder.join(format!("{offset}.bin")), &*buf).expect("record the block");
        }
        self.cache.insert((vdev, offset, buf.len()), out.stdout);
        self.reads += 1;
        self.bytes += buf.len() as u64;
        Ok(())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let ssh: Vec<String> = args[0].split_whitespace().map(String::from).collect();
    let mut disks = Ssh { ssh, devices: args[1].split(',').map(String::from).collect(), cache: HashMap::new(), record: std::env::var_os("PRISM_ZFS_RECORD").map(Into::into), reads: 0, bytes: 0 };
    let pool = Pool::open(&mut disks).expect("open the pool");
    println!("pool {:?} at txg {}", pool.name, pool.txg);
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    match arg(2) {
        "walk" => {
            let fs = pool.filesystem(&mut disks, arg(3)).expect("the dataset");
            for path in &args[4..] {
                let object = fs.lookup(&mut disks, path).expect("the path");
                let st = fs.stat(&mut disks, object).expect("stat");
                match st.kind {
                    prism_zfs::pool::Kind::Dir => {
                        let entries = fs.read_dir(&mut disks, object).expect("its entries");
                        for e in &entries {
                            fs.stat(&mut disks, e.object).expect("stat");
                        }
                        println!("{path}: a folder of {} entries", entries.len());
                    }
                    _ => {
                        let mut read = 0u64;
                        while read < st.size {
                            let piece = fs.read(&mut disks, object, read, 1 << 20).expect("read");
                            if piece.is_empty() {
                                break;
                            }
                            read += piece.len() as u64;
                        }
                        println!("{path}: {read} bytes");
                    }
                }
            }
        }
        "datasets" => println!("{:?}", pool.datasets(&mut disks, arg(3)).expect("datasets")),
        "ls" => {
            let fs = pool.filesystem(&mut disks, arg(3)).expect("the dataset");
            let folder = fs.lookup(&mut disks, arg(4)).expect("the folder");
            let mut entries = fs.read_dir(&mut disks, folder).expect("its entries");
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            for e in entries {
                let st = fs.stat(&mut disks, e.object).expect("stat");
                println!("{:?} {:>14} {:o} mtime {} {}", e.kind, st.size, st.mode, st.mtime.0, e.name);
            }
        }
        "stat" => {
            let fs = pool.filesystem(&mut disks, arg(3)).expect("the dataset");
            let object = fs.lookup(&mut disks, arg(4)).expect("the path");
            println!("{:?}", fs.stat(&mut disks, object).expect("stat"));
        }
        "cat" => {
            let fs = pool.filesystem(&mut disks, arg(3)).expect("the dataset");
            let object = fs.lookup(&mut disks, arg(4)).expect("the path");
            let st = fs.stat(&mut disks, object).expect("stat");
            let mut data = Vec::new();
            while (data.len() as u64) < st.size {
                let piece = fs.read(&mut disks, object, data.len() as u64, 1 << 20).expect("read");
                if piece.is_empty() {
                    break;
                }
                data.extend_from_slice(&piece);
            }
            std::fs::write(arg(5), &data).expect("write the local file");
            println!("{} bytes of {:?} written to {}", data.len(), arg(4), arg(5));
        }
        // Check our name hash against every entry of MOS table `object` (a fat one records
        // each entry's hash): `zaphash <object>`.
        "zaphash" => {
            let dnode = pool.mos_object(&mut disks, arg(3).parse().expect("object")).expect("the object");
            let salt = prism_zfs::zap::salt(&dnode.block(&mut disks, 0).expect("its first block")).expect("a table");
            let entries = prism_zfs::zap::entries(&mut disks, &dnode).expect("entries");
            let agree = entries.iter().filter(|e| prism_zfs::zap::hash(salt, e.name.as_bytes()) == e.hash).count();
            println!("salt {salt:#x}: {agree} of {} entries have the hash we compute", entries.len());
        }
        // What a writer must know before it may write: `space [vdev metaslab]`.
        "space" => {
            for l in &pool.labels {
                println!("vdev {}: state {} host {:?} ashift {} asize {} metaslabs {} of 2^{} array {} top zap {} special {:?}", l.vdev_id, l.state, l.hostname, l.ashift, l.asize, l.asize >> l.metaslab_shift, l.metaslab_shift, l.metaslab_array, l.top_zap, l.special);
            }
            let (read, write) = pool.active_features(&mut disks).expect("features");
            println!("active for read: {read:?}\nactive for write: {write:?}");
            let mut directory = pool.table(&mut disks, 1).expect("the directory");
            directory.sort_by(|a, b| a.name.cmp(&b.name));
            for e in &directory {
                println!("  {} = {}", e.name, e.number());
            }
            let logs = pool.log_maps(&mut disks).expect("log space maps");
            println!("{} log space maps, txg {:?} to {:?}, {} entries", logs.len(), logs.first().map(|l| l.txg), logs.last().map(|l| l.txg), logs.iter().map(|l| l.entries.len()).sum::<usize>());
            if !arg(4).is_empty() {
                let (vdev, id) = (arg(3).parse().expect("vdev"), arg(4).parse().expect("metaslab"));
                let ms = pool.metaslab(&mut disks, vdev, id, &logs).expect("the metaslab");
                println!("metaslab {vdev}/{id}: map object {} header {:?}", ms.map_object, ms.header.as_ref().map(|h| (h.length, h.alloc)));
                println!("  unflushed txg {}, {} log entries applied, free {} of {} bytes in {} runs", ms.unflushed_txg, ms.unflushed.len(), ms.free.bytes(), ms.size, ms.free.iter().count());
                if let Some(h) = ms.header.as_ref().and_then(|h| h.histogram) {
                    println!("  histogram on disk  {:?}", h);
                    println!("  histogram computed {:?}", ms.free.histogram(pool.labels[vdev as usize].ashift));
                }
            }
        }
        _ => {}
    }
    println!("{} block reads, {} KiB", disks.reads, disks.bytes >> 10);
}
