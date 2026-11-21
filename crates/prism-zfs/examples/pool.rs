//! Read a live pool over ssh, read-only, to develop the reader against the real thing:
//! each block read is one `dd` of the device on the far side (cached here).
//!
//!   cargo run -p prism-zfs --example pool -- "<ssh command>" <vdev 0 device>,<vdev 1 device> <command>
//!
//! Commands: `datasets [path]`, `ls <dataset> <folder>`, `stat <dataset> <path>`,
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
        self.cache.insert((vdev, offset, buf.len()), out.stdout);
        self.reads += 1;
        self.bytes += buf.len() as u64;
        Ok(())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let ssh: Vec<String> = args[0].split_whitespace().map(String::from).collect();
    let mut disks = Ssh { ssh, devices: args[1].split(',').map(String::from).collect(), cache: HashMap::new(), reads: 0, bytes: 0 };
    let pool = Pool::open(&mut disks).expect("open the pool");
    println!("pool {:?} at txg {}", pool.name, pool.txg);
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    match arg(2) {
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
        _ => {}
    }
    println!("{} block reads, {} KiB", disks.reads, disks.bytes >> 10);
}
