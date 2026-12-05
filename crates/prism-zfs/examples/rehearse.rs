//! A write to a real pool that writes nothing to it: the pool's disks are read over ssh
//! (one read-only `dd if=<device>` per read, as examples/pool.rs does), and every block
//! the writer writes is kept here, in memory, laid over what is read. The far side is
//! only ever sent `dd if=` and `blockdev --getsize64`: there is no code path in this
//! file that could write there.
//!
//!   cargo run -p prism-zfs --example rehearse -- "<ssh command>" <vdev 0 device>,<vdev 1 device> <dataset> <new folder> [files]
//!
//! It opens the pool as the writer would after the pool's machine stopped (the pool may
//! be imported and in use on the far side: that is why this is a rehearsal), replays the
//! intent logs, makes `<new folder>` in the dataset's root with one small file in it,
//! commits, hands the pool back (exports), and then reads the result back with the
//! reader: the labels, the new file, and the pool's space. It says what it would have
//! written and where. With `files`, that many more small files are made in the folder, a
//! commit after every 64, and the time and the reads each batch took are said: what making
//! many files costs on a dataset of the real size.
use std::collections::{BTreeMap, HashMap};
use std::process::Command;

use prism_zfs::pool::Pool;
use prism_zfs::txg::Writer;
use prism_zfs::{Disks, DisksMut, Error, Result};

const BLOCK: u64 = 512;

struct Overlay {
    ssh: Vec<String>,
    devices: Vec<String>,
    /// What was read from the far side, by (vdev, offset, length).
    cache: HashMap<(u64, u64, usize), Vec<u8>>,
    /// What was written here: (vdev, 512-byte sector number) -> the block.
    written: BTreeMap<(u64, u64), Vec<u8>>,
    reads: u64,
    read_bytes: u64,
    writes: u64,
    flushes: u64,
}

impl Overlay {
    fn remote(&self, command: String) -> Result<Vec<u8>> {
        // The only two commands ever sent.
        assert!(command.starts_with("dd if=") && !command.contains("of=") || command.starts_with("blockdev --getsize64 "), "{command}");
        let out = Command::new(&self.ssh[0]).args(&self.ssh[1..]).arg(&command).output().map_err(|e| Error::Io(e.to_string()))?;
        if !out.status.success() {
            return Err(Error::Io(format!("{command}: {}", String::from_utf8_lossy(&out.stderr))));
        }
        Ok(out.stdout)
    }

    fn device(&self, vdev: u64) -> Result<&String> {
        self.devices.get(vdev as usize).ok_or(Error::Io(format!("no device for vdev {vdev}")))
    }
}

impl Disks for Overlay {
    fn read(&mut self, vdev: u64, offset: u64, buf: &mut [u8]) -> Result<()> {
        if offset % BLOCK != 0 || buf.len() as u64 % BLOCK != 0 {
            return Err(Error::Io(format!("a read not on 512 bytes: {offset} + {}", buf.len())));
        }
        let blocks = buf.len() as u64 / BLOCK;
        let ours = (0..blocks).filter(|i| self.written.contains_key(&(vdev, offset / BLOCK + i))).count() as u64;
        if ours < blocks {
            let key = (vdev, offset, buf.len());
            if !self.cache.contains_key(&key) {
                let got = self.remote(format!("dd if={} bs=512 skip={} count={} status=none", self.device(vdev)?, offset / 512, buf.len() / 512))?;
                if got.len() != buf.len() {
                    return Err(Error::Io(format!("{} of {} bytes at {offset} of vdev {vdev}", got.len(), buf.len())));
                }
                self.reads += 1;
                self.read_bytes += got.len() as u64;
                self.cache.insert(key, got);
            }
            buf.copy_from_slice(&self.cache[&key]);
        }
        for i in 0..blocks {
            if let Some(block) = self.written.get(&(vdev, offset / BLOCK + i)) {
                buf[(i * BLOCK) as usize..((i + 1) * BLOCK) as usize].copy_from_slice(block);
            }
        }
        Ok(())
    }
}

impl DisksMut for Overlay {
    fn write(&mut self, vdev: u64, offset: u64, data: &[u8]) -> Result<()> {
        if offset % BLOCK != 0 || data.len() as u64 % BLOCK != 0 {
            return Err(Error::Io(format!("a write not on 512 bytes: {offset} + {}", data.len())));
        }
        self.device(vdev)?;
        for (i, block) in data.chunks(BLOCK as usize).enumerate() {
            self.written.insert((vdev, offset / BLOCK + i as u64), block.to_vec());
        }
        self.writes += 1;
        Ok(())
    }

    fn size(&mut self, vdev: u64) -> Result<u64> {
        let out = self.remote(format!("blockdev --getsize64 {}", self.device(vdev)?))?;
        String::from_utf8_lossy(&out).trim().parse().map_err(|_| Error::Io("the device's size".into()))
    }

    fn flush(&mut self) -> Result<()> {
        self.flushes += 1;
        Ok(())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (dataset, folder) = (args[2].as_str(), args[3].as_str());
    let mut disks = Overlay {
        ssh: args[0].split_whitespace().map(String::from).collect(),
        devices: args[1].split(',').map(String::from).collect(),
        cache: HashMap::new(),
        written: BTreeMap::new(),
        reads: 0,
        read_bytes: 0,
        writes: 0,
        flushes: 0,
    };
    let before = Pool::open(&mut disks).expect("open the pool");
    let space_before = before.space(&mut disks).expect("the pool's space");
    println!("pool {:?} (guid {}) at txg {}; {} of {} bytes used", before.name, before.guid, before.txg, space_before.1, space_before.0);
    for l in &before.labels {
        println!("vdev {}: ashift {}, {} bytes, label state {} host {:?}", l.vdev_id, l.ashift, l.asize, l.state, l.hostname);
    }
    for line in prism_zfs::txg::pool_obstacles(&before, &mut disks).expect("the pool's obstacles") {
        println!("as it stands: {line}");
    }
    let started = std::time::Instant::now();
    let mut writer = match Writer::open_crashed(&mut disks) {
        Ok(w) => w,
        Err(e) => {
            println!("NOT OPENED for writing: {e:?}");
            std::process::exit(2);
        }
    };
    println!("opened for writing at txg {} after {} reads ({} KiB) in {:.0} s", writer.txg, disks.reads, disks.read_bytes >> 10, started.elapsed().as_secs_f64());
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let when = (now, 0);
    match writer.replay_logs(&mut disks, when) {
        Ok(n) => println!("{n} intent log record(s) replayed"),
        Err(e) => {
            println!("NOT REPLAYED: {e:?}");
            std::process::exit(2);
        }
    }
    let step = |what: &str, r: Result<()>| {
        if let Err(e) = r {
            println!("FAILED at {what}: {e:?}");
            std::process::exit(2);
        }
    };
    let contents = format!("written by PrismOS's ZFS writer (rehearsal) at {now}\n").into_bytes();
    let mut file = 0;
    step("the write", (|| {
        let fs = writer.open_fs(&mut disks, dataset)?;
        let root = writer.lookup(&mut disks, fs, "")?;
        let (uid, gid) = writer.owner(&mut disks, fs, root)?;
        let dir = writer.mkdir(&mut disks, fs, root, folder, 0o755, uid, gid, when)?;
        file = writer.create_file(&mut disks, fs, dir, "hello.txt", 0o644, uid, gid, when)?;
        writer.write_file(&mut disks, fs, file, 0, &contents, when)
    })());
    step("the commit", writer.commit(&mut disks, now));
    println!("committed: the pool would be at txg {}", writer.pool.txg);
    let files: u64 = args.get(4).map_or(0, |n| n.parse().expect("the number of files"));
    let (mut batch, mut reads_before, mut first) = (std::time::Instant::now(), disks.reads, 0);
    for n in 0..files {
        let made: Result<u64> = (|| {
            let fs = writer.open_fs(&mut disks, dataset)?;
            let dir = writer.lookup(&mut disks, fs, folder)?;
            let id = writer.create_file(&mut disks, fs, dir, &format!("part-{n:05}"), 0o644, 0, 0, when)?;
            writer.write_file(&mut disks, fs, id, 0, &contents, when)?;
            Ok(id)
        })();
        let id = match made {
            Ok(id) => id,
            Err(e) => {
                println!("FAILED at file {n}: {e:?}");
                std::process::exit(2);
            }
        };
        if n % 64 == 0 {
            first = id;
        }
        if n % 64 == 63 || n + 1 == files {
            step("a commit", writer.commit(&mut disks, now));
            println!("files to {n}: objects {first} to {id}; {:.1} s and {} reads for the batch and its commit", batch.elapsed().as_secs_f64(), disks.reads - reads_before);
            (batch, reads_before) = (std::time::Instant::now(), disks.reads);
        }
    }
    step("the hand-back", writer.export(&mut disks, now));
    // What would have been written, and where.
    let mut runs: Vec<(u64, u64, u64)> = Vec::new();
    for &(vdev, block) in disks.written.keys() {
        match runs.last_mut() {
            Some((v, start, count)) if *v == vdev && *start + *count == block => *count += 1,
            _ => runs.push((vdev, block, 1)),
        }
    }
    println!("{} writes, {} flushes: {} KiB in {} run(s); {} reads ({} KiB) from the pool in {:.0} s",
        disks.writes, disks.flushes, disks.written.len() as u64 * BLOCK >> 10, runs.len(), disks.reads, disks.read_bytes >> 10, started.elapsed().as_secs_f64());
    for (vdev, start, count) in &runs {
        println!("  vdev {vdev}: {} KiB at byte {}", count * BLOCK >> 10, start * BLOCK);
    }
    // The result, read back as any reader would (through what was written here).
    let after = Pool::open(&mut disks).expect("open the result");
    let space_after = after.space(&mut disks).expect("the result's space");
    println!("the result: txg {} (was {}), {} bytes used (was {}: {:+})", after.txg, before.txg, space_after.1, space_before.1, space_after.1 as i64 - space_before.1 as i64);
    for l in &after.labels {
        println!("  vdev {}: label state {} host {:?} txg {}", l.vdev_id, l.state, l.hostname, l.txg);
    }
    let fs = after.filesystem(&mut disks, dataset).expect("the dataset in the result");
    let found = fs.lookup(&mut disks, &format!("{folder}/hello.txt")).expect("the new file in the result");
    let read = fs.read(&mut disks, found, 0, 4096).expect("read the new file");
    assert_eq!((found, &read), (file, &contents), "the new file reads differently");
    println!("  {dataset}/{folder}/hello.txt is object {found} and reads back right ({} bytes)", read.len());
    let listing = fs.read_dir(&mut disks, fs.root).expect("the dataset's root");
    println!("  the dataset's root has {} entries, {folder:?} among them: {}", listing.len(), listing.iter().any(|e| e.name == folder));
    println!("nothing was written to the pool: this was a rehearsal");
}
