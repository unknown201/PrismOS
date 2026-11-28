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

/// Pool image files (what tools/zfs_vm.py gives real OpenZFS as disks), read only.
struct Files(Vec<std::fs::File>);

impl Disks for Files {
    fn read(&mut self, vdev: u64, offset: u64, buf: &mut [u8]) -> Result<()> {
        use std::io::{Read, Seek, SeekFrom};
        let file = self.0.get_mut(vdev as usize).ok_or(Error::Io(format!("no image for vdev {vdev}")))?;
        file.seek(SeekFrom::Start(offset)).and_then(|_| file.read_exact(buf)).map_err(|e| Error::Io(e.to_string()))
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let devices: Vec<String> = args[1].split(',').map(String::from).collect();
    // "file" as the ssh command: the devices are local image files.
    let mut disks: Box<dyn Disks> = if args[0] == "file" {
        Box::new(Files(devices.iter().map(|d| std::fs::File::open(d).expect("open an image")).collect()))
    } else {
        Box::new(Ssh { ssh: args[0].split_whitespace().map(String::from).collect(), devices, cache: HashMap::new(), reads: 0, bytes: 0 })
    };
    let disks = disks.as_mut();
    let pool = Pool::open(disks).expect("open the pool");
    println!("pool {:?} (guid {}) at txg {}", pool.name, pool.guid, pool.txg);
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    match arg(2) {
        "datasets" => println!("{:?}", pool.datasets(disks, arg(3)).expect("datasets")),
        "ls" => {
            let fs = pool.filesystem(disks, arg(3)).expect("the dataset");
            let folder = fs.lookup(disks, arg(4)).expect("the folder");
            let mut entries = fs.read_dir(disks, folder).expect("its entries");
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            for e in entries {
                let st = fs.stat(disks, e.object).expect("stat");
                println!("{:?} {:>14} {:o} mtime {} {}", e.kind, st.size, st.mode, st.mtime.0, e.name);
            }
        }
        // An object as it is on disk: `dnode <dataset> <path or #number>`.
        "dnode" => {
            let fs = pool.filesystem(disks, arg(3)).expect("the dataset");
            let object = match arg(4).strip_prefix('#') {
                Some(n) => n.parse().expect("a number"),
                None if arg(4).starts_with('@') => 0,
                None => fs.lookup(disks, arg(4)).expect("the path"),
            };
            // "@0", "@1", "@2": the accounting objects (per user, group, project).
            let d = match arg(4).strip_prefix('@') {
                Some(which) => fs.accounting(which.parse().expect("0 to 2")).expect("the object set").expect("an accounting object"),
                None => fs.dnode(disks, object).expect("the object"),
            };
            println!("object {object}: type {} bonus type {} block {} max block {} used {} flags {:#x} spill {}", d.object_type, d.bonus_type, d.block_size, d.max_block, d.used, d.flags(), d.has_spill());
            println!("bonus ({}): {}", d.bonus.len(), d.bonus.iter().map(|b| format!("{b:02x}")).collect::<String>());
            let mut registry = fs.registry.clone();
            registry.sort_by_key(|r| r.1);
            println!("registry: {registry:?}
layouts: {:?}", fs.layouts);
            if let Ok(entries) = prism_zfs::zap::entries(disks, &d) {
                for e in entries.iter().take(12) {
                    println!("  {:?} = {:x?} (cd {})", e.name, e.values, e.cd);
                }
                println!("  {} entries", entries.len());
            }
        }
        "stat" => {
            let fs = pool.filesystem(disks, arg(3)).expect("the dataset");
            let object = fs.lookup(disks, arg(4)).expect("the path");
            println!("{:?}", fs.stat(disks, object).expect("stat"));
        }
        "cat" => {
            let fs = pool.filesystem(disks, arg(3)).expect("the dataset");
            let object = fs.lookup(disks, arg(4)).expect("the path");
            let st = fs.stat(disks, object).expect("stat");
            let mut data = Vec::new();
            while (data.len() as u64) < st.size {
                let piece = fs.read(disks, object, data.len() as u64, 1 << 20).expect("read");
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
            let dnode = pool.mos_object(disks, arg(3).parse().expect("object")).expect("the object");
            let salt = prism_zfs::zap::salt(&dnode.block(disks, 0).expect("its first block")).expect("a table");
            let entries = prism_zfs::zap::entries(disks, &dnode).expect("entries");
            let agree = entries.iter().filter(|e| prism_zfs::zap::hash(salt, e.name.as_bytes()) == e.hash).count();
            println!("salt {salt:#x}: {agree} of {} entries have the hash we compute", entries.len());
        }
        // Walk every block and compare with the space maps: `check [data]` (with `data`,
        // file contents are read and checksummed too).
        "check" => {
            let report = prism_zfs::check::check(&pool, disks, arg(3) == "data").expect("check");
            println!("{} blocks, {} bytes on disk, {} datasets, {} objects", report.blocks, report.bytes, report.datasets, report.objects);
            for p in &report.problems {
                println!("PROBLEM: {p}");
            }
            for a in &report.accounting {
                println!("accounting: {a}");
            }
            if report.problems.is_empty() {
                println!("sound: every block is referenced once and the space maps agree");
            } else {
                std::process::exit(1);
            }
        }
        // What a dataset's objects are made of, counted over a sample: `survey <dataset>
        // <first object> <how many>` (reads only; a writer's unsupported cases show here).
        "survey" => {
            let fs = pool.filesystem(disks, arg(3)).expect("the dataset");
            let first: u64 = arg(4).parse().unwrap_or(1);
            let count: u64 = arg(5).parse().unwrap_or(3200);
            let mut tally: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
            let mut note = |what: String| *tally.entry(what).or_insert(0) += 1;
            let mut largest_folder = (0u64, 0u64);
            println!("{} object numbers in all; looking at {first} to {}", fs.object_count(), first + count - 1);
            for object in first..(first + count).min(fs.object_count()) {
                let Ok(d) = fs.dnode(disks, object) else {
                    note("free object numbers".into());
                    continue;
                };
                note(format!("object type {} (bonus type {})", d.object_type, d.bonus_type));
                if d.has_spill() {
                    note("with a spill block".into());
                }
                if d.block_size > 1 << 17 {
                    note("with blocks above 128K".into());
                }
                if let Ok(p) = d.pointer(disks, 0, 0) {
                    match &p.kind {
                        prism_zfs::blkptr::Kind::Embedded(_) => note("first block embedded in its pointer".into()),
                        prism_zfs::blkptr::Kind::Hole => {}
                        prism_zfs::blkptr::Kind::Stored(dvas) => {
                            note(format!("first block: compression {} checksum {} copies {}", p.compression, p.checksum_kind, dvas.len()));
                            if dvas.iter().any(|v| v.gang) {
                                note("first block is a gang block".into());
                            }
                        }
                    }
                }
                if d.bonus_type != 44 {
                    continue;
                }
                let Ok(attrs) = fs.attributes(&d.bonus) else {
                    note("attributes that do not parse".into());
                    continue;
                };
                let number = |name: &str| attrs.iter().find(|a| a.0 == name).map(|a| u64::from_le_bytes(a.1[..8].try_into().unwrap()));
                let mode = number("ZPL_MODE").unwrap_or(0);
                note(format!("layout {}", u16::from_le_bytes([d.bonus[4], d.bonus[5]]) & 0x3FF));
                if number("ZPL_XATTR").unwrap_or(0) != 0 {
                    note("extended attributes in a hidden folder (old form)".into());
                }
                if attrs.iter().any(|a| a.0 == "ZPL_DXATTR") {
                    note("extended attributes with the system attributes".into());
                }
                if number("ZPL_FLAGS").unwrap_or(0) & 4 == 0 {
                    note("an access list that is not the plain one".into());
                }
                if number("ZPL_DACL_COUNT").unwrap_or(3) != 3 {
                    note(format!("an access list of {} entries", number("ZPL_DACL_COUNT").unwrap_or(0)));
                }
                if prism_zfs::zpl::trivial_acl(mode & 0o7777, mode & 0o170000 == 0o040000).is_err() {
                    note(format!("mode {:o} (needs deny entries)", mode & 0o7777));
                }
                if mode & 0o7000 != 0 {
                    note(format!("special mode bits {:o}", mode & 0o7000));
                }
                if number("ZPL_PROJID").unwrap_or(0) != 0 {
                    note("a project id".into());
                }
                if number("ZPL_UID").unwrap_or(0) > u32::MAX as u64 || number("ZPL_GID").unwrap_or(0) > u32::MAX as u64 {
                    note("an owner from another identity domain".into());
                }
                match mode & 0o170000 {
                    0o040000 => {
                        let entries = number("ZPL_SIZE").unwrap_or(2) - 2;
                        if entries > largest_folder.0 {
                            largest_folder = (entries, object);
                        }
                        if entries > 100_000 {
                            note("folders with more than 100000 entries".into());
                        }
                    }
                    0o100000 => {
                        if number("ZPL_LINKS").unwrap_or(1) > 1 {
                            note("files with several names (hard links)".into());
                        }
                    }
                    0o120000 => note("symbolic links".into()),
                    other => note(format!("file kind {other:o} (device, fifo or socket)")),
                }
            }
            for (what, n) in &tally {
                println!("{n:>8}  {what}");
            }
            println!("largest folder seen: {} entries (object {})", largest_folder.0, largest_folder.1);
        }
        // The intent log records waiting to be replayed, per dataset: `zil`.
        "zil" => {
            for (name, _, dataset) in pool.head_datasets(disks).expect("datasets") {
                let os = pool.dataset_objset(disks, dataset).expect("the object set");
                match prism_zfs::zil::read(disks, os.intent_log_header(), pool.txg) {
                    Ok(log) if log.records.is_empty() && log.blocks.is_empty() => {}
                    Ok(log) => {
                        println!("dataset {name:?}: {} records to replay, {} blocks held by the log", log.records.len(), log.blocks.len());
                        let mut kinds = std::collections::BTreeMap::new();
                        for r in &log.records {
                            *kinds.entry(r.name()).or_insert(0) += 1;
                            if r.kind != prism_zfs::zil::TX_WRITE || arg(3) == "all" {
                                println!("  {}", prism_zfs::zil::describe(r));
                            }
                        }
                        println!("  {kinds:?}");
                    }
                    Err(e) => println!("dataset {name:?}: its log cannot be read: {e:?}"),
                }
            }
        }
        // The blocks that files share (cloned): `clones`.
        "clones" => {
            for vdev in 0..pool.labels.len() as u64 {
                match prism_zfs::brt::Table::open(&pool, disks, vdev).expect("the table") {
                    None => println!("vdev {vdev}: no cloned blocks"),
                    Some(mut table) => {
                        let all = table.all(&pool, disks).expect("its entries");
                        println!("vdev {vdev}: {} shared blocks, {} references beyond the first; e.g. {:x?}", all.len(), all.values().sum::<u64>(), all.iter().take(4).collect::<Vec<_>>());
                    }
                }
            }
        }
        // Could this pool be written, and each of its datasets: `ready` (only reads).
        "ready" => {
            let obstacles = prism_zfs::txg::pool_obstacles(&pool, disks).expect("the pool's state");
            println!("the pool: {}", if obstacles.is_empty() { "nothing in the way".into() } else { format!("{} obstacle(s)", obstacles.len()) });
            for o in &obstacles {
                println!("  {o}");
            }
            for (name, _, _) in pool.head_datasets(disks).expect("datasets") {
                match prism_zfs::zpl::dataset_obstacles(&pool, disks, &name) {
                    Ok(o) if o.is_empty() => println!("dataset {name:?}: nothing in the way"),
                    Ok(o) => println!("dataset {name:?}: {}", o.join("; ")),
                    Err(e) => println!("dataset {name:?}: cannot be examined: {e:?}"),
                }
            }
        }
        // What a writer must know before it may write: `space [vdev metaslab]`.
        "space" => {
            for l in &pool.labels {
                println!("vdev {}: state {} host {:?} ashift {} asize {} metaslabs {} of 2^{} array {} top zap {} special {:?}", l.vdev_id, l.state, l.hostname, l.ashift, l.asize, l.asize >> l.metaslab_shift, l.metaslab_shift, l.metaslab_array, l.top_zap, l.special);
            }
            let (read, write) = pool.active_features(disks).expect("features");
            println!("active for read: {read:?}\nactive for write: {write:?}");
            let mut directory = pool.table(disks, 1).expect("the directory");
            directory.sort_by(|a, b| a.name.cmp(&b.name));
            for e in &directory {
                println!("  {} = {}", e.name, e.number());
            }
            let logs = pool.log_maps(disks).expect("log space maps");
            println!("{} log space maps, txg {:?} to {:?}, {} entries", logs.len(), logs.first().map(|l| l.txg), logs.last().map(|l| l.txg), logs.iter().map(|l| l.entries.len()).sum::<usize>());
            if !arg(4).is_empty() {
                let (vdev, id) = (arg(3).parse().expect("vdev"), arg(4).parse().expect("metaslab"));
                let ms = pool.metaslab(disks, vdev, id, &logs).expect("the metaslab");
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
}
