//! The write path against a real pool: the base test pool that OpenZFS made
//! (tools/fixtures/zfs-base.sh, two image files in out/zfs-vm). The images are only read;
//! every write goes to memory on top of them. Each test is skipped, with a note, where
//! the images do not exist (they are built once with the OpenZFS VM, tools/zfs_vm.py).
//!
//! What OpenZFS itself thinks of pools we write is tools/test_zfs_rw.py's business; here
//! our own reader and checker judge, which lets a test look at the pool after every
//! commit and after a crash at every single write.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

use prism_zfs::check::check;
use prism_zfs::pool::{Kind, Pool};
use prism_zfs::txg::Writer;
use prism_zfs::zpl::Change;
use prism_zfs::{Disks, DisksMut, Error, Result};

fn images() -> Option<Vec<PathBuf>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../out/zfs-vm");
    // PRISM_ZFS_BASE=aged runs the same tests on the aged pool (tools/fixtures/zfs-aged.sh).
    let base = std::env::var("PRISM_ZFS_BASE").unwrap_or("base".into());
    let paths = vec![dir.join(format!("{base}0.img")), dir.join(format!("{base}1.img"))];
    if paths.iter().all(|p| p.exists()) {
        Some(paths)
    } else {
        eprintln!("skipped: no base pool images in {}", dir.display());
        None
    }
}

/// The images with writes kept in memory, and a model of a disk's write cache: what was
/// written since the last flush is `pending` and may be lost in a crash.
struct Overlay {
    base: Vec<File>,
    sizes: Vec<u64>,
    stable: BTreeMap<(u64, u64), [u8; 512]>,
    pending: Vec<(u64, u64, Vec<u8>)>,
    writes: usize,
    flushes: usize,
    /// Fail the write with this number (counted from 0), as a crash would.
    fail_at: Option<usize>,
}

impl Overlay {
    fn new(paths: &[PathBuf]) -> Overlay {
        let base: Vec<File> = paths.iter().map(|p| File::open(p).unwrap()).collect();
        let sizes = base.iter().map(|f| f.metadata().unwrap().len()).collect();
        Overlay { base, sizes, stable: BTreeMap::new(), pending: Vec::new(), writes: 0, flushes: 0, fail_at: None }
    }

    fn settle(&mut self, vdev: u64, offset: u64, data: &[u8]) {
        for (i, sector) in data.chunks(512).enumerate() {
            let mut s = [0u8; 512];
            s[..sector.len()].copy_from_slice(sector);
            self.stable.insert((vdev, offset / 512 + i as u64), s);
        }
    }

    /// The machine comes back after a crash: of the unflushed writes, `survive` says
    /// which reached the disk (by position). No write fails from here on.
    fn crash(&mut self, survive: &mut dyn FnMut(usize) -> bool) {
        for (i, (vdev, offset, data)) in std::mem::take(&mut self.pending).into_iter().enumerate() {
            if survive(i) {
                self.settle(vdev, offset, &data);
            }
        }
        self.fail_at = None;
    }

    /// Write the pool out as image files (for OpenZFS to judge).
    fn save(&mut self, to: &[PathBuf]) {
        self.crash(&mut |_| true);
        for (vdev, path) in to.iter().enumerate() {
            let mut all = vec![0u8; self.sizes[vdev] as usize];
            self.read(vdev as u64, 0, &mut all).unwrap();
            std::fs::write(path, all).unwrap();
        }
    }
}

impl Disks for Overlay {
    fn read(&mut self, vdev: u64, offset: u64, buf: &mut [u8]) -> Result<()> {
        assert!(offset % 512 == 0 && buf.len() % 512 == 0, "an unaligned read");
        let file = self.base.get_mut(vdev as usize).ok_or(Error::Io("no such vdev".into()))?;
        file.seek(SeekFrom::Start(offset)).and_then(|_| file.read_exact(buf)).map_err(|e| Error::Io(e.to_string()))?;
        let first = offset / 512;
        for (key, sector) in self.stable.range((vdev, first)..(vdev, first + buf.len() as u64 / 512)) {
            let at = ((key.1 - first) * 512) as usize;
            buf[at..at + 512].copy_from_slice(sector);
        }
        // What is in the write cache is what a read returns.
        for (v, o, data) in &self.pending {
            let (start, end) = ((*o).max(offset), (*o + data.len() as u64).min(offset + buf.len() as u64));
            if *v == vdev && start < end {
                buf[(start - offset) as usize..(end - offset) as usize].copy_from_slice(&data[(start - o) as usize..(end - o) as usize]);
            }
        }
        Ok(())
    }
}

impl DisksMut for Overlay {
    fn write(&mut self, vdev: u64, offset: u64, data: &[u8]) -> Result<()> {
        assert!(offset % 512 == 0 && data.len() % 512 == 0 && offset + data.len() as u64 <= self.sizes[vdev as usize], "a write the disk would refuse");
        if self.fail_at == Some(self.writes) {
            return Err(Error::Io("the machine stopped".into()));
        }
        self.writes += 1;
        self.pending.push((vdev, offset, data.to_vec()));
        Ok(())
    }
    fn size(&mut self, vdev: u64) -> Result<u64> {
        Ok(self.sizes[vdev as usize])
    }
    fn flush(&mut self) -> Result<()> {
        self.flushes += 1;
        for (vdev, offset, data) in std::mem::take(&mut self.pending) {
            self.settle(vdev, offset, &data);
        }
        Ok(())
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    /// Bytes of one of the kinds that take different paths: noise, text, zeros.
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        match self.below(4) {
            0 => vec![0; len],
            1 => (0..len).map(|i| b"all work and no play makes a dull pool. "[i % 40]).collect(),
            _ => (0..len).map(|_| self.next() as u8).collect(),
        }
    }
}

fn sound(pool: &Pool, disks: &mut dyn Disks, data: bool) {
    let report = check(pool, disks, data).expect("the checker runs");
    assert!(report.problems.is_empty(), "the pool is not sound at txg {}:\n{}", pool.txg, report.problems.join("\n"));
    assert!(report.accounting.is_empty(), "space accounting is off at txg {}:\n{}", pool.txg, report.accounting.join("\n"));
}

/// Every file of `path` in dataset "skydrive", by path, with its contents.
fn files(pool: &Pool, disks: &mut dyn Disks, only_under: &str) -> BTreeMap<String, Vec<u8>> {
    let fs = pool.filesystem(disks, "skydrive").unwrap();
    let mut out = BTreeMap::new();
    let mut todo = vec![(only_under.to_string(), fs.lookup(disks, only_under).unwrap())];
    while let Some((path, object)) = todo.pop() {
        for e in fs.read_dir(disks, object).unwrap() {
            let child = format!("{path}/{}", e.name);
            match e.kind {
                Kind::Dir => todo.push((child, e.object)),
                Kind::File => {
                    let size = fs.stat(disks, e.object).unwrap().size as usize;
                    // OpenZFS's rule: a file whose block is not a full record has only
                    // that one block, and ends within it.
                    let d = fs.dnode(disks, e.object).unwrap();
                    assert!(d.block_size == 1 << 17 || (d.max_block == 0 && size <= d.block_size), "{child}: {size} bytes in one block of {}", d.block_size);
                    let data = fs.read(disks, e.object, 0, size).unwrap();
                    assert_eq!(data.len(), size, "{child}");
                    out.insert(child, data);
                }
                _ => {}
            }
        }
    }
    out
}

#[test]
fn the_checker_finds_openzfs_s_pool_sound_and_damage_unsound() {
    let Some(paths) = images() else { return };
    let mut disks = Overlay::new(&paths);
    let pool = Pool::open(&mut disks).unwrap();
    sound(&pool, &mut disks, true);
    let report = check(&pool, &mut disks, true).unwrap();
    assert!(report.blocks > 200 && report.datasets >= 3 && report.objects > 3000, "{report:?}");

    // Space taken and referenced by nothing is a leak, and is reported as one.
    let mut writer = Writer::open(&mut disks).unwrap();
    writer.leak_for_test(&mut disks, 8192).unwrap();
    writer.touch();
    writer.commit(&mut disks, 1).unwrap();
    let report = check(&writer.pool, &mut disks, false).unwrap();
    assert!(report.problems.iter().any(|p| p.contains("8192 leaked")), "{:?}", report.problems);

    // A flipped bit in a file's block fails its checksum (seen when contents are read).
    let mut disks = Overlay::new(&paths);
    let fs = pool.filesystem(&mut disks, "skydrive").unwrap();
    let file = fs.lookup(&mut disks, "/photos/2024/random.bin").unwrap();
    let dnode = fs.dnode(&mut disks, file).unwrap();
    let bp = dnode.pointer(&mut disks, 0, 3).unwrap();
    let prism_zfs::blkptr::Kind::Stored(dvas) = &bp.kind else { panic!("a stored block") };
    let at = prism_zfs::DATA_START + dvas[0].offset;
    let mut sector = [0u8; 512];
    disks.read(dvas[0].vdev, at, &mut sector).unwrap();
    sector[100] ^= 4;
    disks.write(dvas[0].vdev, at, &sector).unwrap();
    assert!(check(&pool, &mut disks, false).unwrap().problems.is_empty());
    assert!(!check(&pool, &mut disks, true).unwrap().problems.is_empty());
}

#[test]
fn a_crash_at_any_write_leaves_the_old_pool_or_the_new() {
    let Some(paths) = images() else { return };
    let content: Vec<u8> = (0..200_000u32).map(|i| (i * 7 + i / 13) as u8).collect();
    // One transaction group: a new folder, a file in it, an old file removed.
    let work = |disks: &mut Overlay| -> Result<()> {
        let mut writer = Writer::open(disks)?;
        let fs = writer.open_fs(disks, "skydrive")?;
        let root = writer.lookup(disks, fs, "/")?;
        let folder = writer.mkdir(disks, fs, root, "crash", 0o755, 0, 0, (5, 0))?;
        let file = writer.create_file(disks, fs, folder, "file", 0o644, 0, 0, (5, 0))?;
        writer.write_file(disks, fs, file, 0, &content, (5, 0))?;
        writer.remove_file(disks, fs, root, "hello.txt", (5, 0))?;
        writer.commit(disks, 5)
    };
    let mut clean = Overlay::new(&paths);
    let old_txg = Pool::open(&mut clean).unwrap().txg;
    work(&mut clean).unwrap();
    let (writes, flushes) = (clean.writes, clean.flushes);
    // Two flushes to mark the pool as ours (one per label pair), three for the commit.
    assert!(writes > 20 && flushes == 5, "{writes} writes, {flushes} flushes");
    let (mut olds, mut news) = (0, 0);
    for k in 0..writes {
        // What survives of the write cache: all of it, none of it, every other write,
        // or all of it with the failing write half done.
        for model in 0..4 {
            let mut disks = Overlay::new(&paths);
            disks.fail_at = Some(k);
            let failed = work(&mut disks);
            assert!(failed.is_err(), "write {k} of {writes} was to fail, but {} were made", disks.writes);
            match model {
                0 => disks.crash(&mut |_| true),
                1 => disks.crash(&mut |_| false),
                2 => disks.crash(&mut |i| i % 2 == 0),
                _ => disks.crash(&mut |_| true),
            }
            let pool = Pool::open(&mut disks).unwrap_or_else(|e| panic!("after a crash at write {k} (model {model}) the pool does not open: {e:?}"));
            sound(&pool, &mut disks, true);
            let fs = pool.filesystem(&mut disks, "skydrive").unwrap();
            if pool.txg == old_txg {
                olds += 1;
                assert!(fs.lookup(&mut disks, "/crash").is_err());
                let hello = fs.lookup(&mut disks, "/hello.txt").unwrap();
                assert_eq!(fs.read(&mut disks, hello, 0, 100).unwrap(), b"hello from openzfs\n");
            } else {
                news += 1;
                assert_eq!(pool.txg, old_txg + 1);
                assert!(fs.lookup(&mut disks, "/hello.txt").is_err());
                assert_eq!(files(&pool, &mut disks, "/crash")["/crash/file"], content);
            }
            // And the pool that came back can be written again.
            if let Err(e) = work(&mut disks) {
                assert!(pool.txg != old_txg, "the pool after a crash at write {k} cannot be written: {e:?}");
            }
        }
    }
    // Both outcomes occur: the commit is the uberblock, written last.
    assert!(olds > 0 && news > 0, "{olds} old, {news} new");
}

#[test]
fn random_operations_keep_the_pool_sound_and_the_files_right() {
    let Some(paths) = images() else { return };
    let mut disks = Overlay::new(&paths);
    let mut writer = Writer::open(&mut disks).unwrap();
    let fs = writer.open_fs(&mut disks, "skydrive").unwrap();
    let root = writer.lookup(&mut disks, fs, "/").unwrap();
    writer.mkdir(&mut disks, fs, root, "soak", 0o755, 0, 0, (9, 0)).unwrap();
    // The model: what the pool must hold under /soak.
    let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut folders: Vec<String> = vec!["/soak".into()];
    // Extended attributes per file, and how many symbolic links /soak holds.
    let mut xattrs: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut links = 0u64;
    let mut r = Random(0x5EED_1234_ABCD);
    let rounds: u64 = std::env::var("PRISM_ZFS_SOAK").ok().and_then(|v| v.parse().ok()).unwrap_or(400);
    for round in 0..rounds {
        let now = (1000 + round, 0);
        let folder = folders[r.below(folders.len() as u64) as usize].clone();
        let parent = writer.lookup(&mut disks, fs, &folder).unwrap();
        let existing: Vec<String> = model.keys().filter(|k| k.rsplit_once('/').unwrap().0 == folder).cloned().collect();
        let pick = |r: &mut Random| existing[r.below(existing.len() as u64) as usize].clone();
        let op = r.below(14);
        if std::env::var("PRISM_ZFS_TRACE").is_ok() {
            eprintln!("round {round}: op {op} in {folder} ({} files there)", existing.len());
        }
        match op {
            0..=2 => {
                // A new file: empty, tiny, one block, or several records; names of every length.
                let size = [0, 30, 3000, 70_000, 140_000, 400_000][r.below(6) as usize] + r.below(900) as usize * (round % 3 == 0) as usize;
                let name = format!("{}-{round}", if r.below(5) == 0 { "n".repeat(60) } else { "f".into() });
                let data = r.bytes(size);
                let file = writer.create_file(&mut disks, fs, parent, &name, 0o644, 1000, 1000, now).unwrap();
                for (i, piece) in data.chunks(100_000).enumerate() {
                    writer.write_file(&mut disks, fs, file, i as u64 * 100_000, piece, now).unwrap();
                }
                model.insert(format!("{folder}/{name}"), data);
            }
            3..=4 if !existing.is_empty() => {
                // Overwrite somewhere, perhaps beyond the end (leaving a hole).
                let path = pick(&mut r);
                let file = writer.lookup(&mut disks, fs, &path).unwrap();
                let data = model.get_mut(&path).unwrap();
                let offset = r.below(data.len() as u64 + 200_000) as usize;
                let len = 1 + r.below(150_000) as usize;
                let piece = r.bytes(len);
                writer.write_file(&mut disks, fs, file, offset as u64, &piece, now).unwrap();
                if data.len() < offset + piece.len() {
                    data.resize(offset + piece.len(), 0);
                }
                data[offset..offset + piece.len()].copy_from_slice(&piece);
            }
            5 if !existing.is_empty() => {
                let path = pick(&mut r);
                let file = writer.lookup(&mut disks, fs, &path).unwrap();
                let data = model.get_mut(&path).unwrap();
                let size = r.below(data.len() as u64 + 50_000) as usize;
                writer.truncate(&mut disks, fs, file, size as u64, now).unwrap();
                data.resize(size, 0);
            }
            6..=7 if !existing.is_empty() => {
                let path = pick(&mut r);
                writer.remove_file(&mut disks, fs, parent, path.rsplit_once('/').unwrap().1, now).unwrap();
                model.remove(&path);
                xattrs.remove(&path);
            }
            10 if !existing.is_empty() => {
                // Rename, perhaps into another folder, perhaps to a long name.
                let path = pick(&mut r);
                let to_folder = folders[r.below(folders.len() as u64) as usize].clone();
                let to = writer.lookup(&mut disks, fs, &to_folder).unwrap();
                let name = format!("{}-{round}", if r.below(4) == 0 { "m".repeat(70) } else { "m".into() });
                writer.rename(&mut disks, fs, parent, path.rsplit_once('/').unwrap().1, to, &name, now).unwrap();
                let new = format!("{to_folder}/{name}");
                let data = model.remove(&path).unwrap();
                model.insert(new.clone(), data);
                if let Some(x) = xattrs.remove(&path) {
                    xattrs.insert(new, x);
                }
            }
            11 if !existing.is_empty() => {
                // Another owner and group (the space moves to them), and where the file has
                // no extended attributes another mode.
                let path = pick(&mut r);
                let file = writer.lookup(&mut disks, fs, &path).unwrap();
                let mode = xattrs.get(&path).is_none_or(|x| x.is_empty()).then(|| [0o644, 0o600, 0o755, 0o640][r.below(4) as usize]);
                let change = Change { mode, uid: Some(r.below(5) * 100), gid: Some(r.below(3) * 10), ..Default::default() };
                writer.set_attributes(&mut disks, fs, file, change, now).unwrap();
            }
            12 if !existing.is_empty() => {
                // An extended attribute: empty, small (it stays in the dnode), or large
                // (a spill block).
                let path = pick(&mut r);
                let file = writer.lookup(&mut disks, fs, &path).unwrap();
                let name = format!("user.x{}", r.below(4));
                let len = [0, 5, 120, 300, 2500][r.below(5) as usize];
                let value = r.bytes(len);
                writer.set_xattr(&mut disks, fs, file, &name, &value, now).unwrap();
                xattrs.entry(path).or_default().insert(name, value);
            }
            13 => {
                // Remove an extended attribute if a file here has one; else a symbolic link.
                if let Some(path) = existing.iter().find(|p| xattrs.get(*p).is_some_and(|x| !x.is_empty())).cloned() {
                    let file = writer.lookup(&mut disks, fs, &path).unwrap();
                    let name = xattrs[&path].keys().next().unwrap().clone();
                    writer.remove_xattr(&mut disks, fs, file, &name, now).unwrap();
                    xattrs.get_mut(&path).unwrap().remove(&name);
                } else {
                    let soak = writer.lookup(&mut disks, fs, "/soak").unwrap();
                    writer.symlink(&mut disks, fs, soak, &format!("link{round}"), "some/target", 0, 0, now).unwrap();
                    links += 1;
                }
            }
            8 if folders.len() < 12 => {
                let name = format!("d{round}");
                writer.mkdir(&mut disks, fs, parent, &name, 0o755, 0, 0, now).unwrap();
                folders.push(format!("{folder}/{name}"));
            }
            9 if folder != "/soak" && existing.is_empty() && !folders.iter().any(|f| f.starts_with(&format!("{folder}/"))) => {
                let (up, name) = folder.rsplit_once('/').unwrap();
                let up = writer.lookup(&mut disks, fs, up).unwrap();
                writer.rmdir(&mut disks, fs, up, name, now).unwrap();
                folders.retain(|f| *f != folder);
            }
            _ => {}
        }
        // Commit at uneven intervals; after each, the pool is sound and holds the model.
        if r.below(7) == 0 || round + 1 == rounds {
            if std::env::var("PRISM_ZFS_TRACE").is_ok() {
                eprintln!("round {round}: commit of txg {}", writer.txg);
            }
            // Before the commit the writer itself answers for what it holds: every file
            // reads as the model has it (nothing of this is in the pool on disk yet).
            for (path, data) in &model {
                let object = writer.lookup(&mut disks, fs, path).unwrap();
                let st = writer.stat(&mut disks, fs, object).unwrap();
                assert_eq!((st.size, st.kind), (data.len() as u64, Kind::File), "round {round}: {path} before the commit");
                assert!(writer.read_file(&mut disks, fs, object, 0, data.len() + 10).unwrap() == *data, "round {round}: {path} reads differently before the commit");
            }
            for folder in &folders {
                let object = writer.lookup(&mut disks, fs, folder).unwrap();
                let listed = writer.read_dir(&mut disks, fs, object).unwrap().iter().filter(|e| e.kind == Kind::File).count();
                assert_eq!(listed, model.keys().filter(|k| k.rsplit_once('/').unwrap().0 == *folder).count(), "round {round}: {folder} before the commit");
            }
            writer.commit(&mut disks, 1000 + round).unwrap();
            sound(&writer.pool, &mut disks, round + 1 == rounds);
            let on_disk = files(&writer.pool, &mut disks, "/soak");
            assert_eq!(on_disk.len(), model.len(), "round {round}");
            for (path, data) in &model {
                assert!(on_disk.get(path) == Some(data), "round {round}: {path} differs ({} bytes expected)", data.len());
            }
            let reader = writer.pool.filesystem(&mut disks, "skydrive").unwrap();
            for path in model.keys() {
                let object = reader.lookup(&mut disks, path).unwrap();
                let got: BTreeMap<String, Vec<u8>> = reader.xattrs(&mut disks, object).unwrap().into_iter().collect();
                assert!(got == xattrs.get(path).cloned().unwrap_or_default(), "round {round}: the extended attributes of {path} differ");
            }
            let soak = reader.lookup(&mut disks, "/soak").unwrap();
            assert_eq!(reader.read_dir(&mut disks, soak).unwrap().iter().filter(|e| e.kind == Kind::Symlink).count() as u64, links, "round {round}");
        }
    }
    // For OpenZFS's opinion of the result: PRISM_ZFS_SOAK_OUT=<folder> writes the images.
    if let Ok(dir) = std::env::var("PRISM_ZFS_SOAK_OUT") {
        let dir = PathBuf::from(dir);
        // Handed back as a pool should be: exported.
        writer.export(&mut disks, 1_000_000).unwrap();
        disks.save(&[dir.join("soak0.img"), dir.join("soak1.img")]);
        // What every file must hash to, in the form `sha256sum -c` reads.
        use sha2::Digest;
        let hex = |d: &[u8]| sha2::Sha256::digest(d).iter().map(|b| format!("{b:02x}")).collect::<String>();
        let listing: Vec<String> = model.iter().map(|(p, d)| format!("{}  /tank/skydrive{p}", hex(d))).collect();
        std::fs::write(dir.join("soak.sha256"), listing.join("\n") + "\n").unwrap();
    }
}

#[test]
fn log_space_maps_do_not_pile_up() {
    let Some(paths) = images() else { return };
    let mut disks = Overlay::new(&paths);
    let mut writer = Writer::open(&mut disks).unwrap();
    let fs = writer.open_fs(&mut disks, "skydrive").unwrap();
    let root = writer.lookup(&mut disks, fs, "/").unwrap();
    let metaslabs = writer.pool.metaslab_count(0).unwrap() + writer.pool.metaslab_count(1).unwrap();
    let mut most = 0;
    for round in 0..150u64 {
        // Something real in every third group, so that metaslabs keep changing.
        if round % 3 == 0 {
            let file = writer.create_file(&mut disks, fs, root, &format!("t{round}"), 0o644, 0, 0, (round, 0)).unwrap();
            writer.write_file(&mut disks, fs, file, 0, &vec![round as u8; 9000], (round, 0)).unwrap();
        } else {
            writer.touch();
        }
        writer.commit(&mut disks, round).unwrap();
        most = most.max(writer.pool.log_maps(&mut disks).unwrap().len());
        if round % 10 == 9 {
            sound(&writer.pool, &mut disks, false);
        }
    }
    // One log per group is written and old ones are retired: never more than about one
    // per metaslab in use, however many groups there were.
    assert!(most as u64 <= metaslabs + 2, "{most} logs at once, {metaslabs} metaslabs");
    sound(&writer.pool, &mut disks, true);
    // A second writer, coming to the pool as it is on disk, agrees.
    drop(writer);
    let mut writer = Writer::open(&mut disks).unwrap();
    writer.touch();
    writer.commit(&mut disks, 999).unwrap();
    sound(&writer.pool, &mut disks, false);
}

#[test]
fn a_large_file_is_written_as_it_arrives() {
    let Some(paths) = images() else { return };
    let mut disks = Overlay::new(&paths);
    let mut writer = Writer::open(&mut disks).unwrap();
    let fs = writer.open_fs(&mut disks, "skydrive").unwrap();
    let root = writer.lookup(&mut disks, fs, "/").unwrap();
    let file = writer.create_file(&mut disks, fs, root, "large", 0o644, 0, 0, (1, 0)).unwrap();
    // 150 MiB in one transaction group, a megabyte at a time: mostly noise, some text.
    let mut r = Random(42);
    let piece = |r: &mut Random, i: u64| -> Vec<u8> { if i % 5 == 0 { vec![b'a' + (i % 20) as u8; 1 << 20] } else { (0..1 << 20).map(|_| r.next() as u8).collect() } };
    let mut held = 0;
    for i in 0..150u64 {
        let data = piece(&mut r, i);
        writer.write_file(&mut disks, fs, file, i << 20, &data, (1, 0)).unwrap();
        held = held.max(writer.cached_bytes(fs));
    }
    // Rewrite a stretch whose blocks are on disk already (still the same group), and
    // read some of it back before the commit.
    let again = piece(&mut r, 1000);
    writer.write_file(&mut disks, fs, file, 3 << 20, &again, (1, 0)).unwrap();
    assert!(held < 24 << 20, "{held} bytes were held in memory at once");
    writer.commit(&mut disks, 1).unwrap();
    sound(&writer.pool, &mut disks, true);
    let reader = writer.pool.filesystem(&mut disks, "skydrive").unwrap();
    assert_eq!(reader.stat(&mut disks, file).unwrap().size, 150 << 20);
    let mut r = Random(42);
    for i in 0..150u64 {
        let expected = if i == 3 { piece(&mut r, i); again.clone() } else { piece(&mut r, i) };
        assert!(reader.read(&mut disks, file, i << 20, 1 << 20).unwrap() == expected, "megabyte {i} differs");
    }
}

/// The pool of tools/fixtures/zfs-crashed.sh: stopped dead with changes only in its
/// intent log.
fn crashed_images() -> Option<Vec<PathBuf>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../out/zfs-vm");
    let paths = vec![dir.join("crashed0.img"), dir.join("crashed1.img")];
    if paths.iter().all(|p| p.exists()) {
        Some(paths)
    } else {
        eprintln!("skipped: no crashed pool images in {}", dir.display());
        None
    }
}

#[test]
fn a_crashed_pool_is_replayed_or_left_exactly_as_it_was() {
    let Some(paths) = crashed_images() else { return };
    let mut disks = Overlay::new(&paths);
    // It is not opened as if it had been exported; and opened as crashed, no dataset
    // opens before the logs are replayed.
    assert!(matches!(Writer::open(&mut disks), Err(Error::Unsupported(_))));
    let mut writer = Writer::open_crashed(&mut disks).unwrap();
    assert!(writer.open_fs(&mut disks, "skydrive").is_err());
    let before = writer.pool.txg;
    let records = writer.replay_logs(&mut disks, (7, 0)).unwrap();
    assert!(records > 100, "{records} records");
    writer.commit(&mut disks, 7).unwrap();
    sound(&writer.pool, &mut disks, true);
    // What was promised is there, the log is spent, and its blocks are nobody's.
    let fs = writer.pool.filesystem(&mut disks, "skydrive").unwrap();
    let hello = fs.lookup(&mut disks, "/hello.txt").unwrap();
    assert_eq!(fs.read(&mut disks, hello, 0, 100).unwrap(), b"hello from openzfs\nappended\n");
    assert!(fs.lookup(&mut disks, "/empty").is_err() && fs.lookup(&mut disks, "/log-dir/moved.bin").is_ok());
    let pool = Pool::open(&mut disks).unwrap();
    for (_, _, dataset) in pool.head_datasets(&mut disks).unwrap() {
        let os = pool.dataset_objset(&mut disks, dataset).unwrap();
        let log = prism_zfs::zil::read(&mut disks, os.intent_log_header(), pool.txg).unwrap();
        assert!(log.blocks.is_empty() && log.records.is_empty());
    }
    // And the pool goes on being written.
    let fs = writer.open_fs(&mut disks, "skydrive").unwrap();
    let root = writer.lookup(&mut disks, fs, "/").unwrap();
    let file = writer.create_file(&mut disks, fs, root, "after-replay", 0o644, 0, 0, (8, 0)).unwrap();
    writer.write_file(&mut disks, fs, file, 0, &vec![5u8; 300_000], (8, 0)).unwrap();
    writer.commit(&mut disks, 8).unwrap();
    sound(&writer.pool, &mut disks, true);

    // A machine that stops during the replay's commit leaves the pool as the crash left
    // it (log and all) or replayed: never in between. Replaying again then works.
    let mut clean = Overlay::new(&paths);
    let mut w = Writer::open_crashed(&mut clean).unwrap();
    w.replay_logs(&mut clean, (7, 0)).unwrap();
    w.commit(&mut clean, 7).unwrap();
    let writes = clean.writes;
    for k in (0..writes).step_by(writes / 23 + 1).chain([writes - 1, writes - 2, writes - 5]) {
        let mut disks = Overlay::new(&paths);
        disks.fail_at = Some(k);
        let attempt = (|| -> Result<()> {
            let mut w = Writer::open_crashed(&mut disks)?;
            w.replay_logs(&mut disks, (7, 0))?;
            w.commit(&mut disks, 7)
        })();
        assert!(attempt.is_err(), "write {k} of {writes} was to fail");
        disks.crash(&mut |i| i % 3 != 1);
        let pool = Pool::open(&mut disks).unwrap();
        if pool.txg == before {
            let mut w = Writer::open_crashed(&mut disks).unwrap();
            assert_eq!(w.replay_logs(&mut disks, (7, 0)).unwrap(), records, "after a stop at write {k}");
            w.commit(&mut disks, 7).unwrap();
            sound(&w.pool, &mut disks, false);
        } else {
            sound(&pool, &mut disks, false);
            assert!(Writer::open_crashed(&mut disks).unwrap().replay_logs(&mut disks, (7, 0)).unwrap() == 0);
        }
    }
}

#[test]
fn the_labels_say_who_has_the_pool() {
    let Some(paths) = images() else { return };
    let mut disks = Overlay::new(&paths);
    // As OpenZFS left it: exported. Rewriting an entry with the value it has gives the
    // very bytes OpenZFS wrote (our packing of an entry is its packing).
    let pool = Pool::open(&mut disks).unwrap();
    assert_eq!(pool.labels[0].state, prism_zfs::label::STATE_EXPORTED);
    let (at, len) = (prism_zfs::label::CONFIG_AT, prism_zfs::label::CONFIG_BYTES);
    let mut region = vec![0u8; len];
    disks.read(1, at as u64, &mut region).unwrap();
    let l = &pool.labels[1];
    let same = prism_zfs::label::edit_config(&region, &[("state", prism_zfs::label::NewValue::Number(l.state)), ("hostname", prism_zfs::label::NewValue::Text(&l.hostname)), ("txg", prism_zfs::label::NewValue::Number(l.txg))]).unwrap();
    assert!(same[..len - 40] == region[..len - 40], "an entry rewritten with its own value changed the label");

    // Open for writing: ours, in all four labels of both disks.
    let mut writer = Writer::open(&mut disks).unwrap();
    let pool = Pool::open(&mut disks).unwrap();
    assert!(pool.labels.iter().all(|l| l.state == prism_zfs::label::STATE_ACTIVE && l.hostid == prism_zfs::txg::HOST_ID && l.hostname == "prismos"));
    for vdev in 0..2u64 {
        let size = disks.size(vdev).unwrap();
        for label in prism_zfs::label::label_offsets(size) {
            let mut region = vec![0u8; len];
            disks.read(vdev, label + at as u64, &mut region).unwrap();
            assert!(prism_zfs::label::tail_verifies(&region, label + at as u64), "vdev {vdev} label at {label}");
        }
    }
    // A pool marked as ours is ours to open again (we stopped without exporting); a
    // first label torn by a crash is read past.
    writer.touch();
    writer.commit(&mut disks, 3).unwrap();
    drop(writer);
    let garbage = vec![0xA5u8; 4096];
    disks.write(0, at as u64 + 8192, &garbage).unwrap();
    assert_eq!(Pool::open(&mut disks).unwrap().labels[0].hostname, "prismos");
    let writer = Writer::open(&mut disks).unwrap();
    // Exported: anyone's again, and sound.
    writer.export(&mut disks, 4).unwrap();
    let pool = Pool::open(&mut disks).unwrap();
    assert!(pool.labels.iter().all(|l| l.state == prism_zfs::label::STATE_EXPORTED));
    sound(&pool, &mut disks, false);

    // A machine holds a pool in its own name: the pool it left in use is its own to open
    // again, and no other machine's, PrismOS or not, until it is exported.
    use prism_zfs::txg::Host;
    let (one, two) = (Host::of_node("prism-3456"), Host::of_node("prism-7788"));
    assert!(one.id != two.id && one.id != 0 && one.id >> 32 == 0 && one.name == "prism-3456" && Host::of_node("") == Host::default());
    let mut writer = Writer::open_by(&mut disks, one.clone()).unwrap();
    writer.touch();
    writer.commit(&mut disks, 5).unwrap();
    drop(writer);
    assert!(Pool::open(&mut disks).unwrap().labels.iter().all(|l| l.state == prism_zfs::label::STATE_ACTIVE && l.hostid == one.id && l.hostname == "prism-3456"));
    assert!(matches!(Writer::open_by(&mut disks, two.clone()), Err(Error::Unsupported(_))), "another machine's pool was taken for our own");
    assert!(matches!(Writer::open(&mut disks), Err(Error::Unsupported(_))));
    let writer = Writer::open_by(&mut disks, one).unwrap();
    writer.export(&mut disks, 6).unwrap();
    let writer = Writer::open_by(&mut disks, two).unwrap();
    writer.export(&mut disks, 7).unwrap();
    let pool = Pool::open(&mut disks).unwrap();
    assert!(pool.labels.iter().all(|l| l.state == prism_zfs::label::STATE_EXPORTED && l.hostname == "prism-7788"));
    sound(&pool, &mut disks, false);
}
