//! Pool behaviour on in-memory devices, including crash consistency.

use std::collections::BTreeMap;

use prism_casfs::dev::{BlockDev, Budget, CrashDev, MemDev};
use prism_casfs::layout::ChunkProfile;
use prism_casfs::pool::{Entry, OpenFlags};
use prism_casfs::{Error, FormatOptions, Pool, Trigger};

const META: u64 = 4096; // 16 MiB
const DATA: u64 = 16384; // 64 MiB

fn opts() -> FormatOptions {
    FormatOptions {
        pool_id: [7; 16],
        profile: ChunkProfile::from_avg(16 << 10).unwrap(),
        seg_blocks: 256, // 1 MiB segments
        time: 1000,
        encrypt: None,
    }
}

const SECRET: &[u8] = b"a long host-supplied pool secret";

fn opts_encrypted() -> FormatOptions {
    FormatOptions { encrypt: Some((SECRET.to_vec(), [42; 28])), ..opts() }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn devs() -> (MemDev, MemDev) {
    (MemDev::new(META), MemDev::new(DATA))
}

fn format(m: &MemDev, d: &MemDev) -> Pool {
    Pool::format(Box::new(m.clone()), Box::new(d.clone()), opts()).unwrap()
}

fn mount(m: &MemDev, d: &MemDev) -> Pool {
    Pool::mount(Box::new(m.clone()), Box::new(d.clone()), 5000).unwrap()
}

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

fn w() -> OpenFlags {
    OpenFlags { write: true, ..OpenFlags::default() }
}

fn node_at(p: &mut Pool, path: &str) -> u64 {
    match p.resolve(path).unwrap() {
        Entry::Node(n) => n,
        Entry::Folder(_) => panic!("{path} is a folder"),
    }
}

#[test]
fn round_trip_small_and_large() {
    let (m, d) = devs();
    let mut p = format(&m, &d);
    let small = b"hello casfs".to_vec();
    let large = noise(3 << 20, 11);
    let a = p.put_bytes(1, &["text", "team:ml"], Some("/docs/hello.txt"), &small).unwrap();
    let b = p.put_bytes(1, &["model", "gguf"], Some("/models/big.bin"), &large).unwrap();
    p.set_attr(b, "mime", b"application/octet-stream").unwrap();
    p.set_attr(b, "description", &noise(5000, 3)).unwrap(); // spilled into an object
    assert_eq!(p.read_all(a).unwrap(), small, "visible before any commit");
    p.commit(Trigger::Explicit).unwrap();
    drop(p);

    let mut p = mount(&m, &d);
    assert_eq!(node_at(&mut p, "/docs/hello.txt"), a);
    assert_eq!(p.read_all(a).unwrap(), small);
    assert_eq!(p.read_all(b).unwrap(), large);
    let s = p.stat(b).unwrap();
    assert_eq!(s.size, large.len() as u64);
    assert_eq!(s.digest.unwrap(), *blake3::hash(&large).as_bytes(), "a sequential write is hashed as it arrives");
    assert_eq!(s.tags, vec!["gguf", "model"]);
    assert_eq!(s.aliases, vec!["/models/big.bin"]);
    assert_eq!(p.get_attr(b, "mime").unwrap().unwrap(), b"application/octet-stream");
    assert_eq!(p.get_attr(b, "description").unwrap().unwrap(), noise(5000, 3));
    p.verify(b).unwrap();
    // A range read across chunk boundaries.
    let h = p.open(b, OpenFlags::default()).unwrap();
    assert_eq!(p.read(h, 1_000_000, 100_000).unwrap(), large[1_000_000..1_100_000]);
    p.close(h).unwrap();
}

#[test]
fn identical_content_is_stored_once() {
    let (m, d) = devs();
    let mut p = format(&m, &d);
    let big = noise(4 << 20, 5);
    p.put_bytes(1, &["a"], Some("/one"), &big).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    let used = p.info().segments_used;
    p.put_bytes(2, &["b"], Some("/two"), &big).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    assert_eq!(p.info().segments_used, used, "the second copy shares every chunk");
    // Deleting one copy keeps the other readable; deleting both frees the segments.
    let one = node_at(&mut p, "/one");
    let two = node_at(&mut p, "/two");
    p.delete(one).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    assert_eq!(p.read_all(two).unwrap(), big);
    p.delete(two).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    assert!(p.info().segments_used <= 1, "only the open segment remains: {:?}", p.info());
}

#[test]
fn tags_queries_and_installed_uniqueness() {
    let (m, d) = devs();
    let mut p = format(&m, &d);
    let v1 = p.put_bytes(1, &["program:gpu", "version:1", "installed"], Some("/bin/gpu"), b"v1").unwrap();
    let v2 = p.put_bytes(1, &["program:gpu", "version:2"], None, b"v2").unwrap();
    let llm = p.put_bytes(1, &["program:llm", "installed"], Some("/bin/llm"), b"llm").unwrap();
    let model = p.put_bytes(1, &["model", "gguf", "tmp"], None, b"weights").unwrap();
    assert_eq!(p.installed("program:gpu").unwrap(), Some(v1));
    let (r, _) = p.find("program:gpu installed", None, 10).unwrap();
    assert_eq!(r, vec![v1]);
    // Moving `installed` to v2 takes it from v1 atomically.
    p.tag(v2, "installed").unwrap();
    assert_eq!(p.find("program:gpu installed", None, 10).unwrap().0, vec![v2]);
    assert!(!p.has_tag(v1, "installed").unwrap());
    assert_eq!(p.installed("program:gpu").unwrap(), Some(v2));
    let mut progs = p.find("program:* installed", None, 10).unwrap().0;
    progs.sort();
    assert_eq!(progs, vec![v2, llm]);
    assert_eq!(p.find("model -tmp", None, 10).unwrap().0, Vec::<u64>::new());
    p.untag(model, "tmp").unwrap();
    assert_eq!(p.find("model -tmp", None, 10).unwrap().0, vec![model]);
    assert_eq!(p.find("nosuchtag", None, 10).unwrap().0, Vec::<u64>::new());
    // Paging.
    let mut all = Vec::new();
    let mut cur = None;
    loop {
        let (page, next) = p.find("-nothing", cur, 2).unwrap();
        all.extend(page);
        match next {
            Some(c) => cur = Some(c),
            None => break,
        }
    }
    all.sort();
    assert_eq!(all, vec![v1, v2, llm, model]);
    // Survives a remount.
    p.commit(Trigger::Explicit).unwrap();
    drop(p);
    let mut p = mount(&m, &d);
    assert_eq!(p.installed("program:gpu").unwrap(), Some(v2));
    assert_eq!(p.node_tags(v1).unwrap(), vec!["program:gpu", "version:1"]);
    assert!(matches!(p.tag(v1, "bad tag"), Err(Error::Invalid(_))));
}

#[test]
fn aliases_are_organisation() {
    let (m, d) = devs();
    let mut p = format(&m, &d);
    let a = p.put_bytes(1, &[], Some("/www/site/index.html"), b"<h1>").unwrap();
    let b = p.create(1, &[], None).unwrap();
    p.alias_set(b, "/www/site/about.html", false).unwrap();
    p.alias_set(b, "/www/about-link.html", false).unwrap();
    assert_eq!(p.stat(b).unwrap().aliases.len(), 2);
    let names: Vec<String> = p.list("/www/site", None, 10).unwrap().into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, vec!["about.html", "index.html"]);
    assert_eq!(p.list("/www/site", Some("about.html"), 10).unwrap().len(), 1);
    assert!(matches!(p.alias_set(a, "/www/site/about.html", false), Err(Error::Exists)));
    // Folder move is one change; nodes keep their ids and content.
    p.alias_move("/www/site", "/archive/2026/site", false).unwrap();
    assert_eq!(node_at(&mut p, "/archive/2026/site/index.html"), a);
    assert!(matches!(p.resolve("/www/site"), Err(Error::NotFound)));
    assert!(matches!(p.alias_move("/archive", "/archive/2026/site/x", false), Err(Error::Invalid(_))));
    // Implicit folders vanish with their last alias; explicit ones stay.
    p.mkdir("/empty").unwrap();
    p.alias_del("/www/about-link.html").unwrap();
    assert!(matches!(p.resolve("/www"), Err(Error::NotFound)));
    assert_eq!(p.folder_info("/empty").unwrap(), (true, 0));
    assert!(matches!(p.rmdir("/archive"), Err(Error::NotEmpty)));
    p.rmdir("/empty").unwrap();
    // Unaliased nodes still exist and are found by tag or id.
    p.alias_del("/archive/2026/site/about.html").unwrap();
    assert_eq!(p.read_all(b).unwrap(), b"");
    assert!(p.stat(b).unwrap().aliases.is_empty());
    // Replace takes over an alias (the old node stays).
    let c = p.put_bytes(1, &[], None, b"new").unwrap();
    p.alias_set(c, "/archive/2026/site/index.html", true).unwrap();
    assert_eq!(node_at(&mut p, "/archive/2026/site/index.html"), c);
    assert_eq!(p.read_all(a).unwrap(), b"<h1>");
    p.commit(Trigger::Explicit).unwrap();
    drop(p);
    let mut p = mount(&m, &d);
    assert_eq!(node_at(&mut p, "/archive/2026/site/index.html"), c);
    let top: Vec<String> = p.list("/", None, 10).unwrap().into_iter().map(|(n, _)| n).collect();
    assert_eq!(top, vec!["archive"]);
}

#[test]
fn edits_match_a_model_and_reuse_chunks() {
    let (m, d) = devs();
    let mut p = format(&m, &d);
    let id = p.create(1, &[], Some("/f")).unwrap();
    let mut model = noise(2 << 20, 21);
    let h = p.open(id, w()).unwrap();
    p.write(h, 0, &model).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    let segs = p.info().segments_used;
    // Small edits in the middle, an append and a truncate, committed one by one.
    let mut rng = 99u64;
    for round in 0..30 {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let off = (rng >> 20) as usize % model.len();
        let data = noise(1 + (rng >> 50) as usize % 3000, rng);
        let end = off + data.len();
        if end > model.len() {
            model.resize(end, 0);
        }
        model[off..end].copy_from_slice(&data);
        p.write(h, off as u64, &data).unwrap();
        if round % 7 == 3 {
            let extra = noise(5000, round);
            p.write(h, model.len() as u64, &extra).unwrap();
            model.extend_from_slice(&extra);
        }
        if round % 11 == 5 {
            let to = model.len() - 1234;
            p.truncate(h, to as u64).unwrap();
            model.truncate(to);
        }
        assert_eq!(p.read(h, 0, model.len() + 10).unwrap(), model, "round {round} before commit");
        p.commit(Trigger::Explicit).unwrap();
        assert_eq!(p.read_all(id).unwrap(), model, "round {round} after commit");
    }
    p.close(h).unwrap();
    // 30 rounds of small edits on a 2 MiB file stay far below rewriting it each time.
    assert!(p.info().segments_used <= segs + 3, "{:?}", p.info());
    assert_eq!(p.digest(id).unwrap(), *blake3::hash(&model).as_bytes());
    p.verify(id).unwrap();
    drop(p);
    let mut p = mount(&m, &d);
    assert_eq!(p.read_all(id).unwrap(), model);
}

#[test]
fn history_is_a_tag() {
    let (m, d) = devs();
    let mut p = format(&m, &d);
    let id = p.put_bytes(1, &["history:3"], Some("/etc/conf"), b"one").unwrap();
    for v in ["two", "three", "four", "five"] {
        let h = p.open(id, OpenFlags { write: true, truncate: true, ..OpenFlags::default() }).unwrap();
        p.write(h, 0, v.as_bytes()).unwrap();
        p.close(h).unwrap();
        p.commit(Trigger::Explicit).unwrap();
    }
    let vs = p.history(id).unwrap();
    assert_eq!(vs.len(), 3, "history:3 keeps three versions");
    assert_eq!(vs.iter().map(|v| v.size).collect::<Vec<_>>(), vec![3, 5, 4]);
    p.restore(id, vs[1].seq).unwrap();
    assert_eq!(p.read_all(id).unwrap(), b"three");
    p.commit(Trigger::Explicit).unwrap();
    assert_eq!(p.history(id).unwrap().last().unwrap().size, 4, "restoring keeps the current version");
    // Without the tag nothing is kept.
    let plain = p.put_bytes(1, &[], None, b"a").unwrap();
    let h = p.open(plain, OpenFlags { write: true, truncate: true, ..OpenFlags::default() }).unwrap();
    p.write(h, 0, b"b").unwrap();
    p.close(h).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    assert!(p.history(plain).unwrap().is_empty());
}

#[test]
fn fsync_survives_a_crash_through_the_intent_log() {
    let (m, d) = devs();
    let mut p = format(&m, &d);
    let id = p.create(1, &["log"], Some("/var/log/a")).unwrap();
    let h = p.open(id, OpenFlags { write: true, append: true, ..OpenFlags::default() }).unwrap();
    p.write(h, 0, b"line 1\n").unwrap();
    p.write(h, 0, b"line 2\n").unwrap();
    p.fsync(h).unwrap();
    assert_eq!(p.info().generation, 1, "no commit: the log carries it");
    p.write(h, 0, b"line 3 (lost)\n").unwrap();
    drop(p); // power cut: no commit, the last write was never made durable
    let mut p = mount(&m, &d);
    let n = node_at(&mut p, "/var/log/a");
    assert_eq!(p.read_all(n).unwrap(), b"line 1\nline 2\n");
    assert!(p.has_tag(id, "log").unwrap());
    assert_eq!(p.info().generation, 2, "the replayed log was committed at mount");
}

#[test]
fn deleted_while_open_stays_readable() {
    let (m, d) = devs();
    let mut p = format(&m, &d);
    let id = p.put_bytes(1, &["x"], Some("/a"), b"still here").unwrap();
    let h = p.open(id, OpenFlags::default()).unwrap();
    p.delete(id).unwrap();
    assert!(matches!(p.resolve("/a"), Err(Error::NotFound)));
    assert!(p.find("x", None, 10).unwrap().0.is_empty());
    assert_eq!(p.read(h, 0, 100).unwrap(), b"still here");
    p.commit(Trigger::Explicit).unwrap();
    drop(p); // crash with the handle open: mount finishes the delete
    let mut p = mount(&m, &d);
    assert!(matches!(p.stat(id), Err(Error::NotFound)));
}

#[test]
fn commit_heuristic() {
    let (m, d) = devs();
    let mut p = format(&m, &d);
    let id = p.create(1, &[], None).unwrap();
    let h = p.open(id, w()).unwrap();
    p.set_time(2000);
    p.write(h, 0, b"x").unwrap();
    assert_eq!(p.tick().unwrap(), None);
    assert_eq!(p.next_deadline(), Some(250));
    p.set_time(2300);
    assert_eq!(p.tick().unwrap(), Some(Trigger::Quiet));
    assert_eq!(p.next_deadline(), None, "nothing dirty");
    // A stream that never goes quiet commits on age.
    for t in (3000..9000).step_by(100) {
        p.set_time(t);
        p.write(h, 0, b"y").unwrap();
        if let Some(tr) = p.tick().unwrap() {
            assert_eq!(tr, Trigger::Age);
            assert!(t >= 8000);
            return;
        }
    }
    panic!("no age commit");
}

/// Random operations on a set of files, with the power cut after a random number of block
/// writes. After remount the pool must equal the model at an operation boundary no earlier
/// than the last completed durability point.
#[test]
fn random_crashes_keep_a_consistent_state() {
    let mut crashed = 0;
    let mut replayed = 0;
    // CRASH_SEEDS=n runs more of them (the default 120 keeps the suite quick).
    let seeds: u64 = std::env::var("CRASH_SEEDS").ok().and_then(|v| v.parse().ok()).unwrap_or(120);
    for seed in 1..=seeds {
        let (c, r) = crash_once(seed);
        crashed += c as u32;
        replayed += r as u32;
    }
    assert!(crashed as u64 >= seeds * 100 / 120, "only {crashed} of {seeds} runs lost power mid-way");
    assert!(replayed >= 10, "only {replayed} runs recovered through the intent log");
    let slices = SLICES.load(std::sync::atomic::Ordering::Relaxed);
    println!("random crashes: {crashed} of {seeds} lost power mid-way, {replayed} replayed the log, {slices} pressure slices");
    assert!(slices > 0, "no tick chunked ahead under size pressure");
}

static SLICES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

type Model = BTreeMap<String, Vec<u8>>;

fn snapshot(p: &mut Pool) -> Model {
    let mut out = Model::new();
    let Ok(entries) = p.list("/f", None, 1000) else { return out };
    for (name, e) in entries {
        if let Entry::Node(n) = e {
            out.insert(name, p.read_all(n).unwrap());
        }
    }
    out
}

/// Returns (power was cut mid-run, the mount replayed an intent log).
fn crash_once(seed: u64) -> (bool, bool) {
    let (m, d) = devs();
    let encrypted = seed.is_multiple_of(3);
    let secret = encrypted.then_some(SECRET);
    Pool::format(Box::new(m.clone()), Box::new(d.clone()), if encrypted { opts_encrypted() } else { opts() }).unwrap();
    let budget = Budget::unlimited();
    let mut p = Pool::mount_with(
        Box::new(CrashDev { inner: m.clone(), budget: budget.clone() }),
        Box::new(CrashDev { inner: d.clone(), budget: budget.clone() }),
        1,
        secret,
    )
    .unwrap();
    p.policy.dirty_bytes = 256 << 10; // make pressure commits happen too
    let mut rng = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    budget.set(Some(100 + next() % 1500));
    let mut model = Model::new();
    let mut states: Vec<Model> = vec![model.clone()];
    let mut durable_at = 0; // index into states of the last completed durability point
    let mut handles: BTreeMap<String, prism_casfs::Handle> = BTreeMap::new();
    // An operation may fail only once the power is gone (the budget ran out during it):
    // a write the device dropped can be read back within the same operation (chunk writes
    // wait combined until a read or a flush needs them). That is the cut: the model is
    // already updated for the operation, so both its before and after states count.
    macro_rules! op {
        ($l:lifetime, $e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => {
                    assert!(budget.exhausted(), "seed {seed}: {e:?} with the power on");
                    states.push(model.clone());
                    break $l;
                }
            }
        };
    }
    'ops: for step in 0..800u64 {
        if budget.exhausted() {
            break;
        }
        // Time passes, so the host's tick commits by the policy (and chunks ahead in slices
        // under size pressure) as casd's does.
        p.set_time(1 + step * 40);
        let name = format!("{}", next() % 6);
        let path = format!("/f/{name}");
        let r = next() % 100;
        let mut durable = false;
        match r {
            0..=14 if !model.contains_key(&name) => {
                model.insert(name.clone(), Vec::new());
                op!('ops, p.create(1, &["t"], Some(&path)));
            }
            0..=59 if model.contains_key(&name) => {
                let id = node_at(&mut p, &path);
                let h = *handles.entry(name.clone()).or_insert_with(|| p.open(id, w()).unwrap());
                let f = model.get_mut(&name).unwrap();
                let off = if f.is_empty() { 0 } else { (next() as usize) % (f.len() + 1) };
                let data = noise(1 + (next() % 40_000) as usize, next());
                if off + data.len() > f.len() {
                    f.resize(off + data.len(), 0);
                }
                f[off..off + data.len()].copy_from_slice(&data);
                op!('ops, p.write(h, off as u64, &data));
            }
            60..=64 if model.contains_key(&name) => {
                let id = node_at(&mut p, &path);
                let h = *handles.entry(name.clone()).or_insert_with(|| p.open(id, w()).unwrap());
                let f = model.get_mut(&name).unwrap();
                let to = (next() as usize) % (f.len() + 1);
                f.truncate(to);
                op!('ops, p.truncate(h, to as u64));
            }
            65..=69 if model.contains_key(&name) => {
                let before = model.clone();
                model.remove(&name);
                if let Some(h) = handles.remove(&name) {
                    // A close makes the file durable as it is: that state counts too.
                    if p.close(h).is_err() {
                        assert!(budget.exhausted(), "seed {seed}: close failed with the power on");
                        states.push(before);
                        states.push(model.clone());
                        break 'ops;
                    }
                }
                let id = node_at(&mut p, &path);
                op!('ops, p.delete(id));
                durable = true;
            }
            70..=84 if handles.contains_key(&name) => {
                op!('ops, p.fsync(handles[&name]));
                durable = true;
            }
            85..=89 => {
                // The cleaner moves chunks; the content must not change.
                op!('ops, p.clean(4));
            }
            90..=94 => {
                // A tick that commits is a durability point; one that only chunked ahead
                // changed nothing on disk that a mount reads.
                if op!('ops, p.tick()).is_some() {
                    durable = true;
                }
            }
            95..=99 => {
                op!('ops, p.commit(Trigger::Explicit));
                durable = true;
            }
            _ => continue,
        }
        if budget.exhausted() {
            // The power went during this operation: either it took effect or it did not.
            states.push(model.clone());
            break;
        }
        states.push(model.clone());
        if durable {
            durable_at = states.len() - 1;
        }
    }
    let crashed = budget.exhausted();
    SLICES.fetch_add(p.flow.pressure_slices, std::sync::atomic::Ordering::Relaxed);
    let generation = p.generation();
    drop(p);
    let mut p = Pool::mount_with(Box::new(m.clone()), Box::new(d.clone()), 2, secret).unwrap_or_else(|e| panic!("seed {seed}: mount failed: {e}"));
    let replayed = p.generation() > generation;
    let got = snapshot(&mut p);
    let ok = states[durable_at..].contains(&got);
    assert!(ok, "seed {seed}: state after crash matches no operation boundary at or after the last durable point ({durable_at} of {})", states.len());
    // And the pool is usable afterwards.
    for (name, bytes) in &got {
        let id = node_at(&mut p, &format!("/f/{name}"));
        p.verify(id).unwrap();
        assert_eq!(p.read_all(id).unwrap(), *bytes);
    }
    p.put_bytes(1, &[], Some("/after"), b"ok").unwrap();
    p.commit(Trigger::Explicit).unwrap();
    let _ = m.blocks();
    (crashed, replayed)
}

/// Throughput on memory devices with the default 512 KiB profile (run with --ignored).
#[test]
#[ignore]
fn bench_large_object() {
    let (m, d) = (MemDev::new(16384), MemDev::new(80_000));
    let o = FormatOptions { seg_blocks: 8192, profile: ChunkProfile::DEFAULT, ..opts() };
    let mut p = Pool::format(Box::new(m.clone()), Box::new(d.clone()), o).unwrap();
    let data = noise(256 << 20, 1);
    let t = std::time::Instant::now();
    let id = p.create(1, &["model"], Some("/models/x")).unwrap();
    let h = p.open(id, w()).unwrap();
    for (i, c) in data.chunks(1 << 20).enumerate() {
        p.write(h, (i << 20) as u64, c).unwrap();
    }
    p.close(h).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    let wt = t.elapsed();
    drop(p);
    let mut p = Pool::mount(Box::new(m.clone()), Box::new(d.clone()), 1).unwrap();
    let t = std::time::Instant::now();
    let h = p.open(id, OpenFlags::default()).unwrap();
    let mut n = 0;
    while n < data.len() {
        n += p.read(h, n as u64, 1 << 20).unwrap().len();
    }
    let rt = t.elapsed();
    let mb = data.len() as f64 / 1048576.0;
    println!("write {:.0} MiB/s, read {:.0} MiB/s, {:?}", mb / wt.as_secs_f64(), mb / rt.as_secs_f64(), p.info());
}

#[test]
fn cleaner_compacts_segments_and_keeps_data() {
    let (m, d) = devs();
    let mut p = format(&m, &d);
    // Eight 1.5 MiB files spread over many 1 MiB segments, then most of them deleted.
    let mut keep = Vec::new();
    for i in 0..8u64 {
        let id = p.put_bytes(1, &[], Some(&format!("/f{i}")), &noise(3 << 19, 100 + i)).unwrap();
        if i % 4 == 0 {
            keep.push((id, noise(3 << 19, 100 + i)));
        }
    }
    p.commit(Trigger::Explicit).unwrap();
    for i in 0..8u64 {
        if i % 4 != 0 {
            let id = node_at(&mut p, &format!("/f{i}"));
            p.delete(id).unwrap();
        }
    }
    p.commit(Trigger::Explicit).unwrap();
    let before = p.info().segments_used;
    let (segs, bytes) = p.clean(64).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    let after = p.info().segments_used;
    assert!(segs > 0 && bytes > 0, "nothing cleaned: {segs} {bytes}");
    assert!(after < before, "segments {before} -> {after}");
    for (id, data) in &keep {
        assert_eq!(&p.read_all(*id).unwrap(), data);
        p.verify(*id).unwrap();
    }
    drop(p);
    let mut p = mount(&m, &d);
    for (id, data) in &keep {
        assert_eq!(&p.read_all(*id).unwrap(), data);
    }
}

#[test]
fn snapshots_pin_content_and_restore_it() {
    let (m, d) = devs();
    let mut p = format(&m, &d);
    let a = p.put_bytes(1, &["conf"], Some("/etc/a"), b"alpha v1").unwrap();
    let b = p.put_bytes(1, &["conf"], Some("/etc/b"), &noise(100_000, 4)).unwrap();
    let other = p.put_bytes(1, &[], Some("/x"), b"not in the snapshot").unwrap();
    assert_eq!(p.snapshot("before", "conf").unwrap().0, 2);
    assert!(matches!(p.snapshot("before", ""), Err(Error::Exists)));
    p.write_at(a, 0, b"ALPHA v2").unwrap();
    p.write_at(other, 0, b"changed").unwrap();
    p.delete(b).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    assert_eq!(p.snapshot_nodes("before").unwrap().len(), 2);
    let (restored, same, gone) = p.restore_snapshot("before").unwrap();
    assert_eq!((restored, same, gone), (1, 0, 1));
    assert_eq!(p.read_all(a).unwrap(), b"alpha v1");
    assert_eq!(&p.read_all(other).unwrap()[..7], b"changed");
    drop(p);
    let mut p = mount(&m, &d);
    assert_eq!(p.snapshots().unwrap().len(), 1);
    p.drop_snapshot("before").unwrap();
    assert!(p.snapshots().unwrap().is_empty());
    assert_eq!(p.read_all(a).unwrap(), b"alpha v1");
}

#[test]
fn encrypted_pool_hides_content_and_needs_the_secret() {
    let (m, d) = devs();
    let mut p = Pool::format(Box::new(m.clone()), Box::new(d.clone()), opts_encrypted()).unwrap();
    assert!(p.is_encrypted());
    let marker = b"SECRET-MARKER-0123456789-SECRET-MARKER";
    let mut big = noise(3 << 20, 77);
    for i in 0..64 {
        big[i * 40_000..i * 40_000 + marker.len()].copy_from_slice(marker);
    }
    let small = [&marker[..], b" small inline file"].concat();
    let a = p.put_bytes(1, &["model"], Some("/models/big.bin"), &big).unwrap();
    let b = p.put_bytes(1, &[], Some("/etc/small"), &small).unwrap();
    let id = p.create(1, &["log"], Some("/var/log/l")).unwrap();
    let h = p.open(id, OpenFlags { write: true, append: true, ..OpenFlags::default() }).unwrap();
    p.write(h, 0, marker).unwrap();
    p.fsync(h).unwrap(); // through the intent log
    p.commit(Trigger::Explicit).unwrap();
    // A second copy shares every chunk.
    let used = p.info().segments_used;
    p.put_bytes(1, &[], Some("/copy.bin"), &big).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    assert_eq!(p.info().segments_used, used);
    drop(p);
    // Nothing readable on either device: no marker, no chunk content hash in a header.
    for dev in [&m, &d] {
        let bytes = dev.bytes();
        assert!(!contains(&bytes, marker), "plaintext on a device");
        assert!(!contains(&bytes, &blake3::hash(&big[..16 << 10]).as_bytes()[..16]));
    }
    assert!(matches!(Pool::mount(Box::new(m.clone()), Box::new(d.clone()), 1), Err(Error::Locked)));
    assert!(matches!(Pool::mount_with(Box::new(m.clone()), Box::new(d.clone()), 1, Some(b"wrong")), Err(Error::Locked)));
    let mut p = Pool::mount_with(Box::new(m.clone()), Box::new(d.clone()), 1, Some(SECRET)).unwrap();
    assert_eq!(p.read_all(a).unwrap(), big);
    assert_eq!(p.read_all(b).unwrap(), small);
    assert_eq!(p.read_all(id).unwrap(), marker);
    p.verify(a).unwrap();
    // Deleting the copy and cleaning keeps the original readable.
    let c = node_at(&mut p, "/copy.bin");
    p.delete(c).unwrap();
    p.clean(64).unwrap();
    p.commit(Trigger::Explicit).unwrap();
    assert_eq!(p.read_all(a).unwrap(), big);
    // Tampering with a chunk is detected, not returned.
    drop(p);
    // Flip one byte in the payload of the first chunk of the first segment (big's first).
    let mut raw = d.bytes();
    raw[4096 + 100] ^= 0xff;
    let mut d2 = MemDev::new(DATA);
    d2.write(0, &raw).unwrap();
    let mut p = Pool::mount_with(Box::new(m.clone()), Box::new(d2), 1, Some(SECRET)).unwrap();
    assert!(p.verify(a).is_err(), "a tampered chunk must not verify");
    assert!(p.read_all(a).is_err(), "nor be returned");
}

#[test]
fn pools_of_one_cluster_share_ciphertext() {
    // Two nodes formatted with the same cluster secret (different seal randomness) store the
    // same content as the same bytes, so a chunk can move between them as it is.
    let data = noise(400_000, 31);
    let mut images = Vec::new();
    for salt in [1u8, 2] {
        let (m, d) = devs();
        let o = FormatOptions { encrypt: Some((SECRET.to_vec(), [salt; 28])), ..opts() };
        let mut p = Pool::format(Box::new(m.clone()), Box::new(d.clone()), o).unwrap();
        p.put_bytes(1, &[], Some("/f"), &data).unwrap();
        p.commit(Trigger::Explicit).unwrap();
        images.push(d.bytes());
    }
    // The first segment starts at block 1: the first chunk written is the file's first.
    assert_eq!(images[0][4096..4096 + 65536], images[1][4096..4096 + 65536]);
    assert!(!contains(&images[0], &data[..64]));
}

/// Replication (C7): a node travels as its chunk list; a changed file sends only the
/// chunks the other pool lacks; the replaced content stays as a version.
#[test]
fn replica_by_chunks() {
    let (ma, da) = devs();
    let (mb, db) = devs();
    let mut a = format(&ma, &da);
    let mut b = format(&mb, &db);
    let big = noise(4 << 20, 21);
    let src = a.put_bytes(1, &["backup"], Some("/data/log.bin"), &big).unwrap();
    let dst = b.put_bytes(1, &["backup-copy"], Some("/backups/a/data/log.bin"), b"").unwrap();

    let sync = |a: &mut Pool, b: &mut Pool| -> usize {
        let list = a.chunk_digests(src).unwrap().expect("chunked");
        let mut sent = 0;
        for (d, _) in &list {
            if !b.has_chunk(d).unwrap() {
                let bytes = a.chunk_bytes(d).unwrap().to_vec();
                assert_eq!(b.stage_chunk(&bytes).unwrap(), *d);
                sent += 1;
            }
        }
        let digest = a.digest(src).unwrap();
        b.set_chunks(dst, &list, digest).unwrap();
        sent
    };
    let first = sync(&mut a, &mut b);
    assert!(first > 100, "every chunk travels the first time ({first})");
    assert_eq!(b.read_all(dst).unwrap(), big);
    b.verify(dst).unwrap();

    // Append: only the tail chunks differ.
    let mut more = big.clone();
    more.extend_from_slice(&noise(40 << 10, 5));
    let h = a.open(src, w()).unwrap();
    a.write(h, big.len() as u64, &more[big.len()..]).unwrap();
    a.close(h).unwrap();
    let second = sync(&mut a, &mut b);
    assert!(second <= 4, "an append sends only the changed tail ({second} chunks)");
    assert_eq!(b.read_all(dst).unwrap(), more);
    // The copy's previous content is a version, though the copy has no history tag.
    assert_eq!(b.history(dst).unwrap().len(), 1, "the first sync's content (an empty node has none)");

    // Survives a remount (set_chunks commits).
    drop(b);
    let mut b = mount(&mb, &db);
    assert_eq!(b.read_all(dst).unwrap(), more);
    // A chunk the pool does not hold refuses the list.
    let bad = [([9u8; 32], 100u32)];
    assert!(b.set_chunks(dst, &bad, [0; 32]).is_err());
}
