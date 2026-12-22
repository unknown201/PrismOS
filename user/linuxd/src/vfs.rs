//! A private in-memory file system per Linux process, seeded from the program's rootfs
//! archive. Writes live in RAM for the life of the process (spec 5.5 lists a `blkd`-backed
//! shared file system as a follow-up).

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::linux::*;
use crate::bytes::{ArchiveBytes, Bytes};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dev {
    Null,
    Zero,
    Urandom,
    Tty,
}

#[derive(Clone, Debug)]
#[allow(dead_code)] // symlinks arrive with tar typeflag support
pub enum Kind {
    Dir,
    File,
    Symlink(String),
    Char(Dev),
}

#[derive(Clone)]
pub struct Node {
    pub kind: Kind,
    pub mode: u32,
    pub data: Arc<Bytes>,
    /// Stable read-only MAP_SHARED backing; file mutations are refused while mapped.
    pub readonly_mapping: Option<Arc<crate::mm::SharedFrame>>,
    pub children: Vec<(String, usize)>,
}

#[derive(Clone)]
pub struct Vfs {
    pub nodes: Vec<Node>,
    /// Store mounts: (Linux path, alias prefix in the store or `/?query`).
    pub mounts: Vec<(String, String)>,
    /// Tags given to files Linux programs create under a store target (`tags=` option).
    pub mount_tags: Vec<(String, Vec<String>)>,
    /// Memory mounts' size limits in bytes: (namespace, limit), from `size=` (Docker's tmpfs
    /// option; default MEMORY_DEFAULT_LIMIT). Past it a write fails with ENOSPC, so a
    /// program that stops emptying its cache cannot take the machine's memory.
    pub memory_limits: Vec<(String, u64)>,
}

pub const ROOT: usize = 0;

struct RootfsFile { path: String, mode: u32, data: Arc<Bytes> }
type RootfsCache = Option<([u8; 32], Vec<RootfsFile>)>;
/// Root file systems in the store, by (node, size): their files, read when first used.
static STORED_ROOTFS: spin::Mutex<Vec<((u64, u64), Vec<RootfsFile>)>> = spin::Mutex::new(Vec::new());

/// The regular files of the ustar archive in store node `node` (`len` bytes): (path, mode,
/// where its data starts, its size). Only the headers are read, a window at a time.
fn stored_tar_index(node: u64, len: u64) -> Result<Vec<(String, u32, u64, usize)>, String> {
    const WINDOW: usize = 1 << 20;
    // Read as the program's owner (the node-wide linuxd holds no store capability of its own).
    let store = prism_store::Store(crate::remote::store_cap());
    let (frame, va) = prism_rt::mem::alloc_mapped((WINDOW / 4096) as u64).map_err(|e| alloc::format!("window: {e:?}"))?;
    // SAFETY: WINDOW bytes are mapped read-write at va until the unmap below.
    let window = unsafe { core::slice::from_raw_parts(va as *const u8, WINDOW) };
    let mut at_window: Option<(u64, usize)> = None;
    let mut read = |off: u64, want: usize| -> Result<Vec<u8>, String> {
        let fits = at_window.is_some_and(|(s, n)| off >= s && off + want as u64 <= s + n as u64);
        if !fits {
            let n = WINDOW.min((len - off.min(len)) as usize);
            let got = store.read_frame(prism_abi::store::NODE | node, off, n, frame, 0).map_err(|e| e.msg)?;
            at_window = Some((off, got));
            if got < want.min(n) {
                return Err(alloc::format!("short read at {off}"));
            }
        }
        let (s, _) = at_window.unwrap();
        Ok(window[(off - s) as usize..(off - s) as usize + want].to_vec())
    };
    let octal = |f: &[u8]| -> Option<u64> {
        let mut v = 0u64;
        for &b in f {
            match b {
                b'0'..=b'7' => v = v.checked_mul(8)?.checked_add((b - b'0') as u64)?,
                b' ' | 0 if v != 0 => break,
                b' ' | 0 => {}
                _ => return None,
            }
        }
        Some(v)
    };
    let mut out = Vec::new();
    let (mut off, mut long): (u64, Option<String>) = (0, None);
    let result = loop {
        if off + 512 > len {
            break Ok(());
        }
        let hdr = match read(off, 512) {
            Ok(h) => h,
            Err(e) => break Err(e),
        };
        if hdr.iter().all(|&b| b == 0) {
            break Ok(());
        }
        let Some(size) = octal(&hdr[124..136]) else { break Err(alloc::format!("bad size at {off}")) };
        let data = off + 512;
        if data + size > len {
            break Err(alloc::format!("entry at {off} runs past the end"));
        }
        off = data + size.div_ceil(512) * 512;
        let kind = hdr[156];
        if kind == b'L' {
            if size == 0 || size > 4096 {
                break Err(alloc::format!("bad long name at {data}"));
            }
            match read(data, size as usize) {
                Ok(n) => long = Some(String::from_utf8_lossy(&n[..n.len() - 1]).into_owned()),
                Err(e) => break Err(e),
            }
            continue;
        }
        let name = long.take().unwrap_or_else(|| {
            let end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
            String::from_utf8_lossy(&hdr[..end]).into_owned()
        });
        if kind == b'0' || kind == 0 {
            out.push((name, octal(&hdr[100..108]).unwrap_or(0) as u32, data, size as usize));
        }
    };
    let _ = prism_rt::mem::unmap_from(0, va, (WINDOW / 4096) as u64);
    let _ = prism_rt::cap::delete(frame);
    result.map(|_| out)
}
static ROOTFS_CACHE: spin::Mutex<RootfsCache> = spin::Mutex::new(None);

/// Program images and libraries as frames, one copy per content for all of linuxd
/// (docs/proposals/2026-11-13-linuxd-waiting-core.md 5.3): each entry holds the file's
/// bytes (so the key, their address, cannot be reused by other content) and the frames
/// processes map privately (text and read-only data shared, writable data copied on
/// first write). Every process of a program used to fill its own copy at each exec: about
/// 150 MB for each of Frigate's ffmpegs. A process reaches an entry only through a file of
/// its own file system holding those very bytes: the cache gives nothing it could not read.
static IMAGES: spin::Mutex<Vec<(Arc<Bytes>, Arc<crate::mm::SharedFrame>)>> = spin::Mutex::new(Vec::new());

/// A mount target `memory:<name>`: the directory's files are kept in memory, shared by
/// every process of the program (the shared-memory namespace, as /dev/shm), as Docker's
/// tmpfs for Frigate's /tmp/cache. On the store, every recorded segment was written there,
/// read back by the recording maintainer and written again under /media.
pub const MEMORY_PREFIX: &str = "memory:";
/// A memory mount's limit when the manifest gives no `size=`.
pub const MEMORY_DEFAULT_LIMIT: u64 = 512 << 20;

/// `size=` of a memory mount: bytes, or with a K, M or G suffix (powers of 1024).
pub fn parse_size(s: &str) -> Option<u64> {
    let (n, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => (&s[..i], &s[i..]),
        None => (s, ""),
    };
    let n: u64 = n.parse().ok()?;
    let shift = match unit.trim_end_matches(['b', 'B', 'i']) {
        "" => 0,
        "k" | "K" => 10,
        "m" | "M" => 20,
        "g" | "G" => 30,
        _ => return None,
    };
    n.checked_mul(1 << shift)
}

impl Vfs {
    /// The shared-memory name of `abs` (a normalized absolute path) when it is below a
    /// memory mount: Some(Ok(name)); None for any other path (the mount's directory itself
    /// too, which is an ordinary directory of this view).
    pub fn memory_name(&self, abs: &str) -> Option<Result<String, i64>> {
        for (l, f) in &self.mounts {
            let Some(ns) = f.strip_prefix(MEMORY_PREFIX) else { continue };
            let Some(rest) = abs.strip_prefix(l.as_str()).and_then(|r| r.strip_prefix('/')) else { continue };
            if rest.is_empty() {
                return None;
            }
            if rest.len() > 4095 {
                return Some(Err(36));
            }
            return Some(Ok(alloc::format!("\u{1}{ns}:{rest}")));
        }
        None
    }

    /// The path of a memory mount's object `name` (`memory_name`'s inverse) in this view.
    pub fn memory_path(&self, name: &str) -> Option<String> {
        let (ns, rest) = name.strip_prefix('\u{1}')?.split_once(':')?;
        self.mounts.iter()
            .find(|(_, f)| f.strip_prefix(MEMORY_PREFIX) == Some(ns))
            .map(|(l, _)| if rest.is_empty() { l.clone() } else { alloc::format!("{l}/{rest}") })
    }

    /// The size limit of the memory namespace a name `memory_name` made belongs to.
    pub fn memory_limit(&self, name: &str) -> u64 {
        let ns = name.strip_prefix('\u{1}').and_then(|r| r.split_once(':')).map(|(ns, _)| ns).unwrap_or("");
        self.memory_limits.iter().find(|(n, _)| n == ns).map(|(_, l)| *l).unwrap_or(MEMORY_DEFAULT_LIMIT)
    }

    /// The namespace of the memory mount at directory `abs`, if it is one.
    pub fn memory_mount_at(&self, abs: &str) -> Option<String> {
        self.mounts.iter().find(|(l, f)| l == abs && f.starts_with(MEMORY_PREFIX)).map(|(_, f)| String::from(&f[MEMORY_PREFIX.len()..]))
    }
}

pub fn is_cached(data: &Arc<Bytes>) -> bool {
    if let Bytes::Stored(f) = &**data {
        return f.loaded();
    }
    IMAGES.lock().iter().any(|(d, _)| Arc::ptr_eq(d, data))
}

/// Fill the frames of `data` (no lock of a task held): the cache's entry for it, made now
/// or by another filler meanwhile.
pub fn fill_image(data: Arc<Bytes>) -> Result<Arc<crate::mm::SharedFrame>, i64> {
    // A file of a stored root file system: its own frames are the image.
    if let Bytes::Stored(f) = &*data {
        return f.image().ok_or(EIO);
    }
    if let Some(f) = cached_image(&data) { return Ok(f); }
    let len = data.len() as u64;
    let frame = match crate::mm::SharedFrame::new_for(len, crate::mm::SHARED_IMAGE) {
        Ok(f) => f,
        Err(_) if drop_unused_images() > 0 => crate::mm::SharedFrame::new_for(len, crate::mm::SHARED_IMAGE)?,
        Err(e) => return Err(e),
    };
    frame.write(0, &data);
    let frame = Arc::new(frame);
    let mut images = IMAGES.lock();
    if let Some((_, f)) = images.iter().find(|(d, _)| Arc::ptr_eq(d, &data)) {
        return Ok(f.clone());
    }
    images.push((data, frame.clone()));
    Ok(frame)
}

fn cached_image(data: &Arc<Bytes>) -> Option<Arc<crate::mm::SharedFrame>> {
    IMAGES.lock().iter().find(|(d, _)| Arc::ptr_eq(d, data)).map(|(_, f)| f.clone())
}

/// Drop the images no process maps and nothing holds right now (memory is short).
/// Returns the pages given back.
pub fn drop_unused_images() -> u64 {
    let mut freed = 0;
    IMAGES.lock().retain(|(_, f)| {
        let used = f.mapped() || Arc::strong_count(f) > 1;
        if !used {
            freed += f.len / 4096;
        }
        used
    });
    freed
}

/// Cached images: (entries, pages), for the 30 s summary.
pub fn image_cache() -> (usize, u64) {
    let i = IMAGES.lock();
    (i.len(), i.iter().map(|(_, f)| f.len / 4096).sum())
}

impl Node {
    fn new(kind: Kind, mode: u32) -> Node {
        Node { kind, mode, data: Arc::new(Vec::new().into()), readonly_mapping: None, children: Vec::new() }
    }

    pub fn writable(&mut self) -> Result<(), i64> {
        if cached_image(&self.data).is_some_and(|frame| frame.mapped()) { return Err(EBUSY); }
        Ok(())
    }

    /// The file's bytes as frames to map (an executable's segments, a library ld.so maps):
    /// one copy per content for every process of every program (`IMAGES`).
    pub fn read_mapping(&mut self) -> Result<Arc<crate::mm::SharedFrame>, i64> {
        if self.data.size() == 0 { return Err(EINVAL); }
        if let Bytes::Stored(f) = &*self.data {
            return f.image().ok_or(EIO);
        }
        if let Some(frame) = cached_image(&self.data) { return Ok(frame); }
        let len = self.data.len() as u64;
        let frame = match crate::mm::SharedFrame::new_for(len, crate::mm::SHARED_IMAGE) {
            Ok(f) => f,
            // Images no process maps any more give their frames back first.
            Err(_) if drop_unused_images() > 0 => crate::mm::SharedFrame::new_for(len, crate::mm::SHARED_IMAGE)?,
            Err(e) => return Err(e),
        };
        let frame = Arc::new(frame);
        frame.write(0, &self.data);
        IMAGES.lock().push((self.data.clone(), frame.clone()));
        Ok(frame)
    }

    pub fn is_dir(&self) -> bool {
        matches!(self.kind, Kind::Dir)
    }

    pub fn mode_bits(&self) -> u32 {
        let t = match self.kind {
            Kind::Dir => S_IFDIR,
            Kind::File => S_IFREG,
            Kind::Symlink(_) => S_IFLNK,
            Kind::Char(_) => S_IFCHR,
        };
        t | (self.mode & 0o7777)
    }

    pub fn dtype(&self) -> u8 {
        match self.kind {
            Kind::Dir => DT_DIR,
            Kind::File => DT_REG,
            Kind::Symlink(_) => DT_LNK,
            Kind::Char(_) => DT_CHR,
        }
    }
}

impl Vfs {
    pub fn set_exe_path(&mut self, path: &str) {
        if let Ok((_, _, Some(node))) = self.resolve(ROOT, "/proc/self/exe", false) {
            self.nodes[node].kind = Kind::Symlink(String::from(path));
        }
    }

    /// The program's own image as a file at `path` (where /proc/self/exe points), unless
    /// something is there already or the path is under a mount. The bytes are shared with
    /// the image, not copied.
    pub fn expose_exe(&mut self, path: &str, image: &Arc<Bytes>) {
        if self.mounts.iter().any(|(l, _)| path == l || path.strip_prefix(l.trim_end_matches('/')).is_some_and(|r| r.starts_with('/'))) {
            return;
        }
        let Some((dir, name)) = path.rsplit_once('/') else { return };
        if matches!(self.resolve(ROOT, path, false), Ok((_, _, Some(_)))) {
            return;
        }
        let Ok(dir) = self.mkdir_p(if dir.is_empty() { "/" } else { dir }) else { return };
        if let Ok(node) = self.create(dir, name, Kind::File, 0o755) {
            self.nodes[node].data = image.clone();
        }
    }

    pub fn new() -> Vfs {
        Vfs::with_mounts(&[])
    }

    /// A root with the store at the given mounts (`/data` -> `/` when none). A mount's
    /// target is an alias prefix or `?query` (terms joined by `+`: manifests split lists on
    /// commas), optionally followed by ` tags=a+b`: tags for the files Linux programs create
    /// there.
    pub fn with_mounts(mounts: &[(String, String)]) -> Vfs {
        let mut tags = Vec::new();
        let mut memory_limits = Vec::new();
        // Only what the manifest maps: a Linux program sees nothing of the machine's store
        // unless it declares a mount (`mounts = [...]`).
        let mounts: Vec<(String, String)> = if mounts.is_empty() {
            Vec::new()
        } else {
            mounts
                .iter()
                .map(|(l, f)| {
                    let mut words = f.split_whitespace();
                    let raw = words.next().unwrap_or("");
                    let target = if raw.starts_with(crate::share::PREFIX) || raw.starts_with(MEMORY_PREFIX) { String::from(raw.trim_end_matches('/')) } else { alloc::format!("/{}", raw.trim_matches('/')) };
                    if let Some(ns) = target.strip_prefix(MEMORY_PREFIX) {
                        let size = f.split_whitespace().find_map(|w| w.strip_prefix("size=")).and_then(parse_size);
                        memory_limits.push((String::from(ns), size.unwrap_or(MEMORY_DEFAULT_LIMIT)));
                    }
                    for w in words {
                        if let Some(t) = w.strip_prefix("tags=") {
                            tags.push((target.clone(), t.split('+').filter(|t| !t.is_empty()).map(String::from).collect()));
                        }
                    }
                    (alloc::format!("/{}", l.trim_matches('/')), target)
                })
                .collect()
        };
        let mut v = Vfs { nodes: alloc::vec![Node::new(Kind::Dir, 0o755)], mounts, mount_tags: tags, memory_limits };
        for d in ["/dev", "/proc", "/proc/self", "/sys", "/tmp", "/etc", "/var", "/var/log", "/var/run", "/var/tmp", "/run", "/root", "/usr", "/bin"] {
            let _ = v.mkdir_p(d);
        }
        // A memory mount's directory is an ordinary directory here; its files are the
        // program's shared memory (`memory_name`).
        let memory: Vec<String> = v.mounts.iter().filter(|(_, f)| f.starts_with(MEMORY_PREFIX)).map(|(l, _)| l.clone()).collect();
        for d in memory {
            let _ = v.mkdir_p(&d);
        }
        let _ = v.mkdir_p("/dev/shm");
        // CPU topology for hwloc/TBB/OpenVINO (they abort discovery without it): every
        // CPU in one package, one thread per core.
        let cpus = crate::sys::cpu_count();
        let list = if cpus == 1 { String::from("0") } else { alloc::format!("0-{}", cpus - 1) };
        for name in ["online", "possible", "present"] {
            v.put_file(&alloc::format!("/sys/devices/system/cpu/{name}"), alloc::format!("{list}\n").as_bytes());
        }
        v.put_file("/sys/devices/system/cpu/kernel_max", b"255\n");
        v.put_file("/sys/devices/system/cpu/offline", b"\n");
        for cpu in 0..cpus {
            let base = alloc::format!("/sys/devices/system/cpu/cpu{cpu}");
            v.put_file(&alloc::format!("{base}/online"), b"1\n");
            v.put_file(&alloc::format!("{base}/topology/core_id"), alloc::format!("{cpu}\n").as_bytes());
            v.put_file(&alloc::format!("{base}/topology/physical_package_id"), b"0\n");
            v.put_file(&alloc::format!("{base}/topology/thread_siblings_list"), alloc::format!("{cpu}\n").as_bytes());
            v.put_file(&alloc::format!("{base}/topology/core_siblings_list"), alloc::format!("{list}\n").as_bytes());
            v.put_file(&alloc::format!("{base}/topology/package_cpus_list"), alloc::format!("{list}\n").as_bytes());
        }
        let mount_points: Vec<String> = v.mounts.iter().map(|(l, _)| l.clone()).collect();
        for m in &mount_points {
            let _ = v.mkdir_p(m);
        }
        for (name, dev) in [("null", Dev::Null), ("zero", Dev::Zero), ("urandom", Dev::Urandom), ("random", Dev::Urandom), ("tty", Dev::Tty), ("console", Dev::Tty), ("stdin", Dev::Tty), ("stdout", Dev::Tty), ("stderr", Dev::Tty)] {
            let p = v.lookup("/dev").unwrap();
            let _ = v.create(p, name, Kind::Char(dev), 0o666);
        }
        v.put_file("/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\nnginx:x:100:101:nginx:/var/lib/nginx:/bin/false\nwww-data:x:33:33:www-data:/var/www:/bin/false\n");
        v.put_file("/etc/group", b"root:x:0:\nnobody:x:65534:\nnogroup:x:65534:\nnginx:x:101:\nwww-data:x:33:\n");
        v.put_file("/etc/hostname", b"prism\n");
        v.put_file("/etc/hosts", b"127.0.0.1 localhost\n");
        // Filled from the task's network's DHCP lease when a program opens it
        // (`net::refresh_resolv`); until a lease names a DNS server, none (never a server
        // of one site's LAN).
        v.put_file("/etc/resolv.conf", b"# no DNS server known yet (the network's DHCP lease names them)\n");
        // Wall time is UTC unless the rootfs or the launcher points this elsewhere (a
        // malformed placeholder here crashed tzlocal in every Frigate camera process).
        v.put_file("/etc/localtime", b"");
        if let Ok((_, _, Some(node))) = v.resolve(ROOT, "/etc/localtime", false) {
            v.nodes[node].kind = Kind::Symlink(String::from("/usr/share/zoneinfo/UTC"));
        }
        v.put_file("/proc/self/exe", b"");
        // One hierarchy, the program at its root: what a container sees of cgroup v2 (libuv
        // reads it to look for a memory limit; none is set there, so it asks sysinfo).
        v.put_file("/proc/self/cgroup", b"0::/
");
        v.put_file("/proc/cpuinfo", b"processor\t: 0\nvendor_id\t: PrismOS\nmodel name\t: virtual\n");
        v.put_file("/proc/meminfo", b"MemTotal:        1048576 kB\nMemFree:          524288 kB\n");
        v.put_file("/proc/sys/kernel/ngroups_max", b"65536\n");
        v.put_file("/proc/sys/kernel/osrelease", b"6.1.0-prism\n");
        v.put_file("/proc/sys/kernel/pid_max", b"32768\n");
        v.put_file("/proc/sys/net/core/somaxconn", b"4096\n");
        v
    }

    /// Seed from a ustar archive (directories implied by file paths).
    pub fn load_tar(&mut self, tar: Arc<ArchiveBytes>) -> usize {
        // Cache only immutable package bytes. Every task has its own nodes/mounts;
        // writes detach that task's bytes, never another principal's.
        let digest = *blake3::hash(&tar).as_bytes();
        let mut cache = ROOTFS_CACHE.lock();
        if cache.as_ref().is_none_or(|(old, _)| *old != digest) {
            let mut files = Vec::new();
            for e in prism_tar::Archive::new(&tar).entries() {
                let name = e.name.trim_start_matches("./").trim_start_matches('/');
                if !name.is_empty() && !name.ends_with('/') {
                    let start = e.data.as_ptr() as usize - tar.as_ptr() as usize;
                    files.push(RootfsFile { path: alloc::format!("/{name}"), mode: e.mode & 0o777, data: Arc::new(Bytes::archive(tar.clone(), start, e.data.len())) });
                }
            }
            *cache = Some((digest, files));
        }
        let files = &cache.as_ref().unwrap().1;
        for file in files { self.put_shared(&file.path, file.data.clone(), file.mode); }
        files.len()
    }

    /// Seed from the ustar archive in store node `node`: its index is read now, each file
    /// when a program first uses it.
    pub fn load_stored_tar(&mut self, node: u64, len: u64) -> Result<usize, String> {
        let mut all = STORED_ROOTFS.lock();
        if !all.iter().any(|(k, _)| *k == (node, len)) {
            let files = stored_tar_index(node, len)?
                .into_iter()
                .filter_map(|(name, mode, start, size)| {
                    let name = name.trim_start_matches("./").trim_start_matches('/');
                    (!name.is_empty() && !name.ends_with('/')).then(|| RootfsFile {
                        path: alloc::format!("/{name}"),
                        mode: mode & 0o777,
                        data: Arc::new(Bytes::Stored(Arc::new(crate::bytes::StoredFile::new(node, start, size)))),
                    })
                })
                .collect();
            // A root file system no program uses any more is not kept (a package update).
            all.retain(|(k, _)| k.0 != node);
            all.push(((node, len), files));
        }
        let files = &all.iter().find(|(k, _)| *k == (node, len)).unwrap().1;
        for file in files { self.put_shared(&file.path, file.data.clone(), file.mode); }
        Ok(files.len())
    }

    pub(crate) fn put_file(&mut self, path: &str, data: &[u8]) {
        self.put_shared(path, Arc::new(data.to_vec().into()), 0o644);
    }

    fn put_shared(&mut self, path: &str, data: Arc<Bytes>, mode: u32) {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = if dir.is_empty() { ROOT } else { self.mkdir_p(dir).unwrap_or(ROOT) };
        match self.child(parent, name) {
            Some(i) => {
                self.nodes[i].kind = Kind::File;
                self.nodes[i].data = data;
                self.nodes[i].mode = mode;
            }
            None => {
                let i = self.create(parent, name, Kind::File, mode).unwrap_or(ROOT);
                self.nodes[i].data = data;
            }
        }
    }

    pub(crate) fn mkdir_p(&mut self, path: &str) -> Result<usize, i64> {
        let mut cur = ROOT;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            cur = match self.child(cur, part) {
                Some(i) => i,
                None => self.create(cur, part, Kind::Dir, 0o755)?,
            };
        }
        Ok(cur)
    }

    pub fn child(&self, dir: usize, name: &str) -> Option<usize> {
        self.nodes[dir].children.iter().find(|(n, _)| n == name).map(|(_, i)| *i)
    }

    pub fn create(&mut self, dir: usize, name: &str, kind: Kind, mode: u32) -> Result<usize, i64> {
        if !self.nodes[dir].is_dir() {
            return Err(ENOTDIR);
        }
        if self.child(dir, name).is_some() {
            return Err(EEXIST);
        }
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(EINVAL);
        }
        let i = self.nodes.len();
        self.nodes.push(Node::new(kind, mode));
        self.nodes[dir].children.push((name.to_string(), i));
        Ok(i)
    }

    /// Resolve `path` relative to `base` (a directory node) following symlinks.
    /// Returns (parent dir, final component, node if it exists).
    pub fn resolve(&self, base: usize, path: &str, follow_last: bool) -> Result<(usize, String, Option<usize>), i64> {
        self.resolve_depth(base, path, follow_last, 0)
    }

    fn resolve_depth(&self, base: usize, path: &str, follow_last: bool, depth: u32) -> Result<(usize, String, Option<usize>), i64> {
        if depth > 8 {
            return Err(ELOOP);
        }
        let mut cur = if path.starts_with('/') { ROOT } else { base };
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
        if parts.is_empty() {
            return Ok((cur, String::from("."), Some(cur)));
        }
        let mut parents = alloc::vec![cur];
        for (k, part) in parts.iter().enumerate() {
            let last = k + 1 == parts.len();
            if !self.nodes[cur].is_dir() {
                return Err(ENOTDIR);
            }
            if *part == ".." {
                parents.pop();
                cur = *parents.last().unwrap_or(&ROOT);
                if last {
                    return Ok((cur, String::from("."), Some(cur)));
                }
                continue;
            }
            match self.child(cur, part) {
                None => {
                    return if last { Ok((cur, part.to_string(), None)) } else { Err(ENOENT) };
                }
                Some(i) => {
                    if let Kind::Symlink(target) = &self.nodes[i].kind
                        && (!last || follow_last)
                    {
                        let (p, n, node) = self.resolve_depth(cur, target, true, depth + 1)?;
                        let Some(node) = node else { return Err(ENOENT) };
                        if last {
                            return Ok((p, n, Some(node)));
                        }
                        cur = node;
                        parents.push(cur);
                        continue;
                    }
                    if last {
                        return Ok((cur, part.to_string(), Some(i)));
                    }
                    cur = i;
                    parents.push(cur);
                }
            }
        }
        Err(ENOENT)
    }

    pub fn lookup(&self, path: &str) -> Result<usize, i64> {
        self.resolve(ROOT, path, true)?.2.ok_or(ENOENT)
    }

    pub fn unlink(&mut self, dir: usize, name: &str, rmdir: bool) -> Result<(), i64> {
        let i = self.child(dir, name).ok_or(ENOENT)?;
        let is_dir = self.nodes[i].is_dir();
        if rmdir && !is_dir {
            return Err(ENOTDIR);
        }
        if !rmdir && is_dir {
            return Err(EISDIR);
        }
        if is_dir && !self.nodes[i].children.is_empty() {
            return Err(ENOTEMPTY);
        }
        self.nodes[dir].children.retain(|(n, _)| n != name);
        Ok(())
    }

    pub fn rename(&mut self, from_dir: usize, from: &str, to_dir: usize, to: &str) -> Result<(), i64> {
        let i = self.child(from_dir, from).ok_or(ENOENT)?;
        if let Some(existing) = self.child(to_dir, to) {
            if self.nodes[existing].is_dir() && !self.nodes[existing].children.is_empty() {
                return Err(ENOTEMPTY);
            }
            self.nodes[to_dir].children.retain(|(n, _)| n != to);
        }
        self.nodes[from_dir].children.retain(|(n, _)| n != from);
        self.nodes[to_dir].children.push((to.to_string(), i));
        Ok(())
    }

    /// If `path` (relative to directory node `base`) lies inside the shared file system
    /// mount, the path inside that file system (absolute, starting with `/`).
    /// `path` (relative to `base` unless absolute) as an absolute Linux path without `.`,
    /// `..` or doubled slashes.
    pub fn abs_path(&self, base: usize, path: &str) -> String {
        let abs = if path.starts_with('/') { String::from(path) } else { alloc::format!("{}/{}", self.path_of(base), path) };
        let mut parts: Vec<&str> = Vec::new();
        for p in abs.split('/') {
            match p {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                x => parts.push(x),
            }
        }
        alloc::format!("/{}", parts.join("/"))
    }

    /// The Linux path of store (or share) path `rel`: the longest mount target containing it.
    pub fn linux_path(&self, rel: &str) -> Option<String> {
        let mut best: Option<(&str, &str)> = None;
        for (l, f) in &self.mounts {
            let f = f.as_str();
            if !f.starts_with(MEMORY_PREFIX)
                && (rel == f || f == "/" || rel.strip_prefix(f).is_some_and(|r| r.starts_with('/')))
                && best.is_none_or(|(_, b)| f.len() > b.len())
            {
                best = Some((l.as_str(), f));
            }
        }
        let (l, f) = best?;
        let rest = if f == "/" { rel } else { &rel[f.len()..] };
        Some(alloc::format!("{}/{}", l.trim_end_matches('/'), rest.trim_start_matches('/')))
    }

    pub fn mount_rel(&self, base: usize, path: &str) -> Option<String> {
        let abs = if path.starts_with('/') { String::from(path) } else { alloc::format!("{}/{}", self.path_of(base), path) };
        let mut parts: Vec<&str> = Vec::new();
        for p in abs.split('/') {
            match p {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                x => parts.push(x),
            }
        }
        // The longest mount whose Linux path is a prefix of the path wins.
        let mut best: Option<(usize, &str)> = None;
        for (l, f) in &self.mounts {
            let lp: Vec<&str> = l.split('/').filter(|s| !s.is_empty()).collect();
            if lp.len() <= parts.len() && lp.iter().zip(parts.iter()).all(|(a, b)| a == b) && best.is_none_or(|(n, _)| lp.len() > n) {
                best = Some((lp.len(), f.as_str()));
            }
        }
        let (n, f) = best?;
        // Memory mounts are not the store's.
        if f.starts_with(MEMORY_PREFIX) {
            return None;
        }
        let rest = parts[n..].join("/");
        Some(if f == "/" { alloc::format!("/{rest}") } else if rest.is_empty() { String::from(f) } else { alloc::format!("{f}/{rest}") })
    }

    /// The tags for a file created at store path `rel`: those of the longest mount target
    /// containing it.
    pub fn tags_for(&self, rel: &str) -> Vec<String> {
        let mut best: Option<&(String, Vec<String>)> = None;
        for m in &self.mount_tags {
            let t = m.0.trim_end_matches('/');
            if (rel == t || rel.starts_with(&alloc::format!("{t}/")) || t.is_empty()) && best.is_none_or(|b| m.0.len() > b.0.len()) {
                best = Some(m);
            }
        }
        best.map(|b| b.1.clone()).unwrap_or_default()
    }

    /// Absolute path of a directory node (for getcwd).
    pub fn path_of(&self, node: usize) -> String {
        fn walk(v: &Vfs, cur: usize, target: usize, acc: &mut Vec<String>) -> bool {
            if cur == target {
                return true;
            }
            for (name, child) in &v.nodes[cur].children {
                acc.push(name.clone());
                if *child == target || v.nodes[*child].is_dir() && walk(v, *child, target, acc) { return true; }
                acc.pop();
            }
            false
        }
        let mut acc = Vec::new();
        if node == ROOT || !walk(self, ROOT, node, &mut acc) {
            return String::from("/");
        }
        alloc::format!("/{}", acc.join("/"))
    }
}

pub const ELOOP: i64 = 40;
