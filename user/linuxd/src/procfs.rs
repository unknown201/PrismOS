//! Minimal process discovery for the caller's authd principal. This is a view of
//! supervised Linux processes, never the machine's native services or other users.
use alloc::string::String;
use alloc::vec::Vec;
use alloc::sync::Arc;
use crate::{TaskCell, linux::*, task::{FdKind, Task}, vfs::{Kind, ROOT}};

fn in_proc(path: &str) -> bool { path == "/proc" || path.starts_with("/proc/") }

/// Does this call look under /proc, and so need the caller's view rebuilt? Some(true) when
/// it lists descriptors (always rebuilt); a plain look rebuilds it at most once a second
/// (ffmpeg and psutil open /proc files by the hundred, each a rebuild of every process).
/// Every process's entries (a listing of /proc itself).
pub const SCOPE_ALL: u32 = u32::MAX;
/// Only the files about the machine (/proc/stat, /proc/meminfo, ...).
pub const SCOPE_NONE: u32 = 0;

pub fn requested(t: &mut Task, nr: u64, a: [u64; 6]) -> Option<(bool, u32)> {
    let (want, scope) = wanted(t, nr, a)?;
    let scope = if scope == u32::MAX - 1 { t.pid } else { scope };
    if scope != SCOPE_ALL {
        // One process's entries (or none): cheap, built every time.
        return Some((want, scope));
    }
    let now = crate::sys::now_us();
    let generation = crate::state::TABLE_GEN.load(core::sync::atomic::Ordering::Relaxed);
    // Not when a process came or went since (a child looked for right after its fork).
    if !want && t.proc_at.0 != 0 && t.proc_at.1 == generation && now.saturating_sub(t.proc_at.0) < 1_000_000 {
        return None;
    }
    t.proc_at = (now, generation);
    Some((want, scope))
}

/// (descriptor listing wanted, scope): SCOPE_ALL, SCOPE_NONE, a pid, or u32::MAX - 1 for
/// the caller itself (/proc/self).
fn wanted(t: &mut Task, nr: u64, a: [u64; 6]) -> Option<(bool, u32)> {
    let describe = |path: &str| in_proc(path).then(|| {
        let fds = path.split('/').any(|part| matches!(part, "fd" | "fdinfo"));
        let scope = match path.split('/').nth(2) {
            None | Some("") => SCOPE_ALL,
            Some("self") | Some("thread-self") => u32::MAX - 1,
            Some(part) => part.parse::<u32>().unwrap_or(SCOPE_NONE),
        };
        (fds, scope)
    });
    let (dir, pointer) = match nr {
        SYS_OPEN | SYS_STAT | SYS_LSTAT | SYS_ACCESS | SYS_READLINK | SYS_CHDIR => (AT_FDCWD as u64, a[0]),
        SYS_OPENAT | SYS_NEWFSTATAT | SYS_READLINKAT | SYS_FACCESSAT | SYS_FACCESSAT2 | SYS_STATX => (a[0], a[1]),
        SYS_GETDENTS | SYS_GETDENTS64 => return match t.fd(a[0]).map(|f| &f.kind) { Ok(FdKind::Dir(n)) => describe(&t.vfs.path_of(*n)), _ => None },
        _ => return None,
    };
    let Ok(path) = t.mm.cstr(pointer) else { return None };
    if path.starts_with('/') { return describe(&crate::unix::normalize(&path)); }
    let base = if dir as i32 as i64 == AT_FDCWD { t.cwd }
        else if let Ok(FdKind::Dir(node)) = t.fd(dir).map(|f| &f.kind) { *node }
        else { return None };
    describe(&crate::unix::normalize(&alloc::format!("{}/{}", t.vfs.path_of(base), path)))
}

fn escaped_mount(path: &str) -> String {
    path.replace('\\', "\\134").replace(' ', "\\040").replace('\t', "\\011").replace('\n', "\\012")
}

/// `cells`: the table's tasks, taken from it under a short read hold and walked here with
/// the table let go. Built under the read lock, a refresh (a syscall per task, its mappings,
/// a store lookup per store descriptor) held it up to 1.38 s on VM 135 (soak 83), and with
/// a writer waiting, every Linux call of the node stood behind it.
pub fn refresh(cells: &[Arc<TaskCell>], vcell: &Arc<TaskCell>, want_fds: bool, scope: u32) {
    // Under the table's write lock: no task is waited for. One busy in a call keeps the
    // entries it had; waiting for it held every Linux syscall and the event thread behind
    // this refresh for as long as that call took (seconds, with Frigate's psutil reading
    // /proc all the time: soak 50).
    let (owner, pid) = {
        (prism_abi::auth::principal_of(vcell.owner), vcell.pid)
    };
    // /proc/1: a program with no pid 1 of its own sees its first process there, as a
    // container's init (Frigate's restart button reads psutil.Process(1) before it signals,
    // and failed with "process PID not found (pid=1)"); kill(1) reaches the same process.
    let init = {
        let mine: Vec<(u32, u32)> = cells.iter().filter(|c| prism_abi::auth::principal_of(c.owner) == owner)
            .map(|c| (c.pid, c.ppid.load(core::sync::atomic::Ordering::Relaxed))).collect();
        if mine.iter().any(|(p, _)| *p == 1) { None }
        else { mine.iter().filter(|(_, pp)| !mine.iter().any(|(p, _)| p == pp)).map(|(p, _)| *p).min() }
    };
    let asked = scope;
    let scope = if scope == 1 && let Some(first) = init { first } else { scope };
    let mut busy: Vec<u32> = Vec::new();
    let snapshots: Vec<_> = cells.iter()
        .filter(|c| prism_abi::auth::principal_of(c.owner) == owner && (scope == SCOPE_ALL || c.pid == scope))
        .filter_map(|c| {
            let Some(t) = c.try_lock() else {
                busy.push(c.pid);
                return None;
            };
            if t.exited {
                return None;
            }
            let mut comm = String::from(t.name.rsplit('/').next().unwrap_or(&t.name));
            while comm.len() > 15 { comm.pop(); }
            comm = comm.replace(['\n', '\r'], "?");
            let exe = t.vfs.resolve(ROOT, "/proc/self/exe", false).ok().and_then(|(_, _, n)| n)
                .and_then(|n| if let Kind::Symlink(path) = &t.vfs.nodes[n].kind { Some(path.clone()) } else { None });
            let resident = t.mm.mapped_pages();
            let virtual_pages: u64 = t.mm.regions().iter().map(|(start, end, _)| (end - start) / 4096).sum();
            // Linux fields 3..52. Native accounting combines user/kernel runtime,
            // reported as utime here. Process birth ticks are not yet available.
            let mut fields = alloc::vec![String::from("0"); 50];
            fields[0] = String::from(if t.threads.iter().all(|th| th.wait.is_some()) { "S" } else { "R" });
            for (field, value) in [(4, t.ppid as u64), (5, t.pgid as u64), (6, t.sid as u64),
                (18, t.priority), (20, t.threads.len() as u64), (23, virtual_pages * 4096), (24, resident)] {
                fields[field - 3] = alloc::format!("{value}");
            }
            fields[14 - 3] = alloc::format!("{}", prism_rt::thread::process_stats(t.process).map(|s| s.0 / 10_000).unwrap_or(0));
            fields[22 - 3] = alloc::format!("{}", t.started_us / 10_000);
            let stat = alloc::format!("{} ({}) {}\n", t.pid, comm, fields.join(" "));
            let status = alloc::format!("Name:\t{comm}\nState:\t{}\nTgid:\t{}\nPid:\t{}\nPPid:\t{}\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nThreads:\t{}\nVmSize:\t{} kB\nVmRSS:\t{} kB\n", fields[0], t.pid, t.pid, t.ppid, t.threads.len(), virtual_pages * 4, resident * 4);
            let mut mounts = String::from("prism-rootfs / tmpfs rw 0 0\nproc /proc proc ro 0 0\ntmpfs /dev/shm tmpfs rw 0 0\n");
            for (path, target) in &t.vfs.mounts {
                if let Some(remote) = target.strip_prefix(crate::share::PREFIX) {
                    mounts.push_str(&alloc::format!("//{} {} cifs rw 0 0\n", escaped_mount(remote), escaped_mount(path)));
                } else if target.starts_with(crate::vfs::MEMORY_PREFIX) {
                    mounts.push_str(&alloc::format!("tmpfs {} tmpfs rw 0 0\n", escaped_mount(path)));
                } else {
                    mounts.push_str(&alloc::format!("casfs {} casfs rw 0 0\n", escaped_mount(path)));
                }
            }
            let fds: Vec<_> = if want_fds { t.fds.iter().enumerate().filter_map(|(fd, file)| {
                let file = file.as_ref()?;
                let path = match &file.kind {
                    FdKind::Node(node) | FdKind::Dir(node) => t.vfs.path_of(*node),
                    FdKind::Remote(ino, _) => crate::remote::descriptor_path(t.owner, *ino, &t.vfs.mounts).unwrap_or_else(|| alloc::format!("store:[{ino}]")),
                    FdKind::Console => String::from("/dev/console"),
                    FdKind::RemoteDir(path) => alloc::format!("store-dir:[{path}]"),
                    FdKind::Socket(socket) => alloc::format!("socket:[{socket}]"),
                    FdKind::Unix(socket) => alloc::format!("socket:[{}]", socket.id),
                    // psutil's open_files (Frigate's recording maintainer: is ffmpeg still
                    // writing this segment?) needs the path.
                    FdKind::Shm(object) => match crate::shm::name_of(prism_abi::auth::principal_of(t.owner), object) {
                        Some(name) if name.starts_with('\u{1}') => t.vfs.memory_path(&name).unwrap_or_else(|| alloc::format!("shm:[{}]", object.ino)),
                        Some(name) => alloc::format!("/dev/shm/{name}"),
                        None => alloc::format!("shm:[{}]", object.ino),
                    },
                    FdKind::Pipe(pipe, _) => alloc::format!("pipe:[{pipe}]"),
                    _ => String::from("anon_inode:[prism]"),
                };
                Some((fd, path, alloc::format!("pos:\t{}\nflags:\t{:o}\n", file.pos(), file.flags())))
            }).collect() } else { Vec::new() };
            let mut cmdline = t.argv.join("\0");
            cmdline.push('\0');
            // Its own mappings only: another process's layout is not for a relative to read.
            let maps = if t.pid == pid { t.mm.maps() } else { String::new() };
            Some((t.pid, comm, exe, stat, status, alloc::format!("{virtual_pages} {resident} 0 0 0 {resident} 0\n"), mounts, fds, cmdline, maps))
        }).collect();
    // The viewer busy elsewhere (another of its threads in a call): its /proc stays as it
    // was this time.
    let Some(mut viewer_task) = vcell.try_lock() else { return };
    let vfs = &mut viewer_task.vfs;
    let Ok(root) = vfs.lookup("/proc") else { return };
    // Remove dead processes and any numeric entries supplied by a package rootfs.
    // Pruned only by a full view (one process's view says nothing about the others); a
    // process looked up by pid that is gone loses its entry.
    if scope == SCOPE_ALL {
        vfs.nodes[root].children.retain(|(name, _)| name.parse::<u32>().ok().is_none_or(|n| busy.contains(&n))
            || snapshots.iter().any(|s| name == &alloc::format!("{}", s.0))
            || (name == "1" && init.is_some_and(|first| snapshots.iter().any(|s| s.0 == first) || busy.contains(&first))));
    } else if scope != SCOPE_NONE && snapshots.is_empty() && !busy.contains(&scope) {
        let gone = alloc::format!("{asked}");
        vfs.nodes[root].children.retain(|(name, _)| name != &gone);
    }
    let uptime = crate::sys::now_us();
    let (mut busy_sum, mut idle_sum, mut cpus) = (0, 0, String::new());
    let mut cpuinfo = String::new();
    for cpu in 0..256 {
        let Some((idle, _, _)) = prism_rt::sys::cpu_info(cpu) else { break };
        let idle = idle.min(uptime) / 10_000;
        let busy = uptime / 10_000 - idle;
        busy_sum += busy;
        idle_sum += idle;
        cpus.push_str(&alloc::format!("cpu{cpu} {busy} 0 0 {idle} 0 0 0 0 0 0\n"));
        cpuinfo.push_str(&cpuinfo_entry(cpu));
    }
    vfs.put_file("/proc/stat", alloc::format!("cpu {busy_sum} 0 0 {idle_sum} 0 0 0 0 0 0\n{cpus}btime {}\n", crate::sys::realtime_epoch_us() / 1_000_000).as_bytes());
    let cpuinfo = cpuinfo.replace("{n}", &alloc::format!("{}", cpuinfo.matches("processor\t").count()));
    vfs.put_file("/proc/cpuinfo", cpuinfo.as_bytes());
    vfs.put_file("/proc/uptime", alloc::format!("{}.{:02} {}.{:02}\n", uptime / 1_000_000, uptime % 1_000_000 / 10_000,
        idle_sum / 100, idle_sum % 100).as_bytes());
    if let Ok((free, total)) = prism_rt::mem::pool_info() {
        // Cached: the shared program images (linuxd's image cache, given back when memory is
        // short), as Linux counts its page cache.
        // A root file system read from the store keeps each file it has read in frames of
        // its own, which the programs map: page cache as well.
        let cached_kb = (crate::vfs::image_cache().1 + crate::bytes::stored_kept().1) * 4;
        // Shmem: /dev/shm, memory mounts and shared anonymous memory with frames of its own
        // (stored files and images are Cached above, not counted twice; with ANON_MEM shared
        // anonymous memory is filled as touched and is not counted).
        let shmem = crate::mm::SHARED_BY_KIND[crate::mm::SHARED_SHM].load(core::sync::atomic::Ordering::Relaxed)
            + crate::mm::SHARED_BY_KIND[crate::mm::SHARED_OTHER].load(core::sync::atomic::Ordering::Relaxed);
        vfs.put_file("/proc/meminfo", alloc::format!("MemTotal:\t{} kB\nMemFree:\t{} kB\nMemAvailable:\t{} kB\nBuffers:\t0 kB\nCached:\t{} kB\nShmem:\t{} kB\nSwapTotal:\t0 kB\nSwapFree:\t0 kB\n", total * 4, free * 4, free * 4, cached_kb, shmem >> 10).as_bytes());
    }
    vfs.put_file("/proc/filesystems", b"nodev\ttmpfs\nnodev\tproc\nnodev\tcasfs\n");
    for (process, comm, exe, stat, status, statm, mounts, fds, cmdline, maps) in snapshots {
        for base in [alloc::format!("/proc/{process}"), String::from("/proc/self"), String::from("/proc/1")] {
            if base == "/proc/self" && process != pid { continue; }
            if base == "/proc/1" && init != Some(process) { continue; }
            for (name, bytes) in [("stat", stat.as_bytes()), ("status", status.as_bytes()), ("statm", statm.as_bytes()), ("comm", comm.as_bytes()), ("mounts", mounts.as_bytes()), ("cmdline", cmdline.as_bytes()), ("cgroup", b"0::/
".as_slice())] {
                vfs.put_file(&alloc::format!("{base}/{name}"), bytes);
            }
            if process == pid {
                vfs.put_file(&alloc::format!("{base}/maps"), maps.as_bytes());
            }
            for directory in ["fd", "fdinfo"] {
                if let Ok(node) = vfs.mkdir_p(&alloc::format!("{base}/{directory}")) && want_fds {
                    vfs.nodes[node].children.retain(|(name, _)| fds.iter().any(|(fd, _, _)| name == &alloc::format!("{fd}")));
                }
            }
            for (fd, target, info) in &fds {
                let path = alloc::format!("{base}/fd/{fd}");
                vfs.put_file(&path, b"");
                if let Ok((_, _, Some(node))) = vfs.resolve(ROOT, &path, false) { vfs.nodes[node].kind = Kind::Symlink(target.clone()); }
                vfs.put_file(&alloc::format!("{base}/fdinfo/{fd}"), info.as_bytes());
            }
            if let Some(exe) = &exe {
                let path = alloc::format!("{base}/exe");
                vfs.put_file(&path, b"");
                if let Ok((_, _, Some(node))) = vfs.resolve(ROOT, &path, false) { vfs.nodes[node].kind = Kind::Symlink(exe.clone()); }
            }
        }
    }
}

/// One processor's entry of /proc/cpuinfo, as Linux writes it for this CPU model ("{n}"
/// stands for the number of processors). Programs size their thread pools by it: ONNX
/// Runtime (through the cpuinfo library) groups processors into cores by their `apicid`
/// lines and starts one thread per core. With no such line every processor was core 0 and
/// Frigate's detector ran on one thread, whatever the machine had.
fn cpuinfo_entry(cpu: u32) -> String {
    use core::arch::x86_64::__cpuid_count as cpuid;
    static FIXED: spin::Once<String> = spin::Once::new();
    let fixed = FIXED.call_once(|| {
        // SAFETY (every cpuid here): CPUID is available on every x86-64 processor.
        let l0 = unsafe { cpuid(0, 0) };
        let mut vendor = [0u8; 12];
        vendor[..4].copy_from_slice(&l0.ebx.to_le_bytes());
        vendor[4..8].copy_from_slice(&l0.edx.to_le_bytes());
        vendor[8..].copy_from_slice(&l0.ecx.to_le_bytes());
        let l1 = unsafe { cpuid(1, 0) };
        let (stepping, mut model, mut family) = (l1.eax & 0xf, l1.eax >> 4 & 0xf, l1.eax >> 8 & 0xf);
        if family == 6 || family == 15 {
            model |= (l1.eax >> 16 & 0xf) << 4;
        }
        if family == 15 {
            family += l1.eax >> 20 & 0xff;
        }
        let mut brand = String::new();
        if unsafe { cpuid(0x8000_0000, 0) }.eax >= 0x8000_0004 {
            for leaf in 0x8000_0002u32..=0x8000_0004 {
                let r = unsafe { cpuid(leaf, 0) };
                for word in [r.eax, r.ebx, r.ecx, r.edx] {
                    brand.extend(word.to_le_bytes().iter().filter(|b| **b != 0).map(|b| *b as char));
                }
            }
        }
        // The feature names programs look for. AVX and later only when the kernel keeps
        // their registers across a thread switch (XCR0), as Linux lists them.
        let avx_state = l1.ecx & 1 << 27 != 0 && {
            let (lo, _hi): (u32, u32);
            // SAFETY: OSXSAVE is set (checked just before), so XGETBV is defined.
            unsafe { core::arch::asm!("xgetbv", in("ecx") 0u32, out("eax") lo, out("edx") _hi, options(nomem, nostack)) };
            lo & 6 == 6
        };
        let l7 = if l0.eax >= 7 { unsafe { cpuid(7, 0) } } else { unsafe { cpuid(0, 0) } };
        let l7 = if l0.eax >= 7 { (l7.ebx, l7.ecx) } else { (0, 0) };
        let ext = if unsafe { cpuid(0x8000_0000, 0) }.eax >= 0x8000_0001 { unsafe { cpuid(0x8000_0001, 0) } } else { unsafe { cpuid(0x8000_0000, 0) } };
        let ext = if unsafe { cpuid(0x8000_0000, 0) }.eax >= 0x8000_0001 { (ext.ecx, ext.edx) } else { (0, 0) };
        let mut flags: Vec<&str> = Vec::new();
        for (reg, bit, name, needs_avx) in [
            (l1.edx, 0, "fpu", false), (l1.edx, 4, "tsc", false), (l1.edx, 5, "msr", false), (l1.edx, 8, "cx8", false), (l1.edx, 15, "cmov", false),
            (l1.edx, 19, "clflush", false), (l1.edx, 23, "mmx", false), (l1.edx, 24, "fxsr", false), (l1.edx, 25, "sse", false), (l1.edx, 26, "sse2", false),
            (ext.1, 11, "syscall", false), (ext.1, 20, "nx", false), (ext.1, 27, "rdtscp", false), (ext.1, 29, "lm", false),
            (l1.ecx, 0, "pni", false), (l1.ecx, 1, "pclmulqdq", false), (l1.ecx, 9, "ssse3", false), (l1.ecx, 12, "fma", true), (l1.ecx, 13, "cx16", false),
            (l1.ecx, 19, "sse4_1", false), (l1.ecx, 20, "sse4_2", false), (l1.ecx, 22, "movbe", false), (l1.ecx, 23, "popcnt", false), (l1.ecx, 25, "aes", false),
            (l1.ecx, 27, "xsave", true), (l1.ecx, 28, "avx", true), (l1.ecx, 29, "f16c", true), (l1.ecx, 30, "rdrand", false), (l1.ecx, 31, "hypervisor", false),
            (ext.0, 0, "lahf_lm", false), (ext.0, 5, "abm", false),
            (l7.0, 3, "bmi1", false), (l7.0, 5, "avx2", true), (l7.0, 8, "bmi2", false), (l7.0, 9, "erms", false), (l7.0, 18, "rdseed", false),
            (l7.0, 19, "adx", false), (l7.0, 29, "sha_ni", false),
        ] {
            if reg & 1 << bit != 0 && (!needs_avx || avx_state) {
                flags.push(name);
            }
        }
        alloc::format!(
            "vendor_id\t: {}\ncpu family\t: {family}\nmodel\t\t: {model}\nmodel name\t: {}\nstepping\t: {stepping}\ncache size\t: 1024 KB\nphysical id\t: 0\nsiblings\t: {{n}}\ncpu cores\t: {{n}}\nfpu\t\t: yes\ncpuid level\t: {}\nwp\t\t: yes\nflags\t\t: {}\nclflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 48 bits physical, 48 bits virtual\n",
            core::str::from_utf8(&vendor).unwrap_or("unknown"),
            if brand.trim().is_empty() { "x86-64 processor" } else { brand.trim() },
            l0.eax,
            flags.join(" "),
        )
    });
    // The APIC id is the processor's own (CPUID's topology leaves are read against it);
    // every virtual CPU is a core of its own here.
    let apic = prism_rt::sys::cpu_apic_id(cpu).unwrap_or(cpu);
    alloc::format!("processor\t: {cpu}\n{fixed}core id\t\t: {cpu}\napicid\t\t: {apic}\ninitial apicid\t: {apic}\n\n")
}
