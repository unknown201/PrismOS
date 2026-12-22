//! The package groups (minimal-base proposal, Section 2): the one table of what the base
//! holds, what each optional package adds to the boot media and what it needs. xtask packs
//! the ramdisk from it; pkgd installs from it.
//!
//! Every ramdisk program, user manifest and `linux/*` program belongs to exactly one entry
//! (xtask's tests check that the tree and this table agree), so a new program must be placed
//! here before it ships.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug)]
pub struct Package {
    pub name: &'static str,
    /// Packages this one needs (installed with it).
    pub deps: &'static [&'static str],
    /// Native programs (ramdisk binaries, with their `user/manifests/<name>.manifest.toml`).
    pub programs: &'static [&'static str],
    /// Native C programs (`user/<name>/*.c`): in the ramdisk when the build PC has clang
    /// (xtask's `native_c`), so never required.
    pub c_programs: &'static [&'static str],
    /// Manifests in `user/manifests` that are not a program of their own.
    pub manifests: &'static [&'static str],
    /// `linux/<name>` programs: binary, `<name>-rootfs.tar` and `<name>.manifest.toml`.
    pub linux: &'static [&'static str],
    /// `linux/<name>` programs that only the repository has (`optional = true` in their
    /// manifest, never on boot media): installed with the package when the repository
    /// offers them, not required. Also a native program built outside `cargo xtask build`
    /// (`posix-tools`): a repository package of that name with `<name>.manifest.toml` in it.
    pub repo: &'static [&'static str],
    /// `linux/<name>` folders that are libraries other programs link (no manifest of their
    /// own): placed here, never required.
    pub libs: &'static [&'static str],
    /// `linux/<name>` trial workloads whose root archive is packed on a build PC from
    /// copies of real data (`tools/build_real_apps.py`). Placed here so that the tree and
    /// this table agree, and for nothing else: `cargo xtask publish` leaves them out
    /// whatever lies in `out/` (`is_trial`), and pkgd never asks a repository for them.
    /// They reach a test image by `cargo xtask probe-boot --service <name>` only.
    pub trial: &'static [&'static str],
    /// Ramdisk folders this package owns (`fw/`, `cuda/`).
    pub dirs: &'static [&'static str],
    /// Files assembled outside `cargo xtask build` and added by `probe-boot` (the Frigate
    /// runtime's Python, packed as `frigate-check`).
    pub runtime: &'static [&'static str],
}

const fn pkg(name: &'static str, deps: &'static [&'static str]) -> Package {
    Package { name, deps, programs: &[], c_programs: &[], manifests: &[], linux: &[], repo: &[], trial: &[], libs: &[], dirs: &[], runtime: &[] }
}

/// What every node has: boot, set up or join a cluster, manage the machine. Besides these
/// it always carries `build.txt`, `pkg.conf`, `doc/`, `etc/` (web certificate, install
/// manifest), `ui/` and `install/`.
pub const BASE: Package = Package {
    programs: &[
        // Boot services (init starts them).
        "init", "console", "shell", "netd", "fabricd", "procd", "pkgd", "blkd", "casd", "authd",
        // The admin interface (autostart workloads).
        "webd", "gate",
        // Commands.
        "route", "store", "help", "echo", "uptime", "caps", "net", "nodes", "ping", "hostname", "services", "say", "run", "ps",
        "kill", "stop", "move", "where", "top", "explain", "feature", "pkg", "clear", "svc", "web", "user", "policy", "cluster",
        // Utilities over the store (minimal-base proposal Section 5).
        "ls", "cat", "rm", "mkdir", "mv", "stat", "find", "cp", "touch", "head", "tail", "wc", "grep", "du", "df", "hexdump", "date", "sleep",
    ],
    ..pkg("base", &[])
};

pub const PACKAGES: &[Package] = &[
    Package { programs: &["linuxd"], ..pkg("linux", &[]) },
    Package { programs: &["sharefsd", "share"], ..pkg("shares", &[]) },
    Package { programs: &["gpud", "gpu"], dirs: &["fw/", "cuda/"], ..pkg("gpu", &[]) },
    Package { programs: &["detectd", "detect"], ..pkg("detect", &["gpu"]) },
    Package { programs: &["recorderd"], manifests: &["recorder-check"], ..pkg("recorder", &["shares"]) },
    Package { programs: &["llm"], ..pkg("llm", &["gpu"]) },
    Package { linux: &["nginx"], ..pkg("nginx", &["linux"]) },
    Package { linux: &["busybox"], ..pkg("busybox", &["linux"]) },
    // Unmodified Alpine build (tools/build_redis_probe.py). Too large for the ramdisk slot
    // beside the probes: `cargo xtask probe-boot --service redis --service redis-bench` packs it for local tests.
    Package { repo: &["redis", "redis-bench"], ..pkg("redis", &["linux"]) },
    // nginx and Python from Alpine (tools/build_alpine_service.py site), as redis.
    Package { repo: &["site"], ..pkg("site", &["linux"]) },
    // rsync from Alpine (tools/build_alpine_service.py skycopy): a share copied into the store.
    Package { repo: &["skycopy"], ..pkg("skycopy", &["linux", "shares"]) },
    // The app-compatibility trials (docs/app-compat-status.md): servers copied from their
    // Proxmox guests and the Node.js and bun runtime probes (tools/build_app_compat.py).
    Package { repo: &["ose", "bricktag", "cloudreve", "node-probe", "bun-probe", "node-serve", "node-files-linux", "bun-serve", "cloudreve-loop"],
        // The same apps on copies of their real data: never published, never installed.
        trial: &["real-redis", "real-ose", "real-cloudreve", "real-bricktag", "real-lostintime"], ..pkg("app-compat", &["linux"]) },
    Package {
        repo: &["frigate"],
        linux: &[
            "prism-frigate", "frigate-check", "frigate-serve-check", "frigate-live-check", "frigate-gpu-check",
            "frigate-rec-check", "frigate-rec-bench", "frigate-ffrec-bench", "ffmpeg-check", "ffmpeg-trace", "net-check",
            "rtsp-check", "py-check",
        ],
        runtime: &["frigate-check"],
        ..pkg("frigate", &["linux", "shares", "detect", "recorder"])
    },
    // `/bin/sh` and the POSIX tools for programs on the C library: busybox built with the
    // SDK (tools/build_posix_tools.py; docs/proposals/2026-11-29-native-node.md). One
    // program and a manifest a tool (`bin-sh`, `bin-ls`, ...), which procd gives a C
    // program that starts `sh` or `ls`. Not on boot media.
    Package { repo: &["posix-tools"], ..pkg("posix-tools", &[]) },
    // The time zone data native programs read under /usr/share/zoneinfo: one file,
    // `zoneinfo.tar` (tools/build_tzdata.py), built outside `cargo xtask build`.
    Package { repo: &["tzdata"], ..pkg("tzdata", &[]) },
    // nginx built with the SDK as a native program (tools/build_nginx.py: rewrite on PCRE2,
    // gzip, SSL, master and workers; `run nginx-native`, and `bin-nginx` for a program
    // that starts `nginx` itself), built outside `cargo xtask build`. The Linux-layer
    // `nginx` package above stays what it is.
    Package { repo: &["nginx-native"], ..pkg("nginx-native", &[]) },
    // CPython (tools/build_python.py: `python`, `bin-python` and its library, python-app.tar),
    // PostgreSQL (tools/build_postgres.py: postgres, initdb, pg_ctl, psql, pgbench, each also
    // as `bin-NAME`, and postgres-app.tar) and Node (tools/build_node.py), built with the
    // SDK outside `cargo xtask build` as the three above.
    Package { repo: &["python"], ..pkg("python", &[]) },
    Package { repo: &["postgres"], ..pkg("postgres", &["posix-tools"]) },
    Package { repo: &["node"], ..pkg("node", &[]) },
    // vim and git join this when they are built (Section 5).
    pkg("linux-tools", &["linux", "busybox"]),
    Package {
        programs: &["hello", "fault", "panic", "yield", "gate-probe", "vlan-probe", "sqlite-bench", "gpu-buffer-probe"],
        manifests: &["vlan-a", "vlan-b", "vlan-c", "vlan-d", "gate-one", "gate-two", "infer", "burn", "rec-share", "share-holder", "share-mount-outside", "zfs-ro-probe", "ro-frames", "net-owner", "watch-evict", "wx-cache", "share-probe-bad", "share-probe-ro", "share-probe-rw", "share-thief", "ramdisk-view", "detect-thief", "gpu-thief", "console-thief", "run-as-thief", "diag-thief", "slot-clash", "spawn-thief", "exhaust-thief"],
        linux: &[
            "python-probe", "hello-linux", "echo-linux", "fork-linux", "loader-linux", "stress-linux", "detect-probe",
            "futex-fault", "gpu-linux-denied", "gpu-linux-probe", "isolation-beat", "isolation-hog", "isolation-hold", "declared-none", "declared-net", "declared-store",
            "isolation-load", "loopback-check-a", "loopback-check-b", "share-bench", "share-bench-lan",
            "share-check", "share-list-lan", "share-local-check", "share-media-check", "share-media-lan",
            "share-media-nocreds", "share-media-outage", "share-media-write", "shm-owner-a", "shm-owner-b",
            "signal-isolation", "signal-target", "rec-decode-check", "detect-thief-linux", "trace-thief", "net-start-check", "share-media-declared", "sqlite-check", "vlan-mix", "vlan-py", "ws-proxy-check",
            "zfs-check", "zfs-write", "zfs-first",
            "madvise-check", "signal-async", "pin-check", "isolation-budget", "isolation-toobig",
        ],
        libs: &["gpu-buffer", "musl-compat"],
        ..pkg("dev-probes", &[])
    },
    // The test programs of the native C library (docs/proposals/2026-11-29-native-node.md).
    // No install manifest names this package and no repository carries it: its files are
    // in no ramdisk (the ramdisk's slot has no room for them). The build makes them and
    // `cargo xtask probe-boot` puts them on the test volumes.
    Package {
        programs: &["posix-check"],
        c_programs: &["c-hello", "c-libc-check", "c-spawn-check", "c-signal-check", "c-posix-check", "c-prefork-check"],
        manifests: &["posix-jit", "posix-jit-wx", "posix-serve", "c-spawn-net", "c-spawn-nospawn", "c-spawn-wx", "c-spawn-wx-child", "c-posix-solo", "c-app-check", "c-links-check", "c-watch-check", "c-sock-check", "c-oom-check", "c-sh-check", "c-held-check", "c-held-person", "c-held-console", "c-sock-peer", "c-fork-check", "c-exec-check", "c-sock-child"],
        linux: &["fsbench-linux"],
        ..pkg(VOLUME_TESTS, &[])
    },
];

/// The package of test content that goes on test volumes only (see the table).
pub const VOLUME_TESTS: &str = "native-tests";

/// A package by name.
pub fn find(name: &str) -> Option<&'static Package> {
    PACKAGES.iter().find(|p| p.name == name)
}

/// The packages named and everything they depend on, in table order. Unknown names are an
/// error. "base" is accepted and adds nothing.
pub fn resolve<S: AsRef<str>>(names: &[S]) -> Result<Vec<&'static Package>, String> {
    let mut want: Vec<&'static str> = Vec::new();
    let mut todo: Vec<String> = names.iter().map(|n| String::from(n.as_ref())).collect();
    while let Some(n) = todo.pop() {
        if n == "base" {
            continue;
        }
        let p = find(&n).ok_or_else(|| format!("unknown package {n:?} (known: {})", names_list()))?;
        if !want.contains(&p.name) {
            want.push(p.name);
            todo.extend(p.deps.iter().map(|d| String::from(*d)));
        }
    }
    Ok(PACKAGES.iter().filter(|p| want.contains(&p.name)).collect())
}

fn names_list() -> String {
    let mut s = String::from("base");
    for p in PACKAGES {
        s.push_str(", ");
        s.push_str(p.name);
    }
    s
}

fn all() -> impl Iterator<Item = &'static Package> {
    core::iter::once(&BASE).chain(PACKAGES.iter())
}

/// The package (or [`BASE`]) a native program belongs to.
pub fn of_program(name: &str) -> Option<&'static Package> {
    all().find(|p| p.programs.contains(&name) || p.c_programs.contains(&name))
}

/// The package a `user/manifests/<name>.manifest.toml` belongs to.
pub fn of_manifest(name: &str) -> Option<&'static Package> {
    of_program(name).or_else(|| all().find(|p| p.manifests.contains(&name)))
}

/// The package a `linux/<name>` program belongs to.
pub fn of_linux(name: &str) -> Option<&'static Package> {
    all().find(|p| p.linux.contains(&name) || p.repo.contains(&name) || p.trial.contains(&name) || p.libs.contains(&name))
}

/// A `linux/<name>` trial workload on copies of real data (`Package::trial`): never a
/// repository package.
/// The repository packages that are native programs built outside `cargo xtask build`.
pub const NATIVE_REPO: [&str; 6] = ["posix-tools", "tzdata", "nginx-native", "python", "postgres", "node"];

/// Whether `name` is a natively built repository package (tools/native_pkg.py): a package
/// of that name whose one repository entry is itself. `cargo xtask publish` packs nothing
/// else from `out/native-pkg`.
pub fn is_native_repo(name: &str) -> bool {
    NATIVE_REPO.contains(&name) && PACKAGES.iter().any(|p| p.name == name && p.repo == [name])
}

pub fn is_trial(name: &str) -> bool {
    all().any(|p| p.trial.contains(&name))
}

/// The optional services init wires (minimal-base proposal 2.1) that a package brings.
pub const SERVICES: [&str; 4] = ["linuxd", "sharefsd", "gpud", "detectd"];

/// What must be present for a package to count as installed: (file name in the ramdisk or
/// store, the repository package that provides it). Native programs by binary; Linux
/// programs and extra manifests by manifest (a Linux manifest may name another program's
/// binary). Folders, runtime files and repository-only programs are not required.
pub fn required(p: &Package) -> Vec<(String, &'static str)> {
    let mut v = Vec::new();
    for x in p.programs {
        v.push((String::from(*x), *x));
    }
    for x in p.linux.iter().chain(p.manifests) {
        v.push((format!("{x}.manifest.toml"), *x));
    }
    v
}

/// The package a file in `out/linux` belongs to: `<prog>` or `<prog>-rootfs.tar`.
pub fn of_linux_file(file: &str) -> Option<&'static Package> {
    of_linux(file).or_else(|| file.strip_suffix("-rootfs.tar").and_then(of_linux))
}

/// The package a ramdisk folder entry (`fw/x`, `cuda/x`) belongs to.
pub fn of_dir(path: &str) -> Option<&'static Package> {
    all().find(|p| p.dirs.iter().any(|d| path.starts_with(d)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deps_close_over() {
        let names: Vec<&str> = resolve(&["frigate"]).unwrap().iter().map(|p| p.name).collect();
        assert_eq!(names, ["linux", "shares", "gpu", "detect", "recorder", "frigate"]);
        assert!(resolve::<&str>(&[]).unwrap().is_empty());
        assert!(resolve(&["base"]).unwrap().is_empty());
        assert!(resolve(&["nope"]).unwrap_err().contains("nope"));
        let tools: Vec<&str> = resolve(&["linux-tools"]).unwrap().iter().map(|p| p.name).collect();
        assert_eq!(tools, ["linux", "busybox", "linux-tools"]);
    }

    #[test]
    fn every_dep_exists_and_names_are_unique() {
        for p in PACKAGES {
            for d in p.deps {
                assert!(find(d).is_some(), "{} needs unknown {d}", p.name);
            }
            assert_eq!(PACKAGES.iter().filter(|q| q.name == p.name).count(), 1);
        }
    }

    #[test]
    fn native_repository_packages_are_in_the_table() {
        for name in NATIVE_REPO {
            assert!(is_native_repo(name), "{name}");
        }
        assert!(!is_native_repo("site") && !is_native_repo("real-redis") && !is_native_repo("hello"));
    }

    #[test]
    fn each_item_has_one_owner() {
        for p in all() {
            for x in p.programs {
                assert_eq!(all().filter(|q| q.programs.contains(x)).count(), 1, "program {x}");
            }
            for x in p.linux {
                assert_eq!(all().filter(|q| q.linux.contains(x)).count(), 1, "linux {x}");
            }
            for x in p.manifests {
                assert!(of_program(x).is_none(), "manifest {x} is also a program");
                assert_eq!(all().filter(|q| q.manifests.contains(x)).count(), 1, "manifest {x}");
            }
        }
    }

    #[test]
    fn base_is_minimal() {
        for x in ["linuxd", "gpud", "detectd", "sharefsd", "recorderd", "llm", "gpu", "detect", "hello"] {
            assert_ne!(of_program(x).unwrap().name, "base", "{x}");
        }
        assert_eq!(of_linux_file("busybox-rootfs.tar").unwrap().name, "busybox");
        assert_eq!(of_linux_file("python-probe-rootfs.tar").unwrap().name, "dev-probes");
        assert_eq!(of_dir("fw/gsp.bin").unwrap().name, "gpu");
        assert!(of_dir("ui/app.wasm").is_none());
    }
}
