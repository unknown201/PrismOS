//! PrismOS build driver.
//!
//!   cargo xtask build [--release] [--install <file>]   build kernel + user programs + ramdisk + disk image
//!                     (the ramdisk holds the base plus the install manifest's packages; default
//!                     system/full.install.toml, everything)
//!   cargo xtask run   [--release] [--display] [--kvm] [--setup]   build, then boot in QEMU
//!                     (with a development cluster key; --setup: without, so a blank disk
//!                     comes up in setup mode)
//!   cargo xtask test  [--release]      build, boot in QEMU, drive the shell over TCP serial
//!   cargo xtask media [--release]      build, then the live media: out/media/prismos.iso,
//!                     prismos-live.img (USB), pxe/ (TFTP)
//!   cargo xtask live  [--boot iso|usb|pxe] [--keep] [--display]   build the media and boot
//!                     one in QEMU with a blank disk (out/live-disk.img; --keep: the last one);
//!                     pxe needs an iPXE binary (IPXE_EFI, or out/ipxe/*.efi)
//!   cargo xtask deploy [--release] [--node piper|host|all] [--format]   build, flash the VM(s),
//!                     restart (--format: wipe the store partitions, a new CasFS pool)
//!   cargo xtask clippy                 clippy for every target
//!   cargo xtask publish [--release]    build packages, write the index, push to the repository container
//!   cargo xtask linux                  build linux/* in the package container into out/linux
//!   cargo xtask firmware               fetch the Turing GSP firmware into out/firmware
//!   cargo xtask cuda                   compile gpu/kernels/*.cu to sm_75 cubins in the package container into out/cuda
//!   cargo xtask check-production <archive>...  fail if a root file system archive holds a
//!                                      development seed (opt/prism/seed) or a check fixture
//!   cargo xtask digest <file>...       print each file's BLAKE3 (what `store fetch --blake3`
//!                                      and a manifest's `rootfs_digest` take)
//!
//! Output lands in `out/`: prism-core (ELF), initrd.tar, prismos.img.

mod image;
mod media;
mod native_c;
mod optional;
mod pin;
use pin::pin_rootfs;
mod publish;
mod ramdisk;
mod test;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

const TARGET: &str = "x86_64-unknown-none";
const USER_PROGRAMS: &[&str] = &["init", "console", "shell", "netd", "fabricd", "procd", "hello", "pkgd", "recorderd", "blkd", "linuxd", "sharefsd", "casd", "authd", "gpud", "detectd", "webd", "gate", "gate-probe", "vlan-probe", "sqlite-bench", "posix-check", "route", "store", "gpu", "gpu-buffer-probe", "help", "echo", "uptime", "caps", "net", "nodes", "ping", "hostname", "services", "say", "run", "ps", "kill", "stop", "move", "where", "top", "explain", "feature", "pkg", "clear", "yield", "fault", "panic", "svc", "llm", "detect", "web", "user", "policy", "cluster", "ls", "cat", "rm", "mkdir", "mv", "stat", "find", "cp", "touch", "head", "tail", "wc", "grep", "du", "df", "hexdump", "date", "sleep", "share"];
/// Shell commands, built from the `prism-commands` package (one binary each).
const COMMANDS: &[&str] = &["route", "store", "gpu", "gpu-buffer-probe", "help", "echo", "uptime", "caps", "net", "nodes", "ping", "hostname", "services", "say", "run", "ps", "kill", "stop", "move", "where", "top", "explain", "feature", "pkg", "clear", "yield", "fault", "panic", "svc", "llm", "detect", "web", "user", "policy", "cluster", "ls", "cat", "rm", "mkdir", "mv", "stat", "find", "cp", "touch", "head", "tail", "wc", "grep", "du", "df", "hexdump", "date", "sleep", "share"];
/// Programs published as packages by `cargo xtask publish` (binary + its manifest if any).
const PACKAGED_PROGRAMS: &[&str] = &["gate", "route", "gate-probe", "hello", "store", "gpu", "help", "echo", "uptime", "caps", "net", "nodes", "ping", "hostname", "services", "say", "run", "ps", "kill", "stop", "move", "where", "top", "explain", "feature", "pkg", "clear", "yield", "fault", "panic", "svc", "llm", "detect", "web", "user", "policy", "cluster", "ls", "cat", "rm", "mkdir", "mv", "stat", "find", "cp", "touch", "head", "tail", "wc", "grep", "du", "df", "hexdump", "date", "sleep", "share"];
/// Manifest-only packages (a `<name>.manifest.toml` in user/manifests).
const PACKAGED_MANIFESTS: &[&str] = &["infer", "burn"];
/// Core services published as `service` packages (restarted in place by init).
const PACKAGED_SERVICES: &[&str] = &["console", "netd", "fabricd", "procd", "pkgd", "blkd", "linuxd", "sharefsd", "casd", "authd", "gpud", "detectd", "webd"];

/// Proxmox nodes hosting PrismOS VMs (spec ADR-009, Section 3.5).
struct Node {
    name: &'static str,
    ssh: &'static str,
    vmid: &'static str,
}
const NODES: &[Node] = &[
    Node { name: "piper", ssh: "root@10.20.25.4", vmid: "124" },
    Node { name: "host", ssh: "root@10.20.25.5", vmid: "126" },
];
const SSH_KEY: &str = "/d/ssh/id-ai_house";

struct Opts {
    release: bool,
    display: bool,
    kvm: bool,
    /// `deploy --format`: wipe the store partitions so casd formats a new pool.
    format: bool,
    node: Option<String>,
    /// `--break <service>`: publish that service built to fail at start (rollback test).
    break_service: Option<String>,
    /// `run --setup`: no development key, so a node without one shows setup mode.
    setup: bool,
    /// `live --boot iso|usb|pxe` and `--keep` (the blank disk of the last run).
    boot: Option<String>,
    keep: bool,
    /// `--install <file>`: the install manifest the ramdisk is packed from (default
    /// system/full.install.toml).
    install: Option<PathBuf>,
    extra: Vec<String>,
}

/// Test programs: built into the base image for the QEMU tests, never part of a production
/// volume (audit F5).
const TEST_PROGRAMS: &[&str] = &["gate-probe", "vlan-probe", "sqlite-bench", "posix-check", "gpu-buffer-probe"];
/// Test workloads among the system's manifests (user/manifests).
const TEST_MANIFESTS: &[&str] = &["recorder-check", "rec-share", "share-holder", "share-thief", "share-probe-ro", "share-probe-rw", "share-probe-bad", "share-mount-outside", "zfs-ro-probe", "ro-frames", "watch-evict", "wx-cache", "ramdisk-view", "detect-thief", "gpu-thief", "console-thief", "run-as-thief", "diag-thief", "slot-clash", "spawn-thief", "exhaust-thief", "posix-jit", "posix-serve", "c-spawn-net", "c-spawn-nospawn", "c-posix-solo", "c-sock-check", "c-sock-child"];

/// The base image's entries a production volume leaves out: the test programs and their
/// manifests, the test workloads' manifests, and every Linux program and manifest from
/// linux/ and out/linux (examples, checks and fixtures; production's Linux program,
/// prism-frigate, is added by the volume itself).
fn test_only(root: &Path, out: &Path) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for p in TEST_PROGRAMS.iter().chain(native_c::C_PROGRAMS) {
        names.push(p.to_string());
        names.push(format!("{p}.manifest.toml"));
    }
    for m in TEST_MANIFESTS {
        names.push(format!("{m}.manifest.toml"));
    }
    if let Ok(dir) = fs::read_dir(out.join("linux")) {
        names.extend(dir.flatten().filter(|e| e.path().is_file()).map(|e| e.file_name().to_string_lossy().into_owned()));
    }
    if let Ok(dir) = fs::read_dir(root.join("linux")) {
        names.extend(dir.flatten().filter(|e| e.path().is_dir()).map(|e| format!("{}.manifest.toml", e.file_name().to_string_lossy())));
    }
    names
}

/// The first entry of a tar archive a production volume must not hold: a development seed
/// (`opt/prism/seed/`, Frigate's config with the camera credentials) or a check fixture. Reads
/// only the headers.
fn forbidden_in_production(path: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    const FIXTURES: &[&str] = &["app-probe.py", "db-check.py", "net-check.py", "rtsp-check.py", "gpu-detect.py", "gpu-decode.py", "file-locks.py", "filemap.py", "opt/probe/qualify_gpu.py"];
    let mut f = fs::File::open(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut header = [0u8; 512];
    let mut long_name: Option<String> = None;
    loop {
        if f.read_exact(&mut header).is_err() || header.iter().all(|&b| b == 0) {
            return None;
        }
        let field = |a: usize, b: usize| String::from_utf8_lossy(&header[a..b]).trim_end_matches('\0').to_string();
        let size = u64::from_str_radix(field(124, 136).trim().trim_end_matches('\0'), 8).unwrap_or(0);
        let kind = header[156];
        let mut name = long_name.take().unwrap_or_else(|| {
            let prefix = field(345, 500);
            let n = field(0, 100);
            if prefix.is_empty() { n } else { format!("{prefix}/{n}") }
        });
        if kind == b'L' {
            // GNU long name: the next entry's name is this entry's data.
            let mut data = vec![0u8; size as usize];
            f.read_exact(&mut data).ok()?;
            long_name = Some(String::from_utf8_lossy(&data).trim_end_matches('\0').to_string());
            let pad = (512 - size % 512) % 512;
            f.seek(SeekFrom::Current(pad as i64)).ok()?;
            continue;
        }
        name = name.trim_start_matches("./").to_string();
        if name.starts_with("opt/prism/seed/") || name == "opt/prism/seed" || FIXTURES.contains(&name.as_str()) {
            return Some(name);
        }
        f.seek(SeekFrom::Current(size.div_ceil(512) as i64 * 512)).ok()?;
    }
}

/// The BLAKE3 of a built archive: from `<file>.blake3` when it is newer than the file
/// (the build tool writes it), else computed.
fn archive_digest(path: &Path) -> String {
    let side = path.with_extension("tar.blake3");
    let fresh = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).ok();
    if let (Some(a), Some(s)) = (fresh(path), fresh(&side))
        && s >= a
        && let Ok(t) = fs::read_to_string(&side)
        && let Some(d) = t.split_whitespace().next().filter(|d| d.len() == 64)
    {
        return d.to_string();
    }
    blake3_file(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A file's BLAKE3, hex, read in pieces (a root file system is gigabytes).
pub fn blake3_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = fs::File::open(path)?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 4 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().to_hex().to_string())
}

fn main() {
    let mut args = env::args().skip(1);
    let cmd = args.next().unwrap_or_else(|| "build".into());
    if cmd == "check-production" {
        let mut bad = false;
        for path in args {
            match forbidden_in_production(Path::new(&path)) {
                Some(entry) => {
                    // The entry's name only: never what it holds.
                    eprintln!("xtask: {path}: NOT for production: holds {entry}");
                    bad = true;
                }
                None => println!("xtask: {path}: no seed or check fixture"),
            }
        }
        std::process::exit(bad as i32);
    }
    if cmd == "digest" {
        for path in args {
            match blake3_file(Path::new(&path)) {
                Ok(d) => println!("{d}  {path}"),
                Err(e) => {
                    eprintln!("xtask: {path}: {e}");
                    std::process::exit(1);
                }
            }
        }
        return;
    }
    let mut opts = Opts {
        release: false,
        display: false,
        kvm: false,
        format: false,
        node: None,
        break_service: None,
        setup: false,
        boot: None,
        keep: false,
        install: None,
        extra: Vec::new(),
    };
    let mut args = args.peekable();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--release" => opts.release = true,
            "--display" => opts.display = true,
            "--kvm" => opts.kvm = true,
            "--format" => opts.format = true,
            "--node" => opts.node = args.next(),
            "--break" => opts.break_service = args.next(),
            "--setup" => opts.setup = true,
            "--boot" => opts.boot = args.next(),
            "--keep" => opts.keep = true,
            "--install" => opts.install = args.next().map(PathBuf::from),
            other => opts.extra.push(other.to_string()),
        }
    }

    let root = workspace_root();
    let out = root.join("out");
    fs::create_dir_all(&out).expect("create out/");

    // What leaves this PC (a node flashed, packages published, install media) is never
    // built with a test-only switch: PRISM_NETD_FAULT_TEST makes netd fault on purpose.
    if matches!(cmd.as_str(), "deploy" | "publish" | "media") && env::var_os("PRISM_NETD_FAULT_TEST").is_some() {
        eprintln!("xtask: {cmd}: PRISM_NETD_FAULT_TEST is set (a test-only build that faults netd on purpose); unset it first");
        std::process::exit(2);
    }
    match cmd.as_str() {
        "probe-boot" => {
            // Boot volumes beside the system image (not its installer/deploy ESP):
            //   (none)               native-probe: the base image with the native Python probe
            //   --frigate            frigate-probe: the check image, Frigate's check workloads
            //                        and fixtures (check-rootfs.tar), prism-frigate through
            //                        the test harness (linux/prism-frigate/prism-frigate-check.manifest.toml)
            //   --frigate-production frigate-production: prism-frigate with the real launcher
            //                        on the production archive (runtime-rootfs.tar), and no
            //                        test programs, check workloads or fixtures (audit F5)
            // With --install, the manifest says what to add (frigate-check for the frigate
            // package, the native Python probe for dev-probes); without, as before. A
            // production volume never gets the Python probe.
            let production = opts.extra.iter().any(|a| a == "--frigate-production");
            let asked = production || opts.extra.iter().any(|a| a == "--frigate");
            let (frigate, python) = match &opts.install {
                Some(path) => {
                    let (f, p) = ramdisk::probe_extras(&ramdisk::Selection::load(path));
                    (f || asked, p && !production)
                }
                None => (asked, !production),
            };
            // --service <name> (repeatable): an optional Linux service (linux/<name>, built
            // into out/linux by its own tool) on a volume of its own, without the Python probe.
            let services: Vec<&String> = opts.extra.iter().zip(opts.extra.iter().skip(1)).filter(|(flag, _)| *flag == "--service").map(|(_, name)| name).collect();
            let python = python && services.is_empty();
            let dir = out.join(if !services.is_empty() { "service-probe" } else if production { "frigate-production" } else if frigate { "frigate-probe" } else { "native-probe" });
            fs::create_dir_all(&dir).unwrap();
            let base = fs::read(out.join("initrd.tar")).expect("build the base image first");
            let test_only = if production { test_only(&root, &out) } else { Vec::new() };
            let mut tar = prism_tar::write::Builder::new();
            let mut dropped = 0;
            for e in prism_tar::Archive::new(&base).entries() {
                if test_only.iter().any(|t| t == e.name) {
                    dropped += 1;
                    continue;
                }
                // The volume adds its own prism-frigate manifest (production or check).
                if frigate && e.name == "prism-frigate.manifest.toml" {
                    continue;
                }
                if e.name != "python-probe" && e.name != "python-probe-rootfs.tar" {
                    tar.add_file(e.name, e.data);
                }
            }
            if python {
                for name in ["python-probe", "python-probe-rootfs.tar"] {
                    tar.add_file(name, &fs::read(out.join("native-python").join(name)).expect("build the native Python probe first"));
                }
            }
            // PRISM_ROOTFS_IN_STORE=1: the 1.8 GiB root file system stays out of the boot
            // volume (the kernel keeps the whole ramdisk in memory). The node must have it
            // installed in its store already: seeded by an earlier boot volume, or
            // `store fetch <url> /lib/linux/<rootfs> --blake3 <its digest> rootfs:<rootfs> installed`
            // (the digest is in out/frigate-runtime/<archive>.blake3).
            let in_store = std::env::var("PRISM_ROOTFS_IN_STORE").as_deref() == Ok("1");
            if production {
                println!("xtask: production volume: {dropped} test program(s), check workload(s) and fixture(s) of the base image left out");
                let archive = out.join("frigate-runtime/runtime-rootfs.tar");
                // Never a seed (camera credentials) or a fixture in a production volume (audit
                // F4.2, F5): the build tool refuses to write one, this refuses to pack one.
                if let Some(bad) = forbidden_in_production(&archive) {
                    panic!("{}: refused for a production volume: it holds {bad} (rebuild it with tools/build_frigate_runtime.py --assemble, without a seed)", archive.display());
                }
                tar.add_file("prism-frigate", &fs::read(out.join("frigate-runtime/python")).expect("assemble the Frigate runtime first"));
                if !in_store {
                    tar.add_file("prism-frigate-rootfs.tar", &fs::read(&archive).expect("assemble the Frigate runtime first"));
                }
                // Pinned to the runtime this volume was built with (rootfs_digest): a node whose
                // store holds another archive refuses to start it.
                let digest = archive_digest(&archive);
                let mut text = fs::read_to_string(root.join("linux/prism-frigate/prism-frigate.manifest.toml")).unwrap();
                // PRISM_FRIGATE_INSTANCE=0: Frigate under the node-wide linuxd (the manifest's
                // `linux_instance = true` left out of this volume's copy).
                if std::env::var("PRISM_FRIGATE_INSTANCE").as_deref() == Ok("0") {
                    text = text.lines().filter(|l| l.split('=').next().unwrap_or("").trim() != "linux_instance").map(|l| format!("{l}\n")).collect();
                    println!("xtask: PRISM_FRIGATE_INSTANCE=0: prism-frigate runs under the node-wide linuxd");
                }
                tar.add_file("prism-frigate.manifest.toml", pin_rootfs(&text, "prism-frigate-rootfs.tar", &digest).as_bytes());
                println!("xtask: prism-frigate pinned to prism-frigate-rootfs.tar BLAKE3 {digest}");
            } else if frigate {
                let archive = out.join("frigate-runtime/check-rootfs.tar");
                tar.add_file("frigate-check", &fs::read(out.join("frigate-runtime/python")).expect("assemble the Frigate runtime first"));
                if !in_store {
                    tar.add_file("frigate-check-rootfs.tar", &fs::read(&archive).expect("assemble the Frigate runtime first (check-rootfs.tar)"));
                }
                tar.add_file("frigate-check.manifest.toml", &fs::read(root.join("linux/frigate-check/frigate-check.manifest.toml")).unwrap());
                tar.add_file("frigate-serve-check.manifest.toml", &fs::read(root.join("linux/frigate-serve-check/frigate-serve-check.manifest.toml")).unwrap());
                tar.add_file("frigate-live-check.manifest.toml", &fs::read(root.join("linux/frigate-live-check/frigate-live-check.manifest.toml")).unwrap());
                tar.add_file("frigate-gpu-check.manifest.toml", &fs::read(root.join("linux/frigate-gpu-check/frigate-gpu-check.manifest.toml")).unwrap());
                // prism-frigate through the test harness: the fallback (same principal and data).
                let digest = archive_digest(&archive);
                let text = fs::read_to_string(root.join("linux/prism-frigate/prism-frigate-check.manifest.toml")).unwrap();
                tar.add_file("prism-frigate.manifest.toml", pin_rootfs(&text, "frigate-check-rootfs.tar", &digest).as_bytes());
                println!("xtask: prism-frigate (check, through the harness) pinned to frigate-check-rootfs.tar BLAKE3 {digest}");
                for name in ["ffmpeg-check", "ffmpeg-trace", "net-check", "rtsp-check", "py-check", "frigate-rec-check", "frigate-rec-bench", "frigate-ffrec-bench"] {
                    tar.add_file(&format!("{name}.manifest.toml"), &fs::read(root.join(format!("linux/{name}/{name}.manifest.toml"))).unwrap());
                }
            }
            for name in &services {
                // Its own binary, unless its manifest runs another program's (bricktag: busybox).
                let manifest = fs::read_to_string(root.join(format!("linux/{name}/{name}.manifest.toml"))).unwrap_or_default();
                let own_binary = manifest.lines().filter_map(|l| l.split_once('=')).filter(|(k, _)| k.trim() == "binary").all(|(_, v)| v.split('#').next().unwrap_or("").trim().trim_matches('"') == name.as_str());
                match fs::read(out.join("linux").join(name)) {
                    Ok(binary) => tar.add_file(name, &binary),
                    Err(_) if !own_binary => {}
                    Err(e) => panic!("out/linux/{name}: {e} (run the service's build tool first)"),
                }
                // Its own root file system, unless its manifest names another service's.
                if let Ok(rootfs) = fs::read(out.join("linux").join(format!("{name}-rootfs.tar"))) {
                    tar.add_file(&format!("{name}-rootfs.tar"), &rootfs);
                }
                tar.add_file(&format!("{name}.manifest.toml"), &fs::read(root.join(format!("linux/{name}/{name}.manifest.toml"))).unwrap());
            }
            // The native C programs the last build made (test programs: never production).
            if !production {
                for &prog in native_c::C_PROGRAMS.iter().chain(ramdisk::VOLUME_PROGRAMS) {
                    if let Ok(binary) = fs::read(out.join("native").join(format!("{prog}.packed"))) {
                        tar.add_file(prog, &binary);
                    }
                }
                // Their manifests, and the test workloads' that run them.
                for name in ramdisk::VOLUME_MANIFESTS {
                    let file = format!("{name}.manifest.toml");
                    tar.add_file(&file, &fs::read(root.join("user").join("manifests").join(&file)).unwrap_or_else(|e| panic!("{file}: {e}")));
                }
                // The archive of the `/app` test (`run c-app-check`): what a manifest's
                // `app = "c-app-check-app.tar"` names.
                {
                    let mut app = prism_tar::write::Builder::new();
                    app.add_file("hello.txt", b"hello from the app\n");
                    app.add_file("dir/inner.txt", b"inner");
                    app.add_file("dir/deeper/last.bin", &[7u8; 5000]);
                    tar.add_file("c-app-check-app.tar", &app.finish());
                }
                // The shared C library, for dynamically linked programs.
                if let Ok(libc) = fs::read(out.join("sysroot").join("lib").join("libc.so.stripped")) {
                    tar.add_file("libc.so", &libc);
                }
                // And the programs built with the SDK (`cargo xtask sdk-add`), each with
                // its manifest.
                if let Ok(dir) = fs::read_dir(out.join("sdk-programs")) {
                    let mut files: Vec<PathBuf> = dir.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
                    files.sort();
                    for file in files {
                        tar.add_file(&file.file_name().unwrap().to_string_lossy(), &fs::read(&file).unwrap());
                    }
                }
            }
            let ramdisk = dir.join("initrd.tar");
            fs::write(&ramdisk, tar.finish()).unwrap();
            let efi = image::ensure_uefi_bootloader(&out);
            let kernel = out.join("prism-core");
            let needed = fs::metadata(&ramdisk).unwrap().len() + fs::metadata(&kernel).unwrap().len() + (16 << 20);
            let size = needed.next_multiple_of(64 << 20).max(128 << 20);
            image::create_fat(&[("efi/boot/bootx64.efi", &efi), ("kernel-x86_64", &kernel), ("ramdisk", &ramdisk)], &dir.join("boot.fat"), size);
            println!("xtask: {} boot volume ready ({} MiB)", dir.file_name().unwrap().to_string_lossy(), size >> 20);
        }
        "build" | "image" => {
            build_all(&root, &out, &opts);
        }
        "sdk" => native_c::sdk(&root, &out, &opts),
        "sdk-add" => native_c::sdk_add(&out, &opts),
        "run" => {
            build_all(&root, &out, &opts);
            run_qemu(&root, &out, &opts);
        }
        "media" => {
            build_all(&root, &out, &opts);
            media::build(&out.join("prism-core"), &out.join("initrd.tar"), &image::ensure_uefi_bootloader(&out), &out);
        }
        "live" => {
            build_all(&root, &out, &opts);
            media::build(&out.join("prism-core"), &out.join("initrd.tar"), &image::ensure_uefi_bootloader(&out), &out);
            run_live(&out, &opts);
        }
        "deploy" => {
            build_all(&root, &out, &opts);
            let targets: Vec<&Node> = NODES
                .iter()
                .filter(|n| opts.node.as_deref().is_none_or(|want| want == "all" || want == n.name))
                .collect();
            if targets.is_empty() {
                eprintln!("xtask: unknown node {:?}; known: piper, host, all", opts.node);
                std::process::exit(2);
            }
            for n in targets {
                deploy(&root, &out, n, opts.format);
            }
        }
        "test" => {
            build_all(&root, &out, &opts);
            let qemu = find_qemu();
            let (code, vars) = find_ovmf(&qemu, &out);
            let ok = test::run(&qemu, &code, &vars, &out.join("prismos.img"), &dev_key(&out));
            println!("xtask: test {}", if ok { "PASSED" } else { "FAILED" });
            if !ok {
                std::process::exit(1);
            }
        }
        "clippy" => {
            clippy(&root);
        }
        "linux" => {
            linux_build(&root, &out, &NODES[0]);
        }
        "firmware" => {
            firmware_fetch(&root, &out, &NODES[0]);
        }
        "cuda" => {
            cuda_build(&root, &out, &NODES[0]);
        }
        "ui" => {
            if !build_ui(&root, &out) {
                std::process::exit(1);
            }
        }
        "cert" => {
            cert_ensure(&root, &out, true);
        }
        "publish" => {
            let build = package_build(&root);
            let bins: Vec<(String, PathBuf)> = PACKAGED_PROGRAMS
                .iter()
                .map(|p| (p.to_string(), build_target_pkg(&root, p, &opts)))
                .collect();
            let services: Vec<(String, PathBuf)> = PACKAGED_SERVICES
                .iter()
                .map(|p| (p.to_string(), build_target_pkg(&root, p, &opts)))
                .collect();
            let kernel = build_target_pkg(&root, "prism-core", &opts);
            build_ui(&root, &out);
            publish::publish(&root, &out, &build, &bins, &services, &kernel, PACKAGED_MANIFESTS, &NODES[0]);
        }
        _ => {
            eprintln!("usage: cargo xtask [build|run|test|media|live|deploy|publish|linux|firmware|cuda|ui|cert|clippy] [--release] [--display] [--kvm] [--setup] [--boot iso|usb|pxe] [--node piper|host|all] [--format]");
            std::process::exit(2);
        }
    }
}

fn workspace_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest.parent().unwrap().parent().unwrap().to_path_buf()
}

fn status_ok(s: ExitStatus, what: &str) {
    if !s.success() {
        eprintln!("xtask: {what} failed ({s})");
        std::process::exit(s.code().unwrap_or(1));
    }
}

fn cargo() -> Command {
    let mut c = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.stdin(Stdio::null());
    c
}

fn profile_dir(opts: &Opts) -> &'static str {
    if opts.release { "release" } else { "debug" }
}

/// Build one package for the bare-metal target and return the path of its binary.
/// Short identifier baked into binaries (`PRISM_BUILD`): git short hash plus a dirty flag.
fn build_id(root: &Path) -> String {
    let sha = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .current_dir(root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "nogit".into());
    let dirty = Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=no"])
        .current_dir(root)
        .output()
        .map(|o| !o.stdout.is_empty())
        .unwrap_or(false);
    if dirty { format!("{sha}+") } else { sha }
}

/// The build as packages and the boot image name it: `<commit time>.<build id>`, the
/// commit's time in seconds first. A package's version is `0.1.0-<that>`, and the boot
/// image's `build.txt` holds it: pkgd tells an older kernel or boot-image program from
/// a newer one by the time (a build id alone, a commit's hash, has no order). The time
/// is the commit's, not the clock's: the same tree gives the same version.
fn package_build(root: &Path) -> String {
    let time = Command::new("git")
        .args(["show", "-s", "--format=%ct", "HEAD"])
        .current_dir(root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| "0".into());
    format!("{time}.{}", build_id(root))
}

/// The cargo package a program is built from: a command's, a second binary's, or its own.
fn package_of(pkg: &str) -> &str {
    if COMMANDS.contains(&pkg) {
        "prism-commands"
    } else if pkg == "gate-probe" {
        "gate"
    } else if pkg == "vlan-probe" {
        "hello"
    } else {
        pkg
    }
}

fn build_target_pkg(root: &Path, pkg: &str, opts: &Opts) -> PathBuf {
    let mut c = cargo();
    let package = package_of(pkg);
    c.current_dir(root)
        .env("PRISM_BUILD", build_id(root))
        .args(["build", "--package", package, "--bin", pkg, "--target", TARGET]);
    if opts.break_service.as_deref() == Some(pkg) {
        c.env("PRISM_BREAK", pkg);
        println!("xtask: building {pkg} BROKEN on purpose (PRISM_BREAK)");
    } else {
        c.env_remove("PRISM_BREAK");
    }
    if opts.release {
        c.arg("--release");
    }
    println!("xtask: building {pkg} for {TARGET}");
    status_ok(c.status().expect("run cargo"), &format!("build {pkg}"));
    root.join("target")
        .join(TARGET)
        .join(profile_dir(opts))
        .join(pkg)
}

/// The web interface's TLS certificate: a CA in vm/ca (made once, import vm/ca/ca.crt into
/// the browser) signs a P-256 certificate for the names in vm/cert-sans.txt into out/cert
/// (DER, as webd reads it). Needs `openssl` on the path; `force` remakes the leaf.
fn cert_ensure(root: &Path, out: &Path, force: bool) {
    let dir = out.join("cert");
    if !force && dir.join("web.crt").is_file() && dir.join("web.key").is_file() {
        return;
    }
    let openssl = |args: &[&str], cwd: &Path| -> bool {
        Command::new("openssl").args(args).current_dir(cwd).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
    };
    if !openssl(&["version"], root) {
        println!("xtask: openssl not found; the web interface stays plain HTTP (install openssl and run `cargo xtask cert`)");
        return;
    }
    let ca = root.join("vm").join("ca");
    fs::create_dir_all(&ca).unwrap();
    fs::create_dir_all(&dir).unwrap();
    if !ca.join("ca.key").is_file() {
        let ok = openssl(&["ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", "ca.key"], &ca)
            && openssl(&["req", "-x509", "-new", "-key", "ca.key", "-sha256", "-days", "3650", "-subj", "/CN=PrismOS CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", "ca.crt"], &ca);
        if !ok {
            eprintln!("xtask: making the CA failed");
            return;
        }
        println!("xtask: new certificate authority in vm/ca (import vm/ca/ca.crt into the browser)");
    }
    let sans_file = root.join("vm").join("cert-sans.txt");
    if !sans_file.is_file() {
        fs::write(&sans_file, "IP:10.20.25.82,IP:10.20.25.137,IP:127.0.0.1,IP:10.0.2.15,DNS:localhost,DNS:prism-5fb6,DNS:prism-f0b3\n").unwrap();
    }
    let sans = fs::read_to_string(&sans_file).unwrap().trim().to_string();
    fs::write(dir.join("ext.cnf"), format!("subjectAltName={sans}\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\nbasicConstraints=CA:FALSE\n")).unwrap();
    let ok = openssl(&["ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", "web.key.pem"], &dir)
        && openssl(&["req", "-new", "-key", "web.key.pem", "-subj", "/CN=PrismOS node", "-out", "web.csr"], &dir)
        && openssl(&["x509", "-req", "-in", "web.csr", "-CA", ca.join("ca.crt").to_str().unwrap(), "-CAkey", ca.join("ca.key").to_str().unwrap(), "-CAcreateserial", "-days", "825", "-sha256", "-extfile", "ext.cnf", "-out", "web.crt.pem"], &dir)
        && openssl(&["x509", "-in", "web.crt.pem", "-outform", "DER", "-out", "web.crt"], &dir)
        && openssl(&["pkcs8", "-topk8", "-nocrypt", "-in", "web.key.pem", "-outform", "DER", "-out", "web.key"], &dir);
    if ok {
        let _ = fs::copy(ca.join("ca.crt"), dir.join("ca.crt"));
        println!("xtask: certificate for {sans} in out/cert");
    } else {
        eprintln!("xtask: making the certificate failed");
        let _ = fs::remove_file(dir.join("web.crt"));
        let _ = fs::remove_file(dir.join("web.key"));
    }
}

/// Build the web interface (`ui/`, a wasm32 cdylib) into out/ui: app.wasm plus the static
/// files of ui/web. False (with a note) when the wasm target is missing.
fn build_ui(root: &Path, out: &Path) -> bool {
    let mut c = cargo();
    c.current_dir(root).args([
        "build",
        "--release",
        "--manifest-path",
        "ui/Cargo.toml",
        "--target",
        "wasm32-unknown-unknown",
        "--target-dir",
        "target/ui",
    ]);
    println!("xtask: building the web interface for wasm32-unknown-unknown");
    if !c.status().map(|s| s.success()).unwrap_or(false) {
        eprintln!("xtask: ui: wasm build failed (rustup target add wasm32-unknown-unknown?); the web interface is left out");
        return false;
    }
    let dir = out.join("ui");
    fs::create_dir_all(&dir).expect("create out/ui");
    fs::copy(root.join("target/ui/wasm32-unknown-unknown/release/prism_ui.wasm"), dir.join("app.wasm")).expect("copy app.wasm");
    for entry in fs::read_dir(root.join("ui").join("web")).expect("ui/web").flatten() {
        if entry.path().is_file() {
            fs::copy(entry.path(), dir.join(entry.file_name())).expect("copy ui file");
        }
    }
    true
}

/// The test volume `linux-probe` (out/linux-probe/boot.fat): the ramdisk just built plus
/// the Python probe of the Linux layer (`ramdisk::VOLUME_FILES`), which no ramdisk holds.
/// The tests that run `python-probe` boot from it (tools/dev_volume.py). Nothing is
/// written when the probe is not built or the ramdisk does not have its manifest.
fn linux_probe_volume(out: &Path) {
    let dir = out.join("linux-probe");
    let base = fs::read(out.join("initrd.tar")).expect("read initrd");
    let files: Vec<(&str, Vec<u8>)> = ramdisk::VOLUME_FILES.iter().filter_map(|name| fs::read(out.join("linux").join(name)).ok().map(|d| (*name, d))).collect();
    if files.len() != ramdisk::VOLUME_FILES.len() || !prism_tar::Archive::new(&base).entries().any(|e| e.name == "python-probe.manifest.toml") {
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    fs::create_dir_all(&dir).unwrap();
    let mut tar = prism_tar::write::Builder::new();
    for e in prism_tar::Archive::new(&base).entries() {
        tar.add_file(e.name, e.data);
    }
    for (name, data) in &files {
        tar.add_file(name, data);
    }
    let ramdisk = dir.join("initrd.tar");
    fs::write(&ramdisk, tar.finish()).unwrap();
    let (efi, kernel) = (image::ensure_uefi_bootloader(out), out.join("prism-core"));
    let needed = fs::metadata(&ramdisk).unwrap().len() + fs::metadata(&kernel).unwrap().len() + (16 << 20);
    let size = needed.next_multiple_of(64 << 20).max(128 << 20);
    image::create_fat(&[("efi/boot/bootx64.efi", &efi), ("kernel-x86_64", &kernel), ("ramdisk", &ramdisk)], &dir.join("boot.fat"), size);
    println!("xtask: linux-probe boot volume ready ({} MiB): the image and the Python probe", size >> 20);
}

fn build_all(root: &Path, out: &Path, opts: &Opts) {
    let kernel = build_target_pkg(root, "prism-core", opts);
    fs::copy(&kernel, out.join("prism-core")).expect("copy kernel");

    // What goes in: the base plus the install manifest's packages (minimal-base proposal).
    let install = opts.install.clone().unwrap_or_else(|| root.join(ramdisk::DEFAULT_INSTALL));
    let sel = ramdisk::Selection::load(&install);
    println!("xtask: ramdisk from install manifest {} ({}: base{})", install.display(), sel.name, sel.packages.iter().map(|p| format!(" + {}", p.name)).collect::<String>());
    // Folder inputs the plan reads: the certificate, the web interface, Linux root file systems.
    cert_ensure(root, out, false);
    let ui = build_ui(root, out);
    if out.join("linux").is_dir() {
        pack_rootfs(root, out);
    }
    let mut tar = prism_tar::write::Builder::new();
    for (name, src) in ramdisk::plan(root, out, USER_PROGRAMS, &package_build(root), &sel) {
        if !ui && name.starts_with("ui/") {
            continue;
        }
        let data = match src {
            ramdisk::Src::Program(prog) => {
                let bin = build_target_pkg(root, prog, opts);
                publish::stripped(&bin).unwrap_or_else(|| fs::read(&bin).expect("read user binary"))
            }
            ramdisk::Src::File(path) => fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())),
            ramdisk::Src::Bytes(b) => b,
        };
        tar.add_file(&name, &data);
    }
    // C programs (native_c): built beside the ramdisk, into out/native/<name>.packed, for
    // `probe-boot` to put on a test volume. One that cannot be built (no clang, no libc)
    // leaves no stale file behind.
    for &prog in native_c::C_PROGRAMS {
        let packed = out.join("native").join(format!("{prog}.packed"));
        let _ = fs::remove_file(&packed);
        // (Built whatever the install manifest selects: they are for the test volumes.)
        let package = prism_install::packages::of_program(prog).expect("a C program's package");
        if (package.name == prism_install::packages::VOLUME_TESTS || sel.has(package))
            && let Some(bin) = native_c::build(root, out, prog, opts)
        {
            fs::write(&packed, publish::stripped(&bin).unwrap_or_else(|| fs::read(&bin).expect("read C program"))).expect("write C program");
        }
    }
    // And the test programs in Rust that are kept out of the ramdisk the same way.
    for &prog in ramdisk::VOLUME_PROGRAMS {
        let packed = out.join("native").join(format!("{prog}.packed"));
        let _ = fs::remove_file(&packed);
        {
            let bin = build_target_pkg(root, prog, opts);
            fs::create_dir_all(packed.parent().unwrap()).unwrap();
            fs::write(&packed, publish::stripped(&bin).unwrap_or_else(|| fs::read(&bin).expect("read test program"))).expect("write test program");
        }
    }
    // The installer (setup proposal S6): the ESP template a live boot writes to a disk.
    let efi = image::ensure_uefi_bootloader(out);
    let (head, layout) = media::installer_template(&kernel, &efi, out);
    tar.add_file("install/esp-head", &head);
    tar.add_file("install/esp-layout", layout.as_bytes());
    let initrd = out.join("initrd.tar");
    fs::write(&initrd, tar.finish()).expect("write initrd");
    assert!(fs::metadata(&initrd).unwrap().len() <= media::RAMDISK_SLOT, "the ramdisk outgrew the installer's slot");
    linux_probe_volume(out);

    let img = out.join("prismos.img");
    println!("xtask: building UEFI disk image {}", img.display());
    image::create_uefi_image(&kernel, &initrd, &efi, &img);
    let size = fs::metadata(&img).map(|m| m.len()).unwrap_or(0);
    println!("xtask: image ready ({} MiB)", size / (1024 * 1024));
}

fn find_qemu() -> PathBuf {
    if let Ok(p) = env::var("QEMU") {
        return PathBuf::from(p);
    }
    let candidates = [
        "qemu-system-x86_64",
        r"C:\Program Files\qemu\qemu-system-x86_64.exe",
        "/usr/bin/qemu-system-x86_64",
    ];
    for c in candidates {
        let p = PathBuf::from(c);
        if p.is_absolute() {
            if p.exists() {
                return p;
            }
        } else if Command::new(&p).arg("--version").stdout(Stdio::null()).status().is_ok() {
            return p;
        }
    }
    panic!("qemu-system-x86_64 not found; set QEMU=/path/to/qemu-system-x86_64");
}

/// Locate OVMF code and vars. Prefers the firmware shipped with QEMU.
fn find_ovmf(qemu: &Path, out: &Path) -> (PathBuf, PathBuf) {
    let share = qemu.parent().map(|d| d.join("share"));
    let mut candidates: Vec<(PathBuf, PathBuf)> = Vec::new();
    if let Some(share) = share {
        candidates.push((
            share.join("edk2-x86_64-code.fd"),
            share.join("edk2-i386-vars.fd"),
        ));
    }
    candidates.push((
        PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd"),
        PathBuf::from("/usr/share/OVMF/OVMF_VARS_4M.fd"),
    ));
    candidates.push((
        PathBuf::from("/usr/share/OVMF/OVMF_CODE.fd"),
        PathBuf::from("/usr/share/OVMF/OVMF_VARS.fd"),
    ));
    for (code, vars) in candidates {
        if code.exists() && vars.exists() {
            // Vars must be writable and should start clean every run so stale boot
            // entries never send us into the firmware shell.
            let vars_copy = out.join("ovmf-vars.fd");
            fs::copy(&vars, &vars_copy).expect("copy OVMF vars");
            return (code, vars_copy);
        }
    }
    panic!("OVMF firmware not found next to QEMU or under /usr/share/OVMF");
}

fn run_qemu(_root: &Path, out: &Path, opts: &Opts) {
    let qemu = find_qemu();
    let (code, vars) = find_ovmf(&qemu, out);
    let img = out.join("prismos.img");

    let mut c = Command::new(&qemu);
    c.args(["-machine", "q35"])
        .args(["-m", "512"])
        .args(["-smp", "2"])
        .args(["-cpu", if opts.kvm { "host" } else { "Nehalem" }])
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,readonly=on,file={}", code.display()))
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,file={}", vars.display()))
        .arg("-drive")
        .arg(format!("format=raw,file={},if=none,id=disk0", img.display()))
        .args(["-device", "virtio-blk-pci,drive=disk0"])
        .args(["-netdev", "user,id=net0,hostfwd=tcp::8080-:80,hostfwd=udp::7700-:7700"])
        .args(["-device", "virtio-net-pci,netdev=net0"])
        .args(["-serial", "stdio"])
        .args(["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"])
        .arg("-no-reboot");
    // The cluster secret a host file gives a VM: a development one, so the image boots
    // straight up (`--setup`: none, setup mode on a blank disk).
    if !opts.setup {
        c.arg("-fw_cfg").arg(format!("name=opt/prism/pool-key,file={}", dev_key(out).display()));
    }
    if opts.kvm {
        c.args(["-accel", if cfg!(windows) { "whpx" } else { "kvm" }]);
    }
    if !opts.display {
        c.args(["-display", "none"]);
    }
    for e in &opts.extra {
        c.arg(e);
    }
    println!("xtask: {}", shell_words(&c));
    let status = c.status().expect("launch qemu");
    // isa-debug-exit: exit code = (value << 1) | 1; value 0x10 means "tests passed".
    match status.code() {
        Some(33) => std::process::exit(0),
        Some(code) if code != 0 => std::process::exit(code),
        _ => {}
    }
}

/// The development cluster key (`out/dev-pool.key`, made once): what a host file holds.
pub fn dev_key(out: &Path) -> PathBuf {
    let p = out.join("dev-pool.key");
    if !p.is_file() {
        use std::hash::{BuildHasher, Hasher};
        let mut h = blake3::Hasher::new();
        let mut r = std::collections::hash_map::RandomState::new().build_hasher();
        r.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
        h.update(&r.finish().to_le_bytes());
        h.update(&std::process::id().to_le_bytes());
        h.update(format!("{:?}", std::time::Instant::now()).as_bytes());
        let hex: String = h.finalize().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        fs::write(&p, format!("{hex}\n")).expect("write out/dev-pool.key");
    }
    p
}

/// Boot a live medium in QEMU with a blank disk (setup mode, *Install to this disk*): how a
/// VM boots it (Proxmox: the ISO as ide2, `--boot order=virtio0;ide2`, see the setup
/// proposal Section 11). The setup page is on the node's port 80, here localhost:8090.
fn run_live(out: &Path, opts: &Opts) {
    let qemu = find_qemu();
    let (code, vars) = find_ovmf(&qemu, out);
    let disk = out.join("live-disk.img");
    if !opts.keep || !disk.is_file() {
        let f = fs::File::create(&disk).expect("create out/live-disk.img");
        f.set_len(8 * 1024 * 1024 * 1024).unwrap();
    }
    let media = out.join("media");
    let boot = opts.boot.as_deref().unwrap_or("iso");
    let mut c = Command::new(&qemu);
    c.args(["-machine", "q35", "-m", "1024", "-smp", "2", "-cpu", if opts.kvm { "host" } else { "Nehalem" }])
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,readonly=on,file={}", code.display()))
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,file={}", vars.display()))
        .arg("-drive")
        .arg(format!("format=raw,file={},if=none,id=disk0", disk.display()))
        // The disk first: blank, the firmware moves on to the medium; installed, it boots.
        .args(["-device", "virtio-blk-pci,drive=disk0,bootindex=1"]);
    let mut netdev = String::from("user,id=net0,hostfwd=tcp::8090-:80");
    match boot {
        "iso" => {
            c.arg("-drive").arg(format!("file={},media=cdrom,if=none,id=cd0", media.join("prismos.iso").display()));
            c.args(["-device", "ide-cd,drive=cd0,bootindex=2"]);
        }
        "usb" => {
            c.args(["-device", "qemu-xhci"]);
            c.arg("-drive").arg(format!("format=raw,file={},if=none,id=stick", media.join("prismos-live.img").display()));
            c.args(["-device", "usb-storage,drive=stick,bootindex=2"]);
        }
        "pxe" => {
            // QEMU's OVMF has no PXE driver: iPXE, from a small FAT stick QEMU makes of a
            // folder, is the network boot program, as on a LAN whose DHCP hands out ipxe.efi.
            let ipxe = env::var("IPXE_EFI").map(PathBuf::from).ok().or_else(|| {
                fs::read_dir(out.join("ipxe")).ok()?.flatten().map(|e| e.path()).find(|p| p.extension().is_some_and(|x| x == "efi"))
            });
            let Some(ipxe) = ipxe else {
                eprintln!("xtask: --boot pxe needs iPXE: set IPXE_EFI to an ipxe.efi (Debian: the ipxe package's /usr/lib/ipxe/ipxe.efi) or put one in out/ipxe/");
                std::process::exit(2);
            };
            let stick = out.join("ipxe-stick").join("EFI").join("BOOT");
            fs::create_dir_all(&stick).unwrap();
            fs::copy(&ipxe, stick.join("BOOTX64.EFI")).expect("copy iPXE");
            c.args(["-device", "qemu-xhci"]);
            c.arg("-drive").arg(format!("if=none,id=stick,driver=vvfat,dir={},rw=off", out.join("ipxe-stick").display()));
            c.args(["-device", "usb-storage,drive=stick,bootindex=2"]);
            netdev.push_str(&format!(",tftp={},bootfile=boot.ipxe", media.join("pxe").display()));
        }
        other => {
            eprintln!("xtask: --boot iso|usb|pxe, not {other}");
            std::process::exit(2);
        }
    }
    c.arg("-netdev").arg(netdev);
    c.args(["-device", "virtio-net-pci,netdev=net0"]);
    c.args(["-serial", "stdio", "-no-reboot"]);
    if opts.kvm {
        c.args(["-accel", if cfg!(windows) { "whpx" } else { "kvm" }]);
    }
    if !opts.display {
        c.args(["-display", "none"]);
    }
    for e in &opts.extra {
        c.arg(e);
    }
    println!("xtask: {}", shell_words(&c));
    let _ = c.status().expect("launch qemu");
}

fn shell_words(c: &Command) -> String {
    let mut s = c.get_program().to_string_lossy().into_owned();
    for a in c.get_args() {
        s.push(' ');
        let a = a.to_string_lossy();
        if a.contains(' ') {
            s.push_str(&format!("\"{a}\""));
        } else {
            s.push_str(&a);
        }
    }
    s
}

fn ssh(node: &Node, args: &[&str]) -> Command {
    let mut c = Command::new("ssh");
    c.args(["-i", SSH_KEY, "-o", "BatchMode=yes", node.ssh]);
    c.args(args);
    c
}

/// Build the Linux programs under `linux/` as static musl binaries in the package container
/// (it has musl-gcc; Windows has not), fetch them into `out/linux/`, and archive each
/// program's `rootfs/` directory next to them. `build`/`publish` pick them up from there.
fn linux_build(root: &Path, out: &Path, node: &Node) {
    let ct = fs::read_to_string(root.join("vm").join("pkg-container.txt")).map(|s| s.trim().to_string()).unwrap_or_else(|_| "127".into());
    fs::create_dir_all(out.join("linux")).unwrap();
    let src_tar = out.join("linux-src.tar");
    let mut tar = Command::new("tar");
    tar.args(["--exclude=out", "-cf"]).arg(&src_tar).arg("-C").arg(root).arg("linux");
    status_ok(tar.status().expect("tar"), "archive linux sources");
    let mut scp = Command::new("scp");
    scp.args(["-i", SSH_KEY, "-o", "BatchMode=yes", "-q"]).arg(&src_tar).arg(format!("{}:/root/linux-src.tar", node.ssh));
    status_ok(scp.status().expect("scp"), "scp linux sources");
    println!("xtask: building Linux programs in {} container {ct}", node.name);
    let script = format!(
        "set -e; pct push {ct} /root/linux-src.tar /root/linux-src.tar; \
         pct exec {ct} -- sh -c 'cd /root && tar --no-same-owner --no-same-permissions -xf linux-src.tar && sh linux/build.sh'; \
         rm -rf /root/linux-out && mkdir /root/linux-out; \
         for f in $(pct exec {ct} -- ls /root/linux/out); do pct pull {ct} /root/linux/out/$f /root/linux-out/$f; done"
    );
    status_ok(ssh(node, &[&script]).status().expect("ssh"), "build in container");
    let mut scp = Command::new("scp");
    scp.args(["-i", SSH_KEY, "-o", "BatchMode=yes", "-q", "-r"]).arg(format!("{}:/root/linux-out/.", node.ssh)).arg(out.join("linux"));
    status_ok(scp.status().expect("scp"), "fetch linux binaries");
    pack_rootfs(root, out);
    for e in fs::read_dir(out.join("linux")).unwrap().flatten() {
        println!("xtask: out/linux/{} ({} bytes)", e.file_name().to_string_lossy(), e.metadata().map(|m| m.len()).unwrap_or(0));
    }
}

/// Archive each Linux program's `rootfs/` (configuration, a site) into
/// `out/linux/<name>-rootfs.tar`. Local and quick, so `build` does it every time: a changed
/// nginx.conf needs no container build.
fn pack_rootfs(root: &Path, out: &Path) {
    let _ = fs::create_dir_all(out.join("linux"));
    for entry in fs::read_dir(root.join("linux")).unwrap().flatten() {
        let rootfs = entry.path().join("rootfs");
        if !rootfs.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let mut b = prism_tar::write::Builder::new();
        let mut files = Vec::new();
        collect_files(&rootfs, &rootfs, &mut files);
        files.sort();
        for rel in &files {
            b.add_file(rel, &fs::read(rootfs.join(rel)).unwrap());
        }
        let path = out.join("linux").join(format!("{name}-rootfs.tar"));
        fs::write(&path, b.finish()).unwrap();
    }
}

/// The GSP firmware set for Turing (the 535.113.01 series nouveau uses, plus the ACR falcon
/// bootloader that carries FWSEC into the GSP falcon) from linux-firmware,
/// cloned sparsely in the package container and fetched into out/firmware for the ramdisk.
/// The files are NVIDIA's, redistributable under linux-firmware's LICENCE.nvidia.
fn firmware_fetch(root: &Path, out: &Path, node: &Node) {
    let ct = fs::read_to_string(root.join("vm").join("pkg-container.txt")).map(|s| s.trim().to_string()).unwrap_or_else(|_| "127".into());
    fs::create_dir_all(out.join("firmware")).unwrap();
    println!("xtask: fetching the Turing GSP firmware in {} container {ct}", node.name);
    let script = format!(
        "set -e; pct exec {ct} -- sh -c 'cd /root && if [ ! -d linux-firmware ]; then git clone -q --depth 1 --filter=blob:none --sparse https://gitlab.com/kernel-firmware/linux-firmware.git; fi;          cd linux-firmware && git sparse-checkout set nvidia/tu102/gsp nvidia/tu102/acr > /dev/null && rm -rf /root/firmware-out && mkdir /root/firmware-out &&          cp -L nvidia/tu102/gsp/booter_load-535.113.01.bin nvidia/tu102/gsp/booter_unload-535.113.01.bin nvidia/tu102/gsp/bootloader-535.113.01.bin nvidia/tu102/gsp/gsp-535.113.01.bin /root/firmware-out/ && cp -L nvidia/tu102/acr/bl.bin /root/firmware-out/acr_bl.bin && ls -l /root/firmware-out';          rm -rf /root/firmware-out && mkdir /root/firmware-out;          for f in $(pct exec {ct} -- ls /root/firmware-out); do pct pull {ct} /root/firmware-out/$f /root/firmware-out/$f; done"
    );
    status_ok(ssh(node, &[&script]).status().expect("ssh"), "fetch firmware in container");
    let mut scp = Command::new("scp");
    scp.args(["-i", SSH_KEY, "-o", "BatchMode=yes", "-q", "-r"]).arg(format!("{}:/root/firmware-out/.", node.ssh)).arg(out.join("firmware"));
    status_ok(scp.status().expect("scp"), "fetch firmware files");
    for e in fs::read_dir(out.join("firmware")).unwrap().flatten() {
        println!("xtask: out/firmware/{} ({} bytes)", e.file_name().to_string_lossy(), e.metadata().map(|m| m.len()).unwrap_or(0));
    }
}

/// Compile the CUDA kernels under `gpu/kernels` to sm_75 cubins with the package container's
/// nvcc (Debian's nvidia-cuda-toolkit), fetched into out/cuda for the ramdisk, with ptxas
/// and cuobjdump reports next to them.
fn cuda_build(root: &Path, out: &Path, node: &Node) {
    let ct = fs::read_to_string(root.join("vm").join("pkg-container.txt")).map(|s| s.trim().to_string()).unwrap_or_else(|_| "127".into());
    fs::create_dir_all(out.join("cuda")).unwrap();
    let src_tar = out.join("gpu-src.tar");
    let mut tar = Command::new("tar");
    tar.args(["--exclude=out", "-cf"]).arg(&src_tar).arg("-C").arg(root).arg("gpu");
    status_ok(tar.status().expect("tar"), "archive gpu sources");
    let mut scp = Command::new("scp");
    scp.args(["-i", SSH_KEY, "-o", "BatchMode=yes", "-q"]).arg(&src_tar).arg(format!("{}:/root/gpu-src.tar", node.ssh));
    status_ok(scp.status().expect("scp"), "scp gpu sources");
    println!("xtask: compiling CUDA kernels in {} container {ct}", node.name);
    let script = format!(
        "set -e; pct push {ct} /root/gpu-src.tar /root/gpu-src.tar; \
         pct exec {ct} -- sh -c 'cd /root && rm -rf gpu && tar --no-same-owner --no-same-permissions -xf gpu-src.tar && sh gpu/build.sh'; \
         rm -rf /root/cuda-out && mkdir /root/cuda-out; \
         for f in $(pct exec {ct} -- ls /root/gpu/out); do pct pull {ct} /root/gpu/out/$f /root/cuda-out/$f; done"
    );
    status_ok(ssh(node, &[&script]).status().expect("ssh"), "compile in container");
    let mut scp = Command::new("scp");
    scp.args(["-i", SSH_KEY, "-o", "BatchMode=yes", "-q", "-r"]).arg(format!("{}:/root/cuda-out/.", node.ssh)).arg(out.join("cuda"));
    status_ok(scp.status().expect("scp"), "fetch cubins");
    for e in fs::read_dir(out.join("cuda")).unwrap().flatten() {
        println!("xtask: out/cuda/{} ({} bytes)", e.file_name().to_string_lossy(), e.metadata().map(|m| m.len()).unwrap_or(0));
    }
}

fn collect_files(base: &Path, dir: &Path, out: &mut Vec<String>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_files(base, &p, out);
        } else {
            out.push(p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/"));
        }
    }
}

/// Ship the head of `out/prismos.img` (MBR, GPT, ESP: `prismos-head.img`) to a node and write
/// it over the start of its VM's boot disk; the store and data partitions beyond it are
/// kept unless `format` (then both are wiped and casd formats a new pool at boot). The VM
/// must already exist (see vm/create-vm.sh).
fn deploy(root: &Path, out: &Path, node: &Node, format: bool) {
    let img = out.join("prismos-head.img");
    let tail = out.join("prismos-tail.img");
    println!("xtask: uploading {} to {}", img.display(), node.name);
    let mut scp = Command::new("scp");
    scp.args(["-i", SSH_KEY, "-o", "BatchMode=yes"])
        .arg(&img)
        .arg(format!("{}:/root/prismos.img", node.ssh));
    status_ok(scp.status().expect("run scp"), "scp image");
    let mut scp = Command::new("scp");
    scp.args(["-i", SSH_KEY, "-o", "BatchMode=yes"])
        .arg(&tail)
        .arg(format!("{}:/root/prismos-tail.img", node.ssh));
    status_ok(scp.status().expect("run scp"), "scp image tail");

    let script = fs::read_to_string(root.join("vm").join("flash.sh")).expect("vm/flash.sh");
    let mut c = ssh(node, &["bash", "-s", node.vmid, if format { "--format" } else { "" }]);
    c.stdin(Stdio::piped());
    let mut child = c.spawn().expect("ssh");
    {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
    }
    status_ok(child.wait().expect("ssh wait"), "flash VM disk");
    println!("xtask: {} VM {} restarted with the new image; attach with: ssh {} qm terminal {}", node.name, node.vmid, node.ssh, node.vmid);
}

fn clippy(root: &Path) {
    let mut c = cargo();
    c.current_dir(root).args([
        "clippy",
        "--target",
        TARGET,
        "--package",
        "prism-core",
        "--package",
        "prism-abi",
        "--package",
        "prism-tar",
        "--package",
        "prism-rt",
        "--package",
        "prism-crt",
        "--package",
        "prism-web",
    ]);
    let mut packages: Vec<&str> = Vec::new();
    for p in USER_PROGRAMS {
        let k = package_of(p);
        if !packages.contains(&k) {
            packages.push(k);
            c.args(["--package", k]);
        }
    }
    c.args(["--", "-D", "warnings"]);
    status_ok(c.status().expect("clippy"), "clippy (target)");
    let mut h = cargo();
    h.current_dir(root)
        .args(["clippy", "--package", "xtask", "--", "-D", "warnings"]);
    status_ok(h.status().expect("clippy"), "clippy (host)");
}
