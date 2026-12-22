//! `cargo xtask publish`: build packages from the workspace, write `index.txt` with BLAKE3
//! digests, and push everything to the `prism-pkg` container on piper (spec Section 5.6).
//!
//! Package: a ustar archive with `package.toml` plus the files. Index line:
//! `name version kind file size blake3hex`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Strip debug info from a target binary with the toolchain's llvm-objcopy; None if the
/// tool is missing (callers fall back to the unstripped file).
pub fn stripped(bin: &Path) -> Option<Vec<u8>> {
    let sysroot = Command::new("rustc").args(["--print", "sysroot"]).output().ok()?;
    let sysroot = PathBuf::from(String::from_utf8_lossy(&sysroot.stdout).trim());
    let host = std::env::var("HOST_TRIPLE").unwrap_or_else(|_| {
        if cfg!(windows) { "x86_64-pc-windows-msvc".into() } else { "x86_64-unknown-linux-gnu".into() }
    });
    let objcopy = sysroot.join("lib").join("rustlib").join(&host).join("bin").join(if cfg!(windows) { "llvm-objcopy.exe" } else { "llvm-objcopy" });
    if !objcopy.exists() {
        return None;
    }
    let out = bin.with_extension("stripped");
    let status = Command::new(objcopy)
        .arg("--strip-debug")
        .arg(bin)
        .arg(&out)
        .stdout(Stdio::null())
        .status()
        .ok()?;
    if !status.success() {
        return None;
    }
    fs::read(&out).ok()
}

pub struct Package {
    name: String,
    version: String,
    kind: &'static str,
    file: String,
    bytes: Vec<u8>,
    digest: String,
    optional: bool,
}

fn make_package(name: &str, version: &str, kind: &'static str, files: &[(String, Vec<u8>)]) -> Package {
    let mut tar = prism_tar::write::Builder::new();
    let toml = format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\nkind = \"{kind}\"\n");
    tar.add_file("package.toml", toml.as_bytes());
    for (fname, data) in files {
        tar.add_file(fname, data);
    }
    let bytes = tar.finish();
    let digest = blake3::hash(&bytes).to_hex().to_string();
    Package {
        name: name.into(),
        version: version.into(),
        kind,
        file: format!("{name}-{version}.tar"),
        bytes,
        digest,
        optional: false,
    }
}

/// Natively built programs (C and C++ built with the SDK outside `cargo xtask build`:
/// the POSIX tools, CPython, PostgreSQL, nginx, Node, the time zone data). Each build tool
/// leaves its package's files in `out/native-pkg/<name>/` with `built.txt`, the build
/// they were made at (tools/native_pkg.py); the package's version says that build, not
/// this publish's. Only names the package table has as repository packages are packed,
/// so a folder left there by anything else is not published; a folder without
/// `<name>.manifest.toml` (what pkgd takes for "installed") is left out too, tzdata apart.
pub fn native_packages(out: &Path) -> Vec<Package> {
    let mut packages = Vec::new();
    let Ok(dir) = fs::read_dir(out.join("native-pkg")) else { return packages };
    let mut folders: Vec<PathBuf> = dir.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    folders.sort();
    for folder in folders {
        let name = folder.file_name().unwrap().to_string_lossy().into_owned();
        if !prism_install::packages::is_native_repo(&name) {
            eprintln!("xtask: out/native-pkg/{name}: no repository package of the table (crates/prism-install/src/packages.rs), not published");
            continue;
        }
        let Some(built) = fs::read_to_string(folder.join("built.txt")).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+')) else {
            eprintln!("xtask: out/native-pkg/{name}: no built.txt (stage it again with its build tool), not published");
            continue;
        };
        let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .filter(|e| e.path().is_file() && e.file_name() != "built.txt")
            .map(|e| (e.file_name().to_string_lossy().into_owned(), fs::read(e.path()).unwrap()))
            .collect();
        files.sort();
        if name != "tzdata" && !files.iter().any(|(f, _)| *f == format!("{name}.manifest.toml")) {
            eprintln!("xtask: out/native-pkg/{name}: no {name}.manifest.toml, not published");
            continue;
        }
        packages.push(make_package(&name, &format!("0.1.0-{built}"), "program", &files));
    }
    packages
}

#[allow(clippy::too_many_arguments)]
pub fn publish(root: &Path, out: &Path, build: &str, bins: &[(String, PathBuf)], services: &[(String, PathBuf)], kernel: &Path, manifests: &[&str], node: &super::Node, upload: bool) {
    let version = format!("0.1.0-{build}");
    let manifests_dir = root.join("user").join("manifests");
    let mut packages: Vec<Package> = Vec::new();

    for (name, path) in bins {
        let data = stripped(path).unwrap_or_else(|| fs::read(path).expect("read binary"));
        let mut files = vec![(name.clone(), data)];
        let m = manifests_dir.join(format!("{name}.manifest.toml"));
        if m.exists() {
            files.push((format!("{name}.manifest.toml"), fs::read(&m).unwrap()));
        }
        packages.push(make_package(name, &version, "program", &files));
    }
    for (name, path) in services {
        let data = stripped(path).unwrap_or_else(|| fs::read(path).expect("read service binary"));
        packages.push(make_package(name, &version, "service", &[(name.clone(), data)]));
    }
    {
        let data = stripped(kernel).unwrap_or_else(|| fs::read(kernel).expect("read kernel"));
        packages.push(make_package("kernel", &version, "kernel", &[("kernel-x86_64".to_string(), data)]));
    }
    // Linux programs: the static binary, its manifest and its root file system archive.
    if let Ok(dir) = fs::read_dir(root.join("linux")) {
        for entry in dir.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let manifest = entry.path().join(format!("{name}.manifest.toml"));
            let bin = out.join("linux").join(&name);
            if !manifest.is_file() {
                continue;
            }
            // A trial workload's root archive holds copies of real data: never published.
            if prism_install::packages::is_trial(&name) {
                eprintln!("xtask: {name}: a trial workload on copied data, never published");
                continue;
            }
            if !bin.is_file() {
                eprintln!("xtask: {name}: no binary in out/linux (run `cargo xtask linux`), skipping");
                continue;
            }
            let mut files = vec![(name.clone(), fs::read(&bin).unwrap()), (format!("{name}.manifest.toml"), fs::read(&manifest).unwrap())];
            let rootfs = out.join("linux").join(format!("{name}-rootfs.tar"));
            let optional = super::optional::manifest(&fs::read_to_string(&manifest).unwrap());
            if optional && !rootfs.is_file() {
                eprintln!("xtask: {name}: optional Linux package requires its rootfs, skipping");
                continue;
            }
            if rootfs.is_file() {
                files.push((format!("{name}-rootfs.tar"), fs::read(&rootfs).unwrap()));
            }
            let mut package = make_package(&name, &version, "linux", &files);
            package.optional = optional;
            packages.push(package);
        }
    }
    // The web interface: the files webd serves, as `ui/<name>`.
    if let Ok(dir) = fs::read_dir(out.join("ui")) {
        let mut files = Vec::new();
        for entry in dir.flatten() {
            if entry.path().is_file() {
                files.push((format!("ui/{}", entry.file_name().to_string_lossy()), fs::read(entry.path()).unwrap()));
            }
        }
        if !files.is_empty() {
            packages.push(make_package("ui", &version, "ui", &files));
        }
    }
    for name in manifests {
        let m = manifests_dir.join(format!("{name}.manifest.toml"));
        if !m.exists() {
            eprintln!("xtask: no manifest for {name}, skipping");
            continue;
        }
        packages.push(make_package(name, &version, "manifest", &[(format!("{name}.manifest.toml"), fs::read(&m).unwrap())]));
    }

    packages.extend(native_packages(out));

    let dir = out.join("pkg");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut index = String::from("# name version kind file size blake3 [optional]\n");
    for p in &packages {
        fs::write(dir.join(&p.file), &p.bytes).unwrap();
        index.push_str(&format!("{} {} {} {} {} {}{}\n", p.name, p.version, p.kind, p.file, p.bytes.len(), p.digest, if p.optional { " optional" } else { "" }));
        println!("xtask: package {} {} ({} bytes, {}..)", p.name, p.version, p.bytes.len(), &p.digest[..12]);
    }
    fs::write(dir.join("index.txt"), &index).unwrap();

    if !upload {
        println!("xtask: index.txt and {} package files are in {} (--local: nothing uploaded)", packages.len(), dir.display());
        return;
    }
    // Ship to the container: scp to the host, then pct push each file into /srv/pkg.
    let ct = fs::read_to_string(root.join("vm").join("pkg-container.txt")).map(|s| s.trim().to_string()).unwrap_or_else(|_| "127".into());
    println!("xtask: uploading {} packages to {} container {ct}", packages.len(), node.name);
    let mut scp = Command::new("scp");
    scp.args(["-i", super::SSH_KEY, "-o", "BatchMode=yes", "-r"]).arg(&dir).arg(format!("{}:/root/pkg-upload", node.ssh));
    super::status_ok(scp.status().expect("scp"), "scp packages");
    let mut script = String::from("set -e; cd /root/pkg-upload; for f in *; do pct push ");
    script.push_str(&ct);
    script.push_str(" \"$f\" \"/srv/pkg/$f\" >/dev/null; done; rm -rf /root/pkg-upload; pct exec ");
    script.push_str(&ct);
    script.push_str(" -- sh -c 'ls -l /srv/pkg | tail -n +2 | wc -l; hostname -I'");
    let status = Command::new("ssh")
        .args(["-i", super::SSH_KEY, "-o", "BatchMode=yes", node.ssh, &script])
        .status()
        .expect("ssh");
    super::status_ok(status, "push packages");
    println!("xtask: index.txt and {} package files are live", packages.len());
}
