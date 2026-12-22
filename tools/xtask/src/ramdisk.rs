//! What goes in the ramdisk, from an install manifest (minimal-base proposal, Section 3):
//! the base, plus the packages the manifest names and their dependencies
//! (`prism_install::packages`). `system/full.install.toml` (every package) is the default
//! and reproduces the ramdisk as it was before install manifests.

use crate::optional;
use prism_install::packages::{self, Package};
use std::fs;
use std::path::{Path, PathBuf};

/// The default install manifest when `--install` is not given.
pub const DEFAULT_INSTALL: &str = "system/full.install.toml";

/// One ramdisk entry before it is read: a program still to be built, or a file.
#[derive(Debug, Clone, PartialEq)]
pub enum Src {
    Program(&'static str),
    File(PathBuf),
    Bytes(Vec<u8>),
}

pub struct Selection {
    /// The manifest's text (bundled as etc/install.toml).
    pub text: String,
    pub name: String,
    /// The resolved packages (dependencies included; the base is implied).
    pub packages: Vec<&'static Package>,
}

impl Selection {
    pub fn load(path: &Path) -> Selection {
        let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("xtask: install manifest {}: {e}", path.display()));
        Selection::from_text(&text).unwrap_or_else(|e| panic!("xtask: install manifest {}: {e}", path.display()))
    }

    pub fn from_text(text: &str) -> Result<Selection, String> {
        let m = prism_install::parse(text)?;
        for w in &m.warnings {
            println!("xtask: install manifest: {w}");
        }
        let packages = packages::resolve(&m.packages)?;
        Ok(Selection { text: text.to_string(), name: m.name, packages })
    }

    pub fn has(&self, p: &Package) -> bool {
        p.name == "base" || self.packages.iter().any(|q| q.name == p.name)
    }

    pub fn has_name(&self, name: &str) -> bool {
        name == "base" || self.packages.iter().any(|q| q.name == name)
    }
}

fn sorted_files(dir: &Path) -> Vec<PathBuf> {
    // read_dir order, as the ramdisk was packed before (NTFS returns names sorted).
    fs::read_dir(dir).map(|d| d.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect()).unwrap_or_default()
}

fn file_name(p: &Path) -> String {
    p.file_name().unwrap().to_string_lossy().into_owned()
}

/// Test content of the native C library work (docs/proposals/2026-11-29-native-node.md)
/// that is never in a ramdisk, whatever the install manifest selects: the ramdisk's slot
/// on the boot partition has no room for it. `cargo xtask probe-boot` puts it on the test
/// volumes (`posix-check` as it does the C programs, from out/native/<name>.packed).
pub const VOLUME_PROGRAMS: &[&str] = &["posix-check"];
pub const VOLUME_MANIFESTS: &[&str] = &["posix-check", "posix-jit", "posix-jit-wx", "posix-serve", "c-libc-check", "c-spawn-check", "c-spawn-net", "c-spawn-nospawn", "c-spawn-wx", "c-spawn-wx-child", "c-signal-check", "c-posix-check", "c-posix-solo", "c-app-check", "c-links-check", "c-watch-check", "c-sock-check", "c-oom-check", "c-sh-check", "c-held-check", "c-held-person", "c-held-console", "c-sock-peer", "c-fork-check", "c-exec-check", "c-prefork-check", "c-sock-child", "posix-hostile", "posix-hostile-locks", "posix-hostile-offer", "posix-jit-wx-svc", "posix-hostile-fork", "posix-hostile-handles"];
/// And `linux/<name>` test programs of the same work (on a volume with `--service <name>`).
pub const VOLUME_LINUX: &[&str] = &["fsbench-linux"];

/// Test content of the Linux layer that is in no ramdisk either: the Python probe and its
/// root file system (60 MiB, more than half of the full ramdisk, which had 0.4 MiB of its
/// slot left). Only tests run it. Its manifest stays (dev-probes counts as installed by
/// it); the two files are on the test volumes: `linux-probe`, which every full build
/// writes beside the image (`linux_probe_volume`), and `native-probe` with the natively
/// built interpreter.
pub const VOLUME_FILES: &[&str] = &["python-probe", "python-probe-rootfs.tar"];

/// The ramdisk's entries in packing order, except the installer template (`install/*`, made
/// from the built kernel; build_all appends it). Expects `cert_ensure`, `build_ui` and
/// `pack_rootfs` to have run.
pub fn plan(root: &Path, out: &Path, programs: &[&'static str], build: &str, sel: &Selection) -> Vec<(String, Src)> {
    let mut v: Vec<(String, Src)> = Vec::new();
    let owner = |what: &str, p: Option<&'static Package>| -> &'static Package {
        p.unwrap_or_else(|| panic!("xtask: {what} belongs to no package: add it to crates/prism-install/src/packages.rs"))
    };
    for &prog in programs {
        if sel.has(owner(&format!("program {prog}"), packages::of_program(prog))) && !VOLUME_PROGRAMS.contains(&prog) {
            v.push((prog.to_string(), Src::Program(prog)));
        }
    }
    // (C programs, `native_c`, are not in the ramdisk: its slot on the boot partition has
    // no room to spare. `probe-boot` puts them on the test volumes.)
    for &prog in crate::native_c::C_PROGRAMS {
        owner(&format!("C program {prog}"), packages::of_program(prog));
    }
    v.push(("build.txt".into(), Src::Bytes(build.as_bytes().to_vec())));
    if let Ok(repo) = fs::read_to_string(root.join("vm").join("pkg-repo.txt")) {
        let repo = repo.trim();
        if !repo.is_empty() {
            v.push(("pkg.conf".into(), Src::Bytes(format!("repo={repo}\n").into_bytes())));
        }
    }
    for (dir, prefix) in [("firmware", "fw/"), ("cuda", "cuda/")] {
        for path in sorted_files(&out.join(dir)) {
            if prefix == "cuda/" && path.extension().is_none_or(|e| e != "cubin") {
                continue;
            }
            let name = format!("{prefix}{}", file_name(&path));
            if sel.has(owner(&name, packages::of_dir(&name))) {
                v.push((name, Src::File(path)));
            }
        }
    }
    for path in sorted_files(&root.join("docs").join("welcome")) {
        v.push((format!("doc/{}", file_name(&path)), Src::File(path)));
    }
    // No TLS certificate or key in the boot image: nothing reads them there (webd and the
    // gate serve the store's `web-cert` and `web-key`), and the image is readable by every
    // holder of the whole ramdisk (procd, pkgd, gpud, setup webd).
    v.push(("etc/install.toml".into(), Src::Bytes(sel.text.clone().into_bytes())));
    for path in sorted_files(&out.join("ui")) {
        v.push((format!("ui/{}", file_name(&path)), Src::File(path)));
    }
    let optional = optional::names(root);
    for path in sorted_files(&out.join("linux")) {
        let name = file_name(&path);
        if optional::artifact(&name, &optional) || VOLUME_LINUX.contains(&name.as_str()) || VOLUME_FILES.contains(&name.as_str()) {
            continue;
        }
        // A file in out/linux that the table does not know (fetched by hand) is a probe.
        let p = packages::of_linux_file(&name).unwrap_or_else(|| {
            println!("xtask: out/linux/{name} belongs to no package; packing it with dev-probes");
            packages::find("dev-probes").unwrap()
        });
        if sel.has(p) {
            v.push((name, Src::File(path)));
        }
    }
    if let Ok(dir) = fs::read_dir(root.join("linux")) {
        for entry in dir.flatten() {
            let prog = entry.file_name().to_string_lossy().into_owned();
            let manifest = entry.path().join(format!("{prog}.manifest.toml"));
            if manifest.is_file() && !optional.contains(&prog) && !VOLUME_LINUX.contains(&prog.as_str()) && sel.has(owner(&format!("linux/{prog}"), packages::of_linux(&prog))) {
                v.push((file_name(&manifest), Src::File(manifest)));
            }
        }
    }
    for path in sorted_files(&root.join("user").join("manifests")) {
        let name = file_name(&path);
        if let Some(stem) = name.strip_suffix(".manifest.toml")
            && sel.has(owner(&format!("user/manifests/{name}"), packages::of_manifest(stem)))
            && !VOLUME_MANIFESTS.contains(&stem)
        {
            v.push((name, Src::File(path)));
        } else if !name.ends_with(".manifest.toml") && name.ends_with(".toml") {
            v.push((name, Src::File(path)));
        }
    }
    v
}

/// What `probe-boot` adds for this selection, besides the ramdisk build_all made: the
/// runtime files of the packages (`frigate-check` from out/frigate-runtime/python) and,
/// with dev-probes, the native Python probe.
pub fn probe_extras(sel: &Selection) -> (bool, bool) {
    let frigate = sel.packages.iter().any(|p| !p.runtime.is_empty());
    let python = sel.has_name("dev-probes");
    (frigate, python)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
    }

    /// An out/ folder holding what the GPU deploy's build has (out/firmware, out/cuda,
    /// out/linux, out/ui, out/cert), with empty files.
    fn fake_out(tag: &str) -> PathBuf {
        let out = std::env::temp_dir().join(format!("xtask-ramdisk-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out);
        let files: &[&str] = &[
            "firmware/booter_load-535.113.01.bin", "firmware/booter_unload-535.113.01.bin", "firmware/bootloader-535.113.01.bin",
            "firmware/gsp-535.113.01.bin", "firmware/acr_bl.bin", "cuda/llama.cubin", "cuda/render.cubin", "cuda/detect.cubin",
            "linux/busybox", "linux/busybox-rootfs.tar", "linux/echo-linux", "linux/fork-linux", "linux/hello-linux",
            "linux/loader-linux", "linux/loader-linux-rootfs.tar", "linux/nginx", "linux/nginx-rootfs.tar", "linux/python-probe",
            "linux/python-probe-rootfs.tar", "linux/stress-linux", "ui/app.wasm", "ui/index.html", "cert/web.crt", "cert/web.key",
        ];
        for f in files {
            let p = out.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b"x").unwrap();
        }
        out
    }

    fn names(file: &str, tag: &str) -> Vec<String> {
        let root = root();
        let out = fake_out(tag);
        let sel = Selection::load(&root.join(file));
        let v: Vec<String> = plan(&root, &out, crate::USER_PROGRAMS, "test", &sel).into_iter().map(|(n, _)| n).collect();
        let _ = fs::remove_dir_all(&out);
        v
    }

    /// No boot image carries a TLS certificate or key (audit 2026-11-21, M1): they are the
    /// store's records, and the image is readable by every holder of the ramdisk.
    #[test]
    fn no_tls_key_in_any_image() {
        for (file, tag) in [("system/full.install.toml", "full-key"), ("system/frigate-vm136.install.toml", "vm136-key"), ("system/base.install.toml", "base-key")] {
            let have = names(file, tag);
            assert!(!have.iter().any(|n| n.starts_with("etc/web.")), "{file}: a TLS file in the image");
        }
    }

    /// Every file VM 136 runs Frigate from today (out/initrd.tar of the GPU build plus what
    /// `probe-boot --frigate` adds; inventory of 2026-11-15), except the dev probes.
    #[test]
    fn frigate_vm136_has_what_frigate_uses() {
        let have = names("system/frigate-vm136.install.toml", "frigate");
        let mut need: Vec<String> = Vec::new();
        for p in packages::BASE.programs {
            need.push(p.to_string());
        }
        for p in ["linuxd", "sharefsd", "gpud", "detectd", "recorderd", "gpu", "detect"] {
            need.push(p.into());
        }
        for f in ["fw/booter_load-535.113.01.bin", "fw/booter_unload-535.113.01.bin", "fw/bootloader-535.113.01.bin", "fw/gsp-535.113.01.bin", "fw/acr_bl.bin"] {
            need.push(f.into());
        }
        for f in ["cuda/llama.cubin", "cuda/render.cubin", "cuda/detect.cubin", "build.txt", "ui/app.wasm", "etc/install.toml"] {
            need.push(f.into());
        }
        for m in [
            "frigate-check", "frigate-serve-check", "frigate-live-check", "frigate-gpu-check", "prism-frigate", "ffmpeg-check",
            "ffmpeg-trace", "net-check", "rtsp-check", "py-check", "frigate-rec-check", "frigate-rec-bench", "frigate-ffrec-bench",
            "webd", "gate", "gpu", "detect", "recorder-check",
        ] {
            need.push(format!("{m}.manifest.toml"));
        }
        let missing: Vec<&String> = need.iter().filter(|n| !have.contains(n)).collect();
        assert!(missing.is_empty(), "frigate-vm136 lacks {missing:?}");
        let sel = Selection::load(&root().join("system/frigate-vm136.install.toml"));
        assert_eq!(probe_extras(&sel), (true, false), "probe-boot adds frigate-check, not the Python probe");
    }

    #[test]
    fn base_leaves_the_optional_layers_out() {
        let have = names("system/base.install.toml", "base");
        for x in ["linuxd", "gpud", "detectd", "sharefsd", "recorderd", "llm", "gpu", "detect", "nginx", "busybox", "python-probe", "python-probe-rootfs.tar", "hello", "busybox.manifest.toml", "prism-frigate.manifest.toml"] {
            assert!(!have.iter().any(|n| n == x), "base has {x}");
        }
        assert!(!have.iter().any(|n| n.starts_with("fw/") || n.starts_with("cuda/")), "base has GPU files");
        for x in ["init", "shell", "webd", "gate", "store", "webd.manifest.toml", "gate.manifest.toml", "ui/app.wasm", "etc/install.toml"] {
            assert!(have.iter().any(|n| n == x), "base lacks {x}");
        }
    }

    /// The default (`full`) packs every program, folder file and manifest, as before.
    #[test]
    fn full_is_everything() {
        let have = names(DEFAULT_INSTALL, "full");
        // (But for the native C library's test content, which goes on test volumes only.)
        for p in crate::USER_PROGRAMS.iter().filter(|p| !VOLUME_PROGRAMS.contains(p)) {
            assert!(have.iter().any(|n| n == p), "full lacks {p}");
        }
        for name in VOLUME_PROGRAMS.iter().copied().chain(VOLUME_LINUX.iter().copied()).map(String::from).chain(VOLUME_MANIFESTS.iter().map(|m| format!("{m}.manifest.toml"))) {
            assert!(!have.iter().any(|n| *n == name), "full has {name}, which belongs on test volumes only");
        }
        let all = fs::read_dir(root().join("user/manifests")).unwrap().count() - VOLUME_MANIFESTS.len();
        assert_eq!(have.iter().filter(|n| n.ends_with(".toml") && !n.starts_with("etc/")).count() >= all, true);
        for name in VOLUME_FILES {
            assert!(!have.iter().any(|n| n == name), "full has {name}, which belongs on test volumes only");
        }
        assert!(have.iter().any(|n| n == "python-probe.manifest.toml"));
        assert!(have.iter().any(|n| n == "fw/gsp-535.113.01.bin"));
    }

    /// What pkgd requires of a package (`packages::required`) exists in the tree, so a
    /// full build bundles it: every program is built, every manifest is there.
    #[test]
    fn every_required_file_is_built() {
        let root = root();
        for p in core::iter::once(&packages::BASE).chain(packages::PACKAGES) {
            for x in p.programs {
                assert!(crate::USER_PROGRAMS.contains(x), "{}: {x} is not a ramdisk program", p.name);
            }
            for x in p.linux {
                assert!(root.join(format!("linux/{x}/{x}.manifest.toml")).is_file(), "{}: linux/{x} has no manifest (a library goes in libs)", p.name);
            }
            for x in p.manifests {
                assert!(root.join(format!("user/manifests/{x}.manifest.toml")).is_file(), "{}: no user/manifests/{x}.manifest.toml", p.name);
            }
        }
    }

    /// Every tree item has a package (the plan panics otherwise).
    #[test]
    fn every_linux_program_is_placed() {
        for e in fs::read_dir(root().join("linux")).unwrap().flatten() {
            if e.path().is_dir() {
                let n = e.file_name().to_string_lossy().into_owned();
                assert!(packages::of_linux(&n).is_some(), "linux/{n} belongs to no package");
            }
        }
    }

    /// The workloads packed from copies of real data are trial entries: publish leaves a
    /// trial entry out, pkgd asks a repository for `repo` entries only, and boot media
    /// carry `linux` entries only.
    #[test]
    fn workloads_on_copied_data_are_never_published() {
        for e in fs::read_dir(root().join("linux")).unwrap().flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("real-") {
                assert!(packages::is_trial(&n), "linux/{n} is not a trial entry");
                let p = packages::of_linux(&n).unwrap();
                assert!(!p.repo.contains(&n.as_str()) && !p.linux.contains(&n.as_str()), "linux/{n} is also a repository or boot entry");
            }
        }
    }
}
