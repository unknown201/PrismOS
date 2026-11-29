//! Native C programs (docs/proposals/2026-11-29-native-node.md, M0): `user/<name>/*.c`
//! compiled by clang for `x86_64-unknown-none-elf` and linked by `ld.lld` with
//! `libprism_crt.a` (user/prism-crt: the entry point, the runtime and the libc's bottom
//! half) into a static PIE with relative relocations only, which the native loader takes.
//! `cargo xtask build` leaves each in `out/native`; `cargo xtask probe-boot` puts them on
//! its test volumes (the ramdisk's slot on the boot partition has no room for them).
//!
//! The toolchain is an LLVM release: the folder `PRISM_LLVM` names, else `out/llvm/bin`,
//! else `clang` and `ld.lld` on the path. A build PC without one skips these programs with
//! a note; nothing else needs them.
//!
//! The sysroot (`out/sysroot`): `include/` from `libc/include`, `lib/libprism_crt.a`, and
//! musl's headers and `lib/libc.a` once `python tools/build_musl.py` has built them (M1).
//! A program on musl (`MUSL` below) is left out, with a note, until then.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Opts, TARGET, cargo, profile_dir, status_ok};

/// The C programs of the ramdisk (each `user/<name>/*.c`).
pub const C_PROGRAMS: &[&str] = &["c-hello", "c-libc-check"];
/// Those of them that are ordinary C on musl; the others link no libc and call the
/// bottom half themselves.
const MUSL: &[&str] = &["c-libc-check"];

/// What every C file is compiled with. SSE2 is the target's baseline; AVX stays off (the
/// kernel saves it where the CPU has it, but a program must run where it has not). The red
/// zone is on: the kernel delivers a fault below it.
const CFLAGS: &[&str] = &["--target=x86_64-unknown-none-elf", "-nostdlibinc", "-fPIE", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-fno-stack-protector", "-ffunction-sections", "-fdata-sections"];

struct Tools {
    clang: PathBuf,
    lld: PathBuf,
}

fn tools(out: &Path) -> Option<Tools> {
    let exe = |name: &str| if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    let dirs: Vec<PathBuf> = std::env::var_os("PRISM_LLVM").map(PathBuf::from).into_iter().chain([out.join("llvm").join("bin")]).chain(std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect::<Vec<_>>()).unwrap_or_default()).collect();
    dirs.into_iter().map(|d| Tools { clang: d.join(exe("clang")), lld: d.join(exe("ld.lld")) }).find(|t| t.clang.is_file() && t.lld.is_file())
}

fn newer(a: &Path, b: &Path) -> bool {
    let t = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).ok();
    match (t(a), t(b)) {
        (Some(a), Some(b)) => a > b,
        _ => true,
    }
}

/// The sysroot: headers copied from libc/include, and the Rust half built and copied.
fn sysroot(root: &Path, out: &Path, opts: &Opts) -> PathBuf {
    let sysroot = out.join("sysroot");
    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for e in fs::read_dir(from).unwrap_or_else(|e| panic!("{}: {e}", from.display())).flatten() {
            let (src, dst) = (e.path(), to.join(e.file_name()));
            if src.is_dir() {
                copy_tree(&src, &dst);
            } else if newer(&src, &dst) {
                fs::copy(&src, &dst).unwrap();
            }
        }
    }
    copy_tree(&root.join("libc").join("include"), &sysroot.join("include"));
    let mut c = cargo();
    c.current_dir(root).args(["build", "--package", "prism-crt", "--target", TARGET]);
    if opts.release {
        c.arg("--release");
    }
    println!("xtask: building prism-crt (libprism_crt.a) for {TARGET}");
    status_ok(c.status().expect("run cargo"), "build prism-crt");
    fs::create_dir_all(sysroot.join("lib")).unwrap();
    fs::copy(root.join("target").join(TARGET).join(profile_dir(opts)).join("libprism_crt.a"), sysroot.join("lib").join("libprism_crt.a")).expect("copy libprism_crt.a");
    sysroot
}

/// Build one C program; `None` (with a note) when the build PC has no clang and ld.lld.
pub fn build(root: &Path, out: &Path, name: &str, opts: &Opts) -> Option<PathBuf> {
    let Some(tools) = tools(out) else {
        println!("xtask: {name}: no clang and ld.lld (PRISM_LLVM, out/llvm/bin or the path); the C program is left out");
        return None;
    };
    let musl = MUSL.contains(&name);
    if musl && !out.join("sysroot").join("lib").join("libc.a").is_file() {
        println!("xtask: {name}: no out/sysroot/lib/libc.a (python tools/build_musl.py); the C program is left out");
        return None;
    }
    let sysroot = sysroot(root, out, opts);
    let obj_dir = out.join("native").join("obj").join(name);
    fs::create_dir_all(&obj_dir).unwrap();
    let mut sources: Vec<PathBuf> = fs::read_dir(root.join("user").join(name)).unwrap_or_else(|e| panic!("user/{name}: {e}")).flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "c")).collect();
    sources.sort();
    sources.push(root.join("libc").join("crt").join("name.c"));
    // Where the Rust start hands over: musl's start-up, or straight to main.
    sources.push(root.join("libc").join("crt").join(if musl { "start_musl.c" } else { "start_nolibc.c" }));
    let mut objects = Vec::new();
    println!("xtask: building {name} (C) with {}", tools.clang.display());
    for src in &sources {
        let obj = obj_dir.join(src.file_name().unwrap()).with_extension("o");
        let mut c = Command::new(&tools.clang);
        c.args(CFLAGS).args((!musl).then_some("-ffreestanding")).arg("-isystem").arg(sysroot.join("include")).arg(format!("-D__PRISM_PROGRAM=\"{name}\"")).arg("-c").arg(src).arg("-o").arg(&obj);
        status_ok(c.status().expect("run clang"), &format!("compile {}", src.display()));
        objects.push(obj);
    }
    let bin = out.join("native").join(name);
    let mut l = Command::new(&tools.lld);
    // A static PIE: no interpreter, every relocation relative and applied by the loader.
    l.args(["-pie", "--no-dynamic-linker", "-z", "now", "-z", "max-page-size=0x1000", "--gc-sections", "--build-id=none", "-e", "_start", "-o"]).arg(&bin).args(&objects);
    if musl {
        // The two halves of the libc need each other.
        l.arg("--start-group").arg(sysroot.join("lib").join("libc.a")).arg(sysroot.join("lib").join("libprism_crt.a")).arg("--end-group");
    } else {
        l.arg(sysroot.join("lib").join("libprism_crt.a"));
    }
    status_ok(l.status().expect("run ld.lld"), &format!("link {name}"));
    Some(bin)
}
