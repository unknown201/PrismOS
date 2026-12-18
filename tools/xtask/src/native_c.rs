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
pub const C_PROGRAMS: &[&str] = &["c-hello", "c-libc-check", "c-spawn-check", "c-signal-check", "c-posix-check", "c-prefork-check"];
/// Those of them that are ordinary C on musl; the others link no libc and call the
/// bottom half themselves.
const MUSL: &[&str] = &["c-libc-check", "c-spawn-check", "c-signal-check", "c-posix-check", "c-prefork-check"];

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
    // A measuring build of the libc (user/prism-posix/src/stats.rs); never the default.
    if std::env::var_os("PRISM_POSIX_STATS").is_some() {
        c.args(["--features", "stats"]);
    }
    if opts.release {
        c.arg("--release");
    }
    println!("xtask: building prism-crt (libprism_crt.a) for {TARGET}");
    status_ok(c.status().expect("run cargo"), "build prism-crt");
    fs::create_dir_all(sysroot.join("lib")).unwrap();
    let built = root.join("target").join(TARGET).join(profile_dir(opts)).join("libprism_crt.a");
    let lib = sysroot.join("lib").join("libprism_crt.a");
    if newer(&built, &lib) {
        seal(&built, &lib, out);
    }
    shared_libc(out, &sysroot);
    sysroot
}

/// `libc.so`, the shared C library and the interpreter of dynamically linked programs
/// (the proposal's "Dynamic linking"): musl's objects compiled for a shared library with
/// its dynamic linker (`python tools/build_musl.py` lists them) and the Rust half, in one
/// object. As musl links its own: its functions bind inside the library, the few data
/// symbols and the allocator of musl's `dynamic.list` stay open to the program. The
/// Rust half's names are not exported. Its entry point is the Rust start.
/// `libc.so.stripped` beside it is what goes on a volume.
fn shared_libc(out: &Path, sysroot: &Path) {
    let build = out.join("musl-build");
    let (list, lib) = (build.join("shared-objects.txt"), sysroot.join("lib").join("libc.so"));
    let Some(tools) = tools(out).filter(|_| list.is_file()) else { return };
    let rust = sysroot.join("lib").join("libprism_crt.a");
    let stripped = lib.with_extension("so.stripped");
    if !newer(&rust, &lib) && !newer(&list, &lib) && stripped.is_file() {
        return;
    }
    let mut l = Command::new(&tools.lld);
    l.args(["-shared", "-soname", "libc.so", "-e", "_start", "--hash-style=both", "-Bsymbolic", "--gc-sections", "--no-undefined", "-z", "now", "-z", "max-page-size=0x1000", "--build-id=none"]);
    // The Rust half's own names stay inside. (Not --exclude-libs, for it or for
    // compiler-rt: both define memcpy and its kin beside musl's, and excluding an
    // archive hides those names whichever definition is linked.)
    let script = build.join("libc.so.version");
    fs::write(&script, "{ local: _R*; _ZN*; __prism_*; __rust_*; rust_*; _start; };").unwrap();
    l.arg(format!("--version-script={}", script.display()));
    // The Rust half defines memcpy and its kin too, weak and hidden; a hidden definition
    // anywhere in a link hides the name, musl's included. In the copy linked here they
    // are the Rust half's own.
    let (sealed, own) = (out.join("native").join("obj").join("prism_crt.o"), build.join("prism_crt.shared.o"));
    let mut c = Command::new(tools.lld.parent().unwrap().join(if cfg!(windows) { "llvm-objcopy.exe" } else { "llvm-objcopy" }));
    c.args(["memcpy", "memmove", "memset", "memcmp", "bcmp", "strlen"].map(|n| format!("--localize-symbol={n}"))).arg(&sealed).arg(&own);
    status_ok(c.status().expect("run llvm-objcopy"), "the Rust half for libc.so");
    l.arg(format!("--dynamic-list={}", build.join("dynamic.list").display())).arg("-o").arg(&lib).arg(format!("@{}", list.display())).arg(&own);
    l.args(Some(sysroot.join("lib").join("libclang_rt.builtins.a")).filter(|p| p.is_file()));
    status_ok(l.status().expect("run ld.lld"), "link libc.so");
    let strip = tools.lld.parent().unwrap().join(if cfg!(windows) { "llvm-strip.exe" } else { "llvm-strip" });
    status_ok(Command::new(strip).arg("-o").arg(&stripped).arg(&lib).status().expect("run llvm-strip"), "strip libc.so");
    println!("xtask: libc.so ({} KiB stripped) in {}", fs::metadata(&stripped).map_or(0, |m| m.len() >> 10), sysroot.join("lib").display());
}

/// `libprism_crt.a` for the sysroot: the Rust half as one object that keeps the compiler's
/// helper functions to itself. Rust for this target is soft-float: its `__floattidf`,
/// `__muldc3` and the like take and return floating-point values in integer registers,
/// while compiled C expects them in SSE registers. Left global they would answer C's
/// calls (wrongly) before compiler-rt's builtins (`libclang_rt.builtins.a`) could, or
/// compiler-rt's would answer Rust's. So the archive is linked into one relocatable
/// object and every such helper (a name of two underscores, then letters and digits) is
/// made local to it. The memory functions (`memcpy` and friends) stay global: a C program
/// without a libc uses them.
fn seal(built: &Path, lib: &Path, out: &Path) {
    let tools = tools(out).expect("clang and ld.lld");
    let dir = tools.lld.parent().unwrap();
    let exe = |name: &str| dir.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_string() });
    let work = out.join("native").join("obj");
    fs::create_dir_all(&work).unwrap();
    let object = work.join("prism_crt.o");
    let mut l = Command::new(&tools.lld);
    l.args(["-r", "--whole-archive"]).arg(built).arg("-o").arg(&object);
    status_ok(l.status().expect("run ld.lld"), "link libprism_crt.a into one object");
    let names = Command::new(exe("llvm-nm")).args(["--defined-only", "--extern-only", "--format=just-symbols"]).arg(&object).output().expect("run llvm-nm");
    // Its Rust names stay inside too (`_R...`, and the unmangled-by-crate `__rustc` ones
    // among them: the allocator shims, `rust_begin_unwind`): a Rust program that brings
    // its own std (ports/rust) defines the same names, and each half must keep its own
    // allocator and panic handler. Nothing in C calls a Rust name.
    let helper = |n: &&str| n.starts_with("_R") || n.starts_with("_ZN") || n.len() > 2 && n.starts_with("__") && n[2..].bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let local: Vec<&str> = std::str::from_utf8(&names.stdout).expect("llvm-nm's output").lines().map(str::trim).filter(helper).collect();
    assert!(local.contains(&"__udivti3"), "xtask: the Rust half has no compiler helpers to keep to itself?");
    let list = work.join("prism_crt.local.txt");
    fs::write(&list, local.join("\n") + "\n").unwrap();
    let mut c = Command::new(exe("llvm-objcopy"));
    c.arg(format!("--localize-symbols={}", list.display())).arg(&object);
    status_ok(c.status().expect("run llvm-objcopy"), "keep the Rust half's compiler helpers local");
    let _ = fs::remove_file(lib);
    let mut a = Command::new(exe("llvm-ar"));
    a.arg("rcs").arg(lib).arg(&object);
    status_ok(a.status().expect("run llvm-ar"), "make libprism_crt.a");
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
    // compiler-rt's builtins, when they are built (python tools/build_compiler_rt.py).
    let builtins = Some(sysroot.join("lib").join("libclang_rt.builtins.a")).filter(|p| p.is_file());
    if musl {
        // The two halves of the libc need each other.
        l.arg("--start-group").arg(sysroot.join("lib").join("libc.a")).arg(sysroot.join("lib").join("libprism_crt.a")).args(&builtins).arg("--end-group");
    } else {
        l.arg(sysroot.join("lib").join("libprism_crt.a")).args(&builtins);
    }
    status_ok(l.status().expect("run ld.lld"), &format!("link {name}"));
    Some(bin)
}

/// The files of the SDK's `bin`: `tools/prism-cc` under each name (it reads its own).
const SDK_TOOLS: &[&str] = &["cc", "gcc", "c++", "g++", "ld", "ar", "ranlib", "nm", "strip", "objcopy", "objdump", "readelf", "pkg-config"];

/// `cargo xtask sdk`: the SDK for building third-party programs (docs/native-sdk.md) in
/// `out/sdk`: `bin/x86_64-prismos-*` (the compiler wrappers), `sysroot/` (musl's headers
/// and `libc.a`, `libprism_crt.a`, `crt1.o`, `lib/pkgconfig`), `share/cmake/prismos.cmake`
/// and `llvm.txt` (where clang is). Needs clang and `python tools/build_musl.py` first.
pub fn sdk(root: &Path, out: &Path, opts: &Opts) {
    let tools = tools(out).unwrap_or_else(|| panic!("xtask: sdk: no clang and ld.lld (PRISM_LLVM, out/llvm/bin or the path)"));
    assert!(out.join("sysroot").join("lib").join("libc.a").is_file(), "xtask: sdk: no out/sysroot/lib/libc.a (python tools/build_musl.py)");
    let built = sysroot(root, out, opts);
    // crt1.o: where the Rust start hands over to musl's.
    let mut c = Command::new(&tools.clang);
    c.args(CFLAGS).arg("-isystem").arg(built.join("include")).arg("-c").arg(root.join("libc").join("crt").join("start_musl.c")).arg("-o").arg(built.join("lib").join("crt1.o"));
    status_ok(c.status().expect("run clang"), "compile crt1.o");
    let sdk = out.join("sdk");
    fn sync(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for e in fs::read_dir(from).unwrap_or_else(|e| panic!("{}: {e}", from.display())).flatten() {
            let (src, dst) = (e.path(), to.join(e.file_name()));
            if src.is_dir() {
                sync(&src, &dst);
            } else if newer(&src, &dst) {
                fs::copy(&src, &dst).unwrap_or_else(|e| panic!("{}: {e}", dst.display()));
            }
        }
    }
    sync(&built, &sdk.join("sysroot"));
    fs::create_dir_all(sdk.join("sysroot").join("lib").join("pkgconfig")).unwrap();
    sync(&root.join("tools").join("sdk").join("cmake"), &sdk.join("share").join("cmake"));
    fs::write(sdk.join("llvm.txt"), format!("{}
", tools.clang.parent().unwrap().display())).unwrap();
    let mut c = cargo();
    c.current_dir(root).args(["build", "--package", "prism-cc"]);
    status_ok(c.status().expect("run cargo"), "build prism-cc");
    let exe = if cfg!(windows) { ".exe" } else { "" };
    let wrapper = root.join("target").join("debug").join(format!("prism-cc{exe}"));
    fs::create_dir_all(sdk.join("bin")).unwrap();
    for tool in SDK_TOOLS {
        let to = sdk.join("bin").join(format!("x86_64-prismos-{tool}{exe}"));
        fs::copy(&wrapper, &to).unwrap_or_else(|e| panic!("{}: {e}", to.display()));
    }
    println!("xtask: SDK ready in {} (docs/native-sdk.md)", sdk.display());
}

/// `cargo xtask sdk-add <program> [<manifest.toml>]`: a program built with the SDK, for
/// the test volumes of `cargo xtask probe-boot` (never a production volume): stripped
/// into `out/sdk-programs/<name>`, with the manifest given or one that grants the store.
pub fn sdk_add(out: &Path, opts: &Opts) {
    let mut files = opts.extra.iter().map(PathBuf::from);
    let bin = files.next().expect("usage: cargo xtask sdk-add <program> [<manifest.toml>]");
    let name = bin.file_name().expect("a program file").to_string_lossy().into_owned();
    // A shared library (`<name>.so`): staged as it is named; on a volume it is an
    // installed object, which procd maps for the programs that load it. No manifest.
    if name.ends_with(".so") {
        let dir = out.join("sdk-programs");
        fs::create_dir_all(&dir).unwrap();
        let data = crate::publish::stripped(&bin).unwrap_or_else(|| fs::read(&bin).unwrap_or_else(|e| panic!("{}: {e}", bin.display())));
        let _ = fs::remove_file(bin.with_extension("stripped"));
        assert!(data.starts_with(b"ELF") && data[16] == 3 && name != "libc.so", "xtask: sdk-add: {} is not a shared library of its own name", bin.display());
        fs::write(dir.join(&name), &data).unwrap();
        println!("xtask: {name} ({} KiB) in {}; `cargo xtask probe-boot` puts it on its volumes", data.len() >> 10, dir.display());
        return;
    }
    assert!(!name.contains('.') && crate::native_c::C_PROGRAMS.iter().all(|p| *p != name), "xtask: sdk-add: `{name}` is not a free program name without a dot");
    let dir = out.join("sdk-programs");
    fs::create_dir_all(&dir).unwrap();
    let data = crate::publish::stripped(&bin).unwrap_or_else(|| fs::read(&bin).unwrap_or_else(|e| panic!("{}: {e}", bin.display())));
    let _ = fs::remove_file(bin.with_extension("stripped"));
    assert!(data.starts_with(b"ELF") && data[16] == 3, "xtask: sdk-add: {} is not a position-independent ELF program", bin.display());
    fs::write(dir.join(&name), &data).unwrap();
    let manifest = match files.next() {
        Some(m) => fs::read_to_string(&m).unwrap_or_else(|e| panic!("{}: {e}", m.display())),
        None => format!("# Built with the PrismOS SDK (docs/native-sdk.md).
[program]
name = \"{name}\"
services = [\"store\"]
"),
    };
    fs::write(dir.join(format!("{name}.manifest.toml")), manifest).unwrap();
    println!("xtask: {name} ({} KiB) and its manifest in {}; `cargo xtask probe-boot` puts them on its volumes", data.len() >> 10, dir.display());
}
