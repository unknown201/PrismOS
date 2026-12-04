//! The compiler wrapper of the PrismOS SDK (docs/native-sdk.md). `cargo xtask sdk` copies
//! this one program into `out/sdk/bin` under each tool's name:
//!
//!   x86_64-prismos-cc, -gcc, -clang    clang for C
//!   x86_64-prismos-c++, -g++, -clang++ clang for C++ (once the sysroot has libc++)
//!   x86_64-prismos-ld                  ld.lld with what a PrismOS program is linked with
//!   x86_64-prismos-ar, -ranlib, -nm, -strip, -objcopy, -objdump, -readelf   LLVM's
//!   x86_64-prismos-pkg-config          a small pkg-config that reads only the sysroot
//!
//! The SDK is the folder above `bin`: `sysroot/` (headers, `lib/libc.a`,
//! `lib/libprism_crt.a`, `lib/crt1.o`, `lib/pkgconfig`) and `llvm.txt` (where clang and
//! lld are; `PRISM_LLVM` goes first, the path last).
//!
//! By default a PrismOS program is a static PIE with relative relocations only: the
//! compiler is told `-fPIE`, the linker `-pie --no-dynamic-linker`. `-shared` (with
//! `-fPIC`) makes a shared library, and a link that names one makes a dynamically linked
//! program, whose interpreter is the sysroot's `libc.so` (the proposal's "Dynamic
//! linking"). The target clang is given is `x86_64-unknown-none-elf`: no Linux, no
//! `__linux__`. `__prismos__` and `__unix__` are defined.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};

const TARGET: &str = "x86_64-unknown-none-elf";
const TRIPLE: &str = "x86_64-prismos";

fn die(msg: &str) -> ! {
    eprintln!("{TRIPLE}: {msg}");
    exit(1)
}

struct Sdk {
    root: PathBuf,
    sysroot: PathBuf,
}

impl Sdk {
    fn find() -> Sdk {
        let exe = env::current_exe().unwrap_or_else(|e| die(&format!("where am I: {e}")));
        let root = env::var_os("PRISM_SDK").map(PathBuf::from).unwrap_or_else(|| exe.parent().and_then(Path::parent).map(Path::to_path_buf).unwrap_or_default());
        let sysroot = root.join("sysroot");
        if !sysroot.join("include").is_dir() {
            die(&format!("no sysroot at {} (cargo xtask sdk)", sysroot.display()));
        }
        Sdk { root, sysroot }
    }

    /// An LLVM tool: in `PRISM_LLVM`, the folder `llvm.txt` names, or the path.
    fn llvm(&self, tool: &str) -> PathBuf {
        let exe = if cfg!(windows) { format!("{tool}.exe") } else { tool.to_string() };
        let noted = fs::read_to_string(self.root.join("llvm.txt")).ok().map(|s| PathBuf::from(s.trim()));
        let dirs = env::var_os("PRISM_LLVM").map(PathBuf::from).into_iter().chain(noted).chain(env::var_os("PATH").map(|p| env::split_paths(&p).collect::<Vec<_>>()).unwrap_or_default());
        dirs.map(|d| d.join(&exe)).find(|p| p.is_file()).unwrap_or_else(|| die(&format!("no {tool} (PRISM_LLVM, {}, or the path)", self.root.join("llvm.txt").display())))
    }
}

fn run(mut c: Command) -> ! {
    if env::var_os("PRISM_CC_VERBOSE").is_some() {
        eprintln!("{TRIPLE}: {c:?}");
    }
    match c.status() {
        Ok(s) => exit(s.code().unwrap_or(1)),
        Err(e) => die(&format!("{:?}: {e}", c.get_program())),
    }
}

fn main() {
    let mut args = env::args_os();
    let me = args.next().map(PathBuf::from).unwrap_or_default();
    let name = me.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let tool = name.strip_prefix("x86_64-prismos-").unwrap_or(&name).to_string();
    let args: Vec<OsString> = args.collect();
    match tool.as_str() {
        "cc" | "gcc" | "clang" => compiler(false, args),
        "c++" | "g++" | "clang++" => compiler(true, args),
        "ld" => linker(args),
        "ar" | "ranlib" | "nm" | "strip" | "objcopy" | "objdump" | "readelf" | "size" => {
            let mut c = Command::new(Sdk::find().llvm(&format!("llvm-{tool}")));
            c.args(args);
            run(c)
        }
        "pkg-config" => pkg_config(args),
        _ => die(&format!("run me as x86_64-prismos-cc, -c++, -ld, -ar, -ranlib, -nm, -strip, -objcopy or -pkg-config (not `{name}`)")),
    }
}

/// What the linker is given besides the program's own objects. The two halves of the libc
/// need each other, hence the group.
fn link_tail(sdk: &Sdk, cxx: bool, start: &Path, driver: bool) -> Vec<OsString> {
    let lib = sdk.sysroot.join("lib");
    let mut v: Vec<OsString> = Vec::new();
    let wl = |s: &str| -> OsString { if driver { format!("-Wl,{s}").into() } else { s.into() } };
    v.push(start.into());
    v.push(lib.join("crt1.o").into());
    v.push(wl("--start-group"));
    if cxx {
        // (While the C++ library itself is being built, PRISM_CC_BOOTSTRAP, its build
        // system's checks link what there is so far.)
        let bootstrap = env::var_os("PRISM_CC_BOOTSTRAP").is_some();
        for name in ["c++", "c++abi", "unwind"] {
            if !bootstrap || lib.join(format!("lib{name}.a")).is_file() {
                v.push(format!("-l{name}").into());
            }
        }
    }
    v.push(lib.join("libc.a").into());
    v.push(lib.join("libprism_crt.a").into());
    if lib.join("libclang_rt.builtins.a").is_file() {
        v.push(lib.join("libclang_rt.builtins.a").into());
    }
    v.push(wl("--end-group"));
    v
}

/// The linker's own flags: a static PIE the native loader takes (no interpreter, every
/// relocation relative), 4 KiB pages, the Rust entry point, and the index of the unwind
/// tables (C++ exceptions find their frames through it).
const LINK_FLAGS: &[&str] = &["-pie", "--no-dynamic-linker", "-z", "now", "-z", "max-page-size=0x1000", "--gc-sections", "--build-id=none", "--eh-frame-hdr", "-e", "_start"];

/// A dynamically linked program: a PIE whose interpreter is the shared C library
/// (docs/proposals/2026-11-29-native-node.md, "Dynamic linking"); it starts at musl's
/// `_start` (Scrt1.o), where the library's dynamic linker hands over.
const DYNAMIC_FLAGS: &[&str] = &["-pie", "--dynamic-linker=/lib/ld-prism-x86_64.so.1", "-z", "now", "-z", "max-page-size=0x1000", "--gc-sections", "--build-id=none", "--eh-frame-hdr", "-e", "_start"];
/// A shared library: 4 KiB pages, code and data in segments of their own (procd maps
/// only a segment that is executable and not writable as code).
const SHARED_FLAGS: &[&str] = &["-shared", "-z", "now", "-z", "max-page-size=0x1000", "-z", "separate-code", "--build-id=none", "--eh-frame-hdr"];

/// Is a shared library named among a link's inputs: a `.so` file, or a `-l` name that an
/// `-L` folder (or the sysroot) has only as a shared library? Then the program is linked
/// dynamically; `PRISM_CC_DYNAMIC=1` and `-rdynamic` ask for it outright.
fn wants_dynamic(sdk: &Sdk, text: &[String]) -> bool {
    // What a response file names counts too (CMake and Ninja put a long link's inputs in
    // `@file`; clang reads it later, this decision is made here).
    let mut all: Vec<String> = Vec::new();
    for a in text {
        match a.strip_prefix('@').and_then(|f| std::fs::read_to_string(f).ok()) {
            Some(listed) => all.extend(listed.split_whitespace().map(|w| w.trim_matches('"').to_string())),
            None => all.push(a.clone()),
        }
    }
    let text = &all[..];
    let shared_name = |a: &str| a.ends_with(".so") || a.contains(".so.");
    if env::var_os("PRISM_CC_DYNAMIC").is_some() || text.iter().any(|a| a == "-rdynamic" || (!a.starts_with('-') && shared_name(a))) {
        return true;
    }
    let mut dirs: Vec<PathBuf> = text.iter().filter_map(|a| a.strip_prefix("-L").filter(|d| !d.is_empty()).map(PathBuf::from)).collect();
    dirs.push(sdk.sysroot.join("lib"));
    text.iter().filter_map(|a| a.strip_prefix("-l").filter(|n| !n.is_empty())).any(|name| {
        // The first folder that has the library decides, as the linker would.
        dirs.iter().find_map(|d| if d.join(format!("lib{name}.a")).is_file() { Some(false) } else if d.join(format!("lib{name}.so")).is_file() { Some(true) } else { None }).unwrap_or(false)
    })
}

/// What a dynamic link is given besides its own objects. C++: the shared C++ runtime,
/// `libc++.so` (libc++, libc++abi and libunwind in one; `python tools/build_cxx.py`), for
/// programs and shared libraries alike, so that there is one runtime in a process
/// (exceptions and `dynamic_cast` across a boundary need that) and a C program can load a
/// C++ library. Where the sysroot has no `libc++.so`, a program carries the whole runtime
/// and exports it, and a C++ shared library takes it from the program.
fn dynamic_tail(sdk: &Sdk, cxx: bool, start: Option<&Path>, driver: bool) -> Vec<OsString> {
    let lib = sdk.sysroot.join("lib");
    let mut v: Vec<OsString> = Vec::new();
    let wl = |s: &str| -> OsString { if driver { format!("-Wl,{s}").into() } else { s.into() } };
    if let Some(start) = start {
        v.push(start.into());
        v.push(lib.join("Scrt1.o").into());
        if cxx && !lib.join("libc++.so").is_file() {
            v.push(wl("--export-dynamic"));
            v.push(wl("--whole-archive"));
            for name in ["c++", "c++abi", "unwind"] {
                v.push(lib.join(format!("lib{name}.a")).into());
            }
            v.push(wl("--no-whole-archive"));
        }
    }
    // (PRISM_CC_BOOTSTRAP: the C++ runtime itself is being linked.)
    if cxx && lib.join("libc++.so").is_file() && env::var_os("PRISM_CC_BOOTSTRAP").is_none() {
        v.push(lib.join("libc++.so").into());
    }
    v.push(lib.join("libc.so").into());
    if lib.join("libclang_rt.builtins.a").is_file() {
        v.push(wl("--exclude-libs=libclang_rt.builtins.a"));
        v.push(lib.join("libclang_rt.builtins.a").into());
    }
    v
}

/// The object that carries the program's name (argv[0]): compiled per link, from the
/// output's file name.
fn name_object(sdk: &Sdk, output: &Path) -> PathBuf {
    let program = output.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "a.out".into());
    let program: String = program.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.+".contains(*c)).collect();
    let dir = env::temp_dir().join(format!("prism-cc-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap_or_else(|e| die(&format!("{}: {e}", dir.display())));
    let src = dir.join("name.c");
    fs::write(&src, format!("const char __prism_program[] = \"{program}\";\n")).unwrap_or_else(|e| die(&format!("{}: {e}", src.display())));
    let obj = dir.join("name.o");
    let s = Command::new(sdk.llvm("clang")).arg(format!("--target={TARGET}")).args(["-fPIE", "-c"]).arg(&src).arg("-o").arg(&obj).status();
    if !s.is_ok_and(|s| s.success()) {
        die("could not compile the program's name object");
    }
    obj
}

fn finish(c: &mut Command, temp: Option<&Path>) -> ! {
    if env::var_os("PRISM_CC_VERBOSE").is_some() {
        eprintln!("{TRIPLE}: {c:?}");
    }
    let status = c.status();
    if let Some(dir) = temp.and_then(Path::parent) {
        let _ = fs::remove_dir_all(dir);
    }
    match status {
        Ok(s) => exit(s.code().unwrap_or(1)),
        Err(e) => die(&format!("{:?}: {e}", c.get_program())),
    }
}

fn compiler(cxx: bool, args: Vec<OsString>) -> ! {
    let sdk = Sdk::find();
    let text: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    // What a build system asks before it compiles anything.
    if text.iter().any(|a| a == "-dumpmachine") {
        println!("{TRIPLE}");
        exit(0)
    }
    let shared = text.iter().any(|a| a == "-shared");
    // Position-independent code for a shared library when it is asked for; a program's
    // own code is position-independent as an executable's.
    let pic = shared || text.iter().any(|a| matches!(a.as_str(), "-fpic" | "-fPIC"));
    let no_link = text.iter().any(|a| matches!(a.as_str(), "-c" | "-S" | "-E" | "-M" | "-MM" | "-fsyntax-only" | "--version" | "-V" | "-qversion" | "--help" | "-dumpversion" | "-print-search-dirs" | "-r") || a.starts_with("-print-") || a.starts_with("--print-"));
    let inputs = text.iter().any(|a| !a.starts_with('-') || a == "-");
    let cxx_inc = sdk.sysroot.join("include").join("c++").join("v1");
    // PRISM_CC_BOOTSTRAP: the C++ library itself is being built (tools/build_cxx.py); its
    // build brings its own headers and links nothing.
    let bootstrap = env::var_os("PRISM_CC_BOOTSTRAP").is_some();
    if cxx && !bootstrap && !cxx_inc.is_dir() {
        die(&format!("the sysroot has no C++ library yet ({} is missing; python tools/build_cxx.py)", cxx_inc.display()));
    }
    let mut c = Command::new(sdk.llvm("clang"));
    if cxx {
        // (C++ sees the C library's whole interface, as clang arranges on the systems it
        // knows: libc++ and libunwind rely on it.)
        c.arg("--driver-mode=g++").arg("-D_GNU_SOURCE");
    }
    c.arg(format!("--target={TARGET}"));
    c.args(["-nostdlibinc", if pic { "-fPIC" } else { "-fPIE" }, "-fno-stack-protector", "-D__prismos__=1", "-D__unix__=1", "-D__unix=1", "-Wno-unused-command-line-argument"]);
    c.arg(format!("--sysroot={}", sdk.sysroot.display()));
    if cxx && !bootstrap {
        c.arg("-nostdinc++").arg("-isystem").arg(&cxx_inc);
    }
    c.arg("-isystem").arg(sdk.sysroot.join("include"));
    // (clang's driver for a target without an operating system asks for a static link;
    // a link with shared libraries says otherwise before its first input.)
    let dynamic = !no_link && inputs && (shared || wants_dynamic(&sdk, &text));
    if dynamic {
        c.arg("-Wl,-Bdynamic");
    }
    // A program's own -pie, -static and -pthread say what is the case anyway; the linker
    // is told below.
    c.args(args.iter().zip(&text).filter(|(_, t)| !matches!(t.as_str(), "-pie" | "-static" | "-static-pie" | "-no-pie" | "-pthread" | "-fpic" | "-fPIC" | "-fno-pie" | "-fno-PIE" | "-fno-pic" | "-fno-PIC" | "-rdynamic" | "-shared")).map(|(a, _)| a));
    if no_link || !inputs {
        finish(&mut c, None)
    }
    if dynamic {
        if !sdk.sysroot.join("lib").join("libc.so").is_file() {
            die("the sysroot has no shared C library (python tools/build_musl.py, then cargo xtask sdk)");
        }
        let start = (!shared).then(|| {
            let output = text.iter().position(|a| a == "-o").and_then(|i| text.get(i + 1)).cloned().unwrap_or_else(|| "a.out".into());
            name_object(&sdk, Path::new(&output))
        });
        c.args(["-nostdlib", "-nostartfiles", "-fuse-ld=lld"]);
        c.arg(format!("-B{}", sdk.llvm("ld.lld").parent().unwrap().display()));
        c.arg(format!("-Wl,{}", if shared { SHARED_FLAGS } else { DYNAMIC_FLAGS }.join(",")));
        c.arg(format!("-L{}", sdk.sysroot.join("lib").display()));
        c.args(dynamic_tail(&sdk, cxx, start.as_deref(), true));
        finish(&mut c, start.as_deref())
    }
    let output = text.iter().position(|a| a == "-o").and_then(|i| text.get(i + 1)).cloned().or_else(|| text.iter().find_map(|a| a.strip_prefix("-o").filter(|r| !r.is_empty()).map(str::to_string))).unwrap_or_else(|| "a.out".into());
    let start = name_object(&sdk, Path::new(&output));
    c.args(["-nostdlib", "-nostartfiles", "-fuse-ld=lld"]);
    c.arg(format!("-B{}", sdk.llvm("ld.lld").parent().unwrap().display()));
    c.arg(format!("-Wl,{}", LINK_FLAGS.join(",")));
    c.arg(format!("-L{}", sdk.sysroot.join("lib").display()));
    c.args(link_tail(&sdk, cxx, &start, true));
    finish(&mut c, Some(&start))
}

fn linker(args: Vec<OsString>) -> ! {
    let sdk = Sdk::find();
    let text: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    let mut c = Command::new(sdk.llvm("ld.lld"));
    // A relocatable link, or a question, is passed on as it is.
    if text.iter().any(|a| matches!(a.as_str(), "-r" | "--relocatable" | "-v" | "--version" | "-V" | "--help")) {
        c.args(args);
        finish(&mut c, None)
    }
    let output = text.iter().position(|a| a == "-o").and_then(|i| text.get(i + 1)).cloned().unwrap_or_else(|| "a.out".into());
    let shared = text.iter().any(|a| a == "-shared" || a == "--shared");
    if shared || wants_dynamic(&sdk, &text) {
        let start = (!shared).then(|| name_object(&sdk, Path::new(&output)));
        c.args(if shared { SHARED_FLAGS } else { DYNAMIC_FLAGS }).arg(format!("-L{}", sdk.sysroot.join("lib").display()));
        c.args(args.iter().zip(&text).filter(|(_, t)| !matches!(t.as_str(), "-static" | "-pie" | "-no-pie" | "-shared" | "--shared")).map(|(a, _)| a));
        c.args(dynamic_tail(&sdk, false, start.as_deref(), false));
        finish(&mut c, start.as_deref())
    }
    let start = name_object(&sdk, Path::new(&output));
    c.args(LINK_FLAGS).arg(format!("-L{}", sdk.sysroot.join("lib").display()));
    c.args(args.iter().zip(&text).filter(|(_, t)| !matches!(t.as_str(), "-static" | "-pie" | "-no-pie" | "--no-dynamic-linker")).map(|(a, _)| a));
    c.args(link_tail(&sdk, false, &start, false));
    finish(&mut c, Some(&start))
}

// ---- pkg-config: only the sysroot's .pc files, never the build PC's ----

struct Pc {
    version: String,
    cflags: Vec<String>,
    libs: Vec<String>,
    requires: Vec<String>,
    vars: Vec<(String, String)>,
}

fn expand(text: &str, vars: &[(String, String)]) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find("${") {
        out.push_str(&rest[..i]);
        let Some(j) = rest[i..].find('}') else { break };
        let key = &rest[i + 2..i + j];
        out.push_str(vars.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or(""));
        rest = &rest[i + j + 1..];
    }
    out.push_str(rest);
    out
}

fn words(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

/// Names from a Requires line: `a >= 1.2, b` gives a and b (versions are not compared).
fn required(s: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut skip = false;
    for w in s.split(|c: char| c == ',' || c.is_whitespace()).filter(|w| !w.is_empty()) {
        if skip {
            skip = false;
        } else if matches!(w, "=" | ">=" | "<=" | ">" | "<" | "!=") {
            skip = true;
        } else {
            v.push(w.to_string());
        }
    }
    v
}

fn load(sdk: &Sdk, name: &str, private: bool) -> Option<Pc> {
    let file = ["lib/pkgconfig", "share/pkgconfig"].iter().map(|d| sdk.sysroot.join(d).join(format!("{name}.pc"))).find(|p| p.is_file())?;
    let text = fs::read_to_string(&file).ok()?;
    // A .pc file's prefix is where the package thought it would be installed; here that
    // place is the sysroot (the files say prefix=/usr or the sysroot itself).
    let root = sdk.sysroot.to_string_lossy().replace('\\', "/");
    let mut pc = Pc { version: String::new(), cflags: Vec::new(), libs: Vec::new(), requires: Vec::new(), vars: vec![("pc_sysrootdir".into(), root.clone()), ("pcfiledir".into(), file.parent().unwrap().to_string_lossy().replace('\\', "/"))] };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let (colon, equal) = (line.find(':'), line.find('='));
        if let Some(i) = equal.filter(|&i| colon.is_none_or(|c| i < c) && line[..i].chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')) {
            let mut value = expand(line[i + 1..].trim(), &pc.vars);
            if &line[..i] == "prefix" && !value.replace('\\', "/").starts_with(&root) {
                value = if value == "/" || value == "/usr" || value == "/usr/local" { root.clone() } else { format!("{root}{value}") };
            }
            pc.vars.push((line[..i].to_string(), value));
        } else if let Some(i) = colon {
            let value = expand(line[i + 1..].trim(), &pc.vars);
            match &line[..i] {
                "Version" => pc.version = value,
                "Cflags" | "CFlags" => pc.cflags.extend(words(&value)),
                "Libs" => pc.libs.extend(words(&value)),
                // Every program is static: the private parts are always needed.
                "Libs.private" if private => pc.libs.extend(words(&value)),
                "Requires" => pc.requires.extend(required(&value)),
                "Requires.private" if private => pc.requires.extend(required(&value)),
                _ => {}
            }
        }
    }
    Some(pc)
}

fn pkg_config(args: Vec<OsString>) -> ! {
    let sdk = Sdk::find();
    let text: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    if text.iter().any(|a| a == "--version") {
        println!("0.29.2");
        exit(0)
    }
    let has = |f: &str| text.iter().any(|a| a == f);
    let names: Vec<String> = required(&text.iter().filter(|a| !a.starts_with("--")).cloned().collect::<Vec<_>>().join(" "));
    if names.is_empty() {
        die("pkg-config: no package named");
    }
    // The packages asked for and what they require, each once, in order.
    let mut todo = names.clone();
    let mut seen: Vec<String> = Vec::new();
    let mut found: Vec<Pc> = Vec::new();
    while !todo.is_empty() {
        let name = todo.remove(0);
        if seen.contains(&name) {
            continue;
        }
        seen.push(name.clone());
        let Some(pc) = load(&sdk, &name, true) else {
            if has("--print-errors") || !has("--exists") {
                eprintln!("Package {name} was not found in the PrismOS sysroot ({})", sdk.sysroot.join("lib").join("pkgconfig").display());
            }
            exit(1)
        };
        todo.extend(pc.requires.iter().cloned());
        found.push(pc);
    }
    let mut out: Vec<String> = Vec::new();
    if has("--modversion") {
        println!("{}", found[0].version);
        exit(0)
    }
    if let Some(var) = text.iter().find_map(|a| a.strip_prefix("--variable=")) {
        println!("{}", found[0].vars.iter().rev().find(|(k, _)| k == var).map(|(_, v)| v.as_str()).unwrap_or(""));
        exit(0)
    }
    let mut push = |w: &String| {
        if !out.contains(w) || w == "-framework" {
            out.push(w.clone());
        }
    };
    for pc in &found {
        for w in &pc.cflags {
            if has("--cflags") || (has("--cflags-only-I") && w.starts_with("-I")) || (has("--cflags-only-other") && !w.starts_with("-I")) {
                push(w);
            }
        }
    }
    for pc in &found {
        for w in &pc.libs {
            if has("--libs") || (has("--libs-only-L") && w.starts_with("-L")) || (has("--libs-only-l") && w.starts_with("-l")) || (has("--libs-only-other") && !w.starts_with("-L") && !w.starts_with("-l")) {
                push(w);
            }
        }
    }
    if !out.is_empty() {
        println!("{}", out.join(" "));
    }
    exit(0)
}
