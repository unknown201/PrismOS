//! Links out/sqlite/libsqlite-native.a (tools/build_sqlite.py) when it has been built; without
//! it the program only says how to build it, so the workspace builds on a PC without it.
use std::path::Path;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../out/sqlite");
    let lib = root.join("libsqlite-native.a");
    println!("cargo:rerun-if-changed={}", lib.display());
    println!("cargo::rustc-check-cfg=cfg(have_sqlite)");
    if lib.exists() {
        println!("cargo:rustc-link-search=native={}", root.canonicalize().unwrap().display());
        println!("cargo:rustc-link-lib=static=sqlite-native");
        println!("cargo:rustc-cfg=have_sqlite");
    }
}
