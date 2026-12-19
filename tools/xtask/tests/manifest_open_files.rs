extern crate alloc;

#[path = "../../../user/procd/src/manifest.rs"]
mod manifest;

fn with(line: &str) -> Result<manifest::Manifest, String> {
    manifest::Manifest::parse("w", &format!("[program]\nname = \"w\"\n{line}\n\n[[component]]\nname = \"a\"\nbinary = \"a\"\n\n[[component]]\nname = \"b\"\nbinary = \"b\"\n"))
}

#[test]
fn a_declared_limit_of_open_files_reaches_every_component() {
    let m = with("open-files = 2048").unwrap();
    assert_eq!(m.open_files, Some(2048));
    assert!(m.components.iter().all(|c| c.services.iter().any(|s| s == "files=2048")));
    let m = with(&format!("open-files = {}", prism_abi::store::OPEN_FILES_MAX)).unwrap();
    assert_eq!(m.open_files, Some(prism_abi::store::OPEN_FILES_MAX));
}

#[test]
fn without_one_the_store_uses_its_default() {
    let m = with("").unwrap();
    assert_eq!(m.open_files, None);
    assert!(m.components.iter().all(|c| !c.services.iter().any(|s| s.starts_with("files="))));
}

#[test]
fn a_limit_out_of_range_refuses_the_manifest() {
    for bad in ["0", "4097", "100000", "-1", "\"many\"", "1.5"] {
        let e = with(&format!("open-files = {bad}")).err().unwrap_or_else(|| panic!("open-files = {bad} was accepted"));
        assert!(e.contains("open-files is a number from 1 to 4096"), "{e}");
    }
}
