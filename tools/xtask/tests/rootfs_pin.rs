extern crate alloc;

#[path = "../../../user/procd/src/manifest.rs"]
mod manifest;
#[path = "../src/pin.rs"]
mod pin;

const A: &str = "333a074a17c27083a8971cfcbc665506c91a091525c1b8152bb2a278e0b076e2";
const B: &str = "b123b1163a63bb76c6bd21bcfb2be0ceb7a92efc9da0b366d5cf056e491d858a";

fn digest_of(m: &manifest::Manifest, component: &str) -> Option<String> {
    let c = m.components.iter().find(|c| c.name == component)?;
    c.services.iter().find_map(|s| s.strip_prefix("rootfs-digest=")).map(String::from)
}

#[test]
fn a_pinned_manifest_carries_its_rootfs_digest_to_procd() {
    let m = manifest::Manifest::parse("pin-check", include_str!("../../../linux/pin-check/pin-check.manifest.toml")).unwrap();
    assert_eq!(digest_of(&m, "pin-check").as_deref(), Some(A));
}

#[test]
fn a_malformed_digest_is_refused() {
    let text = "[program]\nname = \"x\"\nabi = \"linux\"\n[[component]]\nname = \"x\"\nbinary = \"x\"\nrootfs = \"x.tar\"\nrootfs_digest = \"abc\"\n";
    assert!(manifest::Manifest::parse("x", text).is_err());
}

#[test]
fn pinning_replaces_only_the_components_with_that_rootfs() {
    let text = "[program]\nname = \"two\"\nabi = \"linux\"\n\n[[component]]\nname = \"one\"\nbinary = \"python\"\nrootfs = \"r.tar\"\nrootfs_digest = \"B\"\n\n[[component]]\nname = \"other\"\nbinary = \"python\"\nrootfs = \"s.tar\"\nrootfs_digest = \"KEEP\"\n";
    let text = text.replace("\"B\"", &format!("\"{B}\"")).replace("\"KEEP\"", &format!("\"{B}\""));
    let pinned = pin::pin_rootfs(&text, "r.tar", A);
    let m = manifest::Manifest::parse("two", &pinned).unwrap();
    assert_eq!(digest_of(&m, "one").as_deref(), Some(A));
    assert_eq!(digest_of(&m, "other").as_deref(), Some(B));
    assert_eq!(pinned.matches("rootfs_digest").count(), 2);
}

#[test]
fn the_prism_frigate_manifest_pins_cleanly() {
    let text = include_str!("../../../linux/prism-frigate/prism-frigate.manifest.toml");
    let rootfs = text.lines().find_map(|l| l.trim().strip_prefix("rootfs = ")).unwrap().trim_matches('"');
    let pinned = pin::pin_rootfs(text, rootfs, A);
    let m = manifest::Manifest::parse("prism-frigate", &pinned).unwrap();
    assert_eq!(digest_of(&m, "prism-frigate").as_deref(), Some(A));
}
