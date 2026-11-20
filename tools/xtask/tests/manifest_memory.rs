extern crate alloc;

#[path = "../../../user/procd/src/manifest.rs"]
mod manifest;

#[test]
fn sizes_parse_to_mib() {
    use manifest::parse_size_mib as p;
    assert_eq!(p("7G"), Some(7168));
    assert_eq!(p("7GiB"), Some(7168));
    assert_eq!(p("512M"), Some(512));
    assert_eq!(p("1536MiB"), Some(1536));
    assert_eq!(p("1T"), Some(1024 * 1024));
    assert_eq!(p("300"), Some(300));
    assert_eq!(p("2048K"), Some(2));
    assert_eq!(p("0"), None);
    assert_eq!(p("lots"), None);
    assert_eq!(p("6X"), None);
}

#[test]
fn a_declared_budget_reaches_every_component() {
    let text = "[program]\nname = \"w\"\nmemory = \"2G\"\n\n[[component]]\nname = \"a\"\nbinary = \"a\"\n\n[[component]]\nname = \"b\"\nbinary = \"b\"\n";
    let m = manifest::Manifest::parse("w", text).unwrap();
    assert_eq!(m.memory_mib, Some(2048));
    for c in &m.components {
        assert!(c.services.iter().any(|s| s == "memory=2048"), "{}: {:?}", c.name, c.services);
    }
    // Without components: the single one gets it too.
    let m = manifest::Manifest::parse("solo", "[program]\nname = \"solo\"\nmemory = \"64M\"\n").unwrap();
    assert!(m.components[0].services.iter().any(|s| s == "memory=64"));
    assert!(manifest::Manifest::parse("bad", "[program]\nname = \"bad\"\nmemory = \"a lot\"\n").is_err());
}

#[test]
fn prism_frigate_runs_in_an_instance_with_its_budget() {
    let m = manifest::Manifest::parse("prism-frigate", include_str!("../../../linux/prism-frigate/prism-frigate.manifest.toml")).unwrap();
    assert_eq!(m.memory_mib, Some(7 * 1024));
    let frigate = m.components.iter().find(|c| c.name == "prism-frigate").unwrap();
    assert!(frigate.services.iter().any(|s| s == "linux-instance"));
    assert!(frigate.services.iter().any(|s| s == "share=frigate-media:rw"));
    assert!(frigate.services.iter().any(|s| s == "gpu-detect"));
    // The recorder beside it is native: it draws on the same principal's budget, no linuxd.
    let recorder = m.components.iter().find(|c| c.name == "recorderd").unwrap();
    assert!(!recorder.services.iter().any(|s| s == "linux" || s == "linux-instance"));
    assert!(recorder.services.iter().any(|s| s == "memory=7168"));
    // The harness fallback beside it stays under the node-wide linuxd.
    let check = manifest::Manifest::parse("prism-frigate", include_str!("../../../linux/prism-frigate/prism-frigate-check.manifest.toml")).unwrap();
    assert!(!check.components.iter().any(|c| c.services.iter().any(|s| s == "linux-instance")));
}
