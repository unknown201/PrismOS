extern crate alloc;

#[path = "../../../user/procd/src/manifest.rs"]
mod manifest;

#[test]
fn frigate_is_an_explicit_service_workload_with_private_persistent_mounts() {
    let m = manifest::Manifest::parse(
        "frigate",
        include_str!("../../../linux/frigate/frigate.manifest.toml"),
    )
    .unwrap();
    assert!(m.singleton);
    assert!(!m.autostart);
    assert!(!m.machine); // run_workload obtains auth::SERVICE, rather than the machine badge
    assert!(m.reads.is_empty() && m.writes.is_empty());
    assert_eq!(m.components.len(), 1);
    let c = &m.components[0];
    assert!(!c.movable);
    // A GPU node is preferred, not required: until the Linux NVIDIA interfaces qualify,
    // Frigate decodes and detects on the CPU wherever it is placed.
    assert!(c.requires.is_empty());
    assert_eq!(c.prefer, ["gpu"]);
    assert_eq!(c.binary, "frigate");
    assert!(c.services.iter().any(|s| s == "linux"));
    assert!(c.services.iter().any(|s| s == "gpu-buffer"));
    assert!(c.services.iter().any(|s| s == "gpu-detect"));
    assert!(!c.services.iter().any(|s| s == "gpu"));
    assert!(c.services.iter().any(|s| s == "rootfs=frigate-rootfs.tar"));
    assert!(
        c.services
            .iter()
            .any(|s| s == "mount=/config=/var/frigate/config tags=frigate")
    );
    assert!(
        c.services
            .iter()
            .any(|s| s == "mount=/media/frigate=/var/frigate/media tags=frigate")
    );
    assert!(c.services.iter().any(|s| s == "mount=/tmp/cache=memory:cache size=1G"));
    assert!(!c.services.iter().any(|s| s == "pkgd" || s == "procd"));
}

#[test]
fn gpu_services_preserve_implicit_linux_metadata_in_any_order() {
    for text in [
        "[program]\nabi = \"linux\"\nservices = [\"gpu-buffer\"]\n[[component]]\nname = \"probe\"\nrootfs = \"probe.tar\"\nservices = [\"gpu-buffer\"]\n",
        "[program]\nservices = [\"gpu-buffer\"]\nabi = \"linux\"\n[[component]]\nname = \"probe\"\nservices = [\"gpu-buffer\"]\nrootfs = \"probe.tar\"\n",
    ] {
        let m = manifest::Manifest::parse("probe", text).unwrap();
        let c = &m.components[0];
        assert!(c.services.iter().any(|s| s == "linux"));
        assert!(c.services.iter().any(|s| s == "rootfs=probe.tar"));
        assert_eq!(c.services.iter().filter(|s| *s == "gpu-buffer").count(), 1);
        assert!(!c.movable);
    }
}
