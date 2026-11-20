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
    // Frigate (Linux) and the native recorder beside it (idle unless PRISM_RECORDER=1).
    assert_eq!(m.components.len(), 2);
    assert_eq!(m.components[1].name, "recorderd");
    assert!(!m.components[1].movable);
    let c = &m.components[0];
    assert!(!c.movable);
    // A GPU node is preferred, not required: until the Linux NVIDIA interfaces qualify,
    // Frigate decodes and detects on the CPU wherever it is placed.
    assert!(c.requires.is_empty());
    assert_eq!(c.prefer, ["gpu"]);
    assert_eq!(c.binary, "frigate");
    assert!(c.services.iter().any(|s| s == "linux"));
    assert!(c.services.iter().any(|s| s == "gpu-buffer?"));
    assert!(c.services.iter().any(|s| s == "gpu-detect?"));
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
    assert!(c.services.iter().any(|s| s == "mount=/dev/shm=memory:shm size=2G"));
    assert!(c.services.iter().any(|s| s == "mount=/tmp/nginx_cache=memory:nginx size=64M"));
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

#[test]
fn an_optional_service_is_granted_when_allowed_and_left_out_otherwise() {
    let list = |names: &[&str]| -> Vec<String> { names.iter().map(|s| s.to_string()).collect() };
    let gated = ["net", "store", "gpu-buffer", "gpu-detect"];
    let machine = ["gpu-buffer", "gpu-detect"];
    let grant = |services: &[&str], allowed: &[&str]| manifest::grant_services(&list(services), &gated, &machine, |s| allowed.contains(&s));
    // Granted: the service, without the mark.
    assert_eq!(grant(&["linux", "gpu-detect?"], &["gpu-detect"]), Ok(list(&["linux", "gpu-detect"])));
    // Not granted: the program starts without it.
    assert_eq!(grant(&["linux", "gpu-detect?", "net"], &["net"]), Ok(list(&["linux", "net"])));
    // A machine service that is not optional still refuses the start, by name.
    assert_eq!(grant(&["linux", "gpu-detect"], &[]), Err("gpu-detect".to_string()));
    assert_eq!(grant(&["gpu-buffer", "gpu-detect?"], &["gpu-detect"]), Err("gpu-buffer".to_string()));
    // Other gated services are left out when refused, as before; ungated ones always pass.
    assert_eq!(grant(&["store", "rootfs=x.tar", "mount=/a=/b"], &[]), Ok(list(&["rootfs=x.tar", "mount=/a=/b"])));
    // Frigate's own manifest: without the grant for detection it still starts.
    let m = manifest::Manifest::parse("frigate", include_str!("../../../linux/frigate/frigate.manifest.toml")).unwrap();
    let granted = manifest::grant_services(&m.components[0].services, &gated, &machine, |s| s == "gpu-buffer").unwrap();
    assert!(granted.iter().any(|s| s == "gpu-buffer") && !granted.iter().any(|s| s.starts_with("gpu-detect")));
    // Neither GPU service granted: it starts all the same (the detector uses the CPU).
    let granted = manifest::grant_services(&m.components[0].services, &gated, &machine, |_| false).unwrap();
    assert!(!granted.iter().any(|s| s.starts_with("gpu")));
    // Only a plain name with at most one mark is a service.
    for bad in ["gpu-detect??", "?", "gpu detect", "GPU", "gpu-detect?x"] {
        let text = format!("[program]
abi = \"linux\"
[[component]]
name = \"probe\"
services = [\"{bad}\"]
");
        assert!(manifest::Manifest::parse("probe", &text).is_err(), "{bad:?} parsed as a service");
    }
}

/// authd's no leaves a service out (or refuses a machine service); no answer from authd
/// refuses the run, so a program never starts without a service it lists because the
/// policy could not be asked (`user` then printed `authd: InvalidCap`).
#[test]
fn a_service_is_not_left_out_because_authd_did_not_answer() {
    use manifest::Refused;
    let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let gated = ["auth", "store", "gpu-buffer"];
    let machine = ["gpu-buffer"];
    let no_answer = |_: &str| Err::<bool, String>("Interrupted".to_string());
    assert_eq!(manifest::grant_services_asked(&list(&["auth"]), &gated, &machine, no_answer), Err(Refused::Unanswered("auth".into(), "Interrupted".into())));
    // An optional one is simply not there; an ungated one needs no answer.
    assert_eq!(manifest::grant_services_asked(&list(&["auth?", "linux"]), &gated, &machine, no_answer), Ok(list(&["linux"])));
    // A refusal still leaves an ordinary service out and refuses a machine service.
    let no = |_: &str| Ok(false);
    assert_eq!(manifest::grant_services_asked(&list(&["auth", "linux"]), &gated, &machine, no), Ok(list(&["linux"])));
    assert_eq!(manifest::grant_services_asked(&list(&["gpu-buffer"]), &gated, &machine, no), Err(Refused::Needs("gpu-buffer".into())));
    let yes = |_: &str| Ok(true);
    assert_eq!(manifest::grant_services_asked(&list(&["auth", "store"]), &gated, &machine, yes), Ok(list(&["auth", "store"])));
}
