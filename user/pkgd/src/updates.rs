//! Repository selection, kept independent of IPC so optional-install behavior is tested.

pub fn needed(
    optional: bool,
    installed: Option<&str>,
    digest: &str,
    version: &str,
    build: &str,
) -> bool {
    match installed {
        Some(old) => old != digest,
        None => {
            !optional
                && !build.is_empty()
                && !version
                    .strip_suffix(build)
                    .is_some_and(|prefix| prefix.ends_with('-'))
        }
    }
}

/// When the build a version names was committed: the seconds in `0.1.0-<seconds>.<build>`
/// (`cargo xtask publish`, and the boot image's `build.txt`). None for a version made
/// before versions carried it (`0.1.0-<build>`) or by hand.
pub fn built(version: &str) -> Option<u64> {
    let (_, rest) = version.split_once('-')?;
    let (seconds, _) = rest.split_once('.')?;
    (seconds.len() >= 9 && seconds.bytes().all(|b| b.is_ascii_digit())).then(|| seconds.parse().ok()).flatten()
}

/// What stands against putting version `new` of a kernel or a boot-image program in the
/// place of what the machine has (`have`: the boot image's version and the installed
/// package's, whichever is known): it is older than the newest of them, or its age is
/// not known. None when it is as new or newer, or when the machine's own age is not
/// known (nothing to compare with).
pub fn older(new: &str, have: &[&str]) -> Option<alloc::string::String> {
    let newest = have.iter().filter_map(|v| built(v)).max()?;
    match built(new) {
        None => Some(alloc::string::String::from("of no known age (its version names no build time)")),
        Some(n) if n < newest => {
            let hours = (newest - n) / 3600;
            Some(if hours >= 48 { alloc::format!("{} days older than what this machine has", hours / 24) } else { alloc::format!("{hours} h older than what this machine has") })
        }
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{built, needed, older};

    #[test]
    fn a_version_names_its_build_time() {
        assert_eq!(built("0.1.0-1766500000.daaede7"), Some(1_766_500_000));
        assert_eq!(built("0.1.0-1766500000.daaede7+"), Some(1_766_500_000));
        assert_eq!(built("0.1.0-daaede7"), None);
        assert_eq!(built("0.1.0-1234567.8"), None, "a build id of digits is no time");
        assert_eq!(built("9.9.9"), None);
        assert_eq!(built("0.1.0-0.nogit"), None);
    }

    #[test]
    fn older_than_what_the_machine_has() {
        let image = "0.1.0-1766500000.aaaaaaa";
        assert_eq!(older("0.1.0-1766500000.aaaaaaa", &[image]), None, "the same build");
        assert_eq!(older("0.1.0-1766600000.bbbbbbb", &[image]), None, "a newer one");
        assert!(older("0.1.0-1766400000.ccccccc", &[image]).unwrap().contains("27 h older than"));
        assert!(older("0.1.0-1750000000.ccccccc", &[image]).unwrap().contains("days older"));
        assert!(older("0.1.0-daaede7", &[image]).unwrap().contains("no known age"));
        // The installed package counts when it is newer than the boot image.
        assert!(older("0.1.0-1766600000.bbbbbbb", &[image, "0.1.0-1766700000.ddddddd"]).is_some());
        // A machine whose own age is unknown compares nothing.
        assert_eq!(older("0.1.0-daaede7", &["0.1.0-eeeeeee", "9.9.9"]), None);
        // The boot image still counts as itself with the versions it knows.
        assert!(needed(false, None, "new", "0.1.0-1766600000.bbbbbbb", "1766500000.aaaaaaa"));
        assert!(!needed(false, None, "new", "0.1.0-1766500000.aaaaaaa", "1766500000.aaaaaaa"));
    }

    #[test]
    fn optional_packages_require_explicit_install() {
        assert!(!needed(true, None, "new", "0.1-next", "old"));
        assert!(!needed(true, None, "new", "0.1-next", ""));
        assert!(needed(true, Some("old"), "new", "0.1-next", "old"));
        assert!(!needed(true, Some("new"), "new", "0.1-next", "old"));
    }

    #[test]
    fn normal_boot_and_installed_package_behavior_is_preserved() {
        assert!(needed(false, None, "new", "0.1-next", "old"));
        assert!(!needed(false, None, "new", "0.1-current", "current"));
        assert!(!needed(false, None, "new", "0.1-next", ""));
        assert!(needed(false, Some("old"), "new", "0.1-current", "current"));
        assert!(!needed(false, Some("new"), "new", "0.1-next", "old"));
    }
}
