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

#[cfg(test)]
mod tests {
    use super::needed;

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
