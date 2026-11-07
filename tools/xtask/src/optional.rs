//! Optional Linux applications are repository packages, never boot-image seeds.

use std::fs;
use std::path::Path;

pub fn manifest(text: &str) -> bool {
    let mut program = false;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            program = line == "[program]";
        } else if program
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "optional"
        {
            return value.trim() == "true";
        }
    }
    false
}

pub fn names(root: &Path) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(dir) = fs::read_dir(root.join("linux")) {
        for entry in dir.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path().join(format!("{name}.manifest.toml"));
            if fs::read_to_string(path).is_ok_and(|text| manifest(&text)) {
                names.push(name);
            }
        }
    }
    names
}

pub fn artifact(name: &str, optional: &[String]) -> bool {
    optional.iter().any(|p| {
        name == p || name == format!("{p}.manifest.toml") || name == format!("{p}-rootfs.tar")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_program_opt_in_counts() {
        assert!(manifest(
            "[program]\noptional = true # opt in\n[[component]]\n"
        ));
        assert!(!manifest("[program]\noptional = false\n"));
        assert!(!manifest("[program]\n[[component]]\noptional = true\n"));
        assert!(!manifest("# optional = true\n[program]\nname = \"x\""));
    }

    #[test]
    fn all_optional_artifacts_excluded_without_prefix_collisions() {
        let optional = vec!["frigate".into()];
        for name in ["frigate", "frigate.manifest.toml", "frigate-rootfs.tar"] {
            assert!(artifact(name, &optional));
        }
        for name in ["frigate-probe", "nginx", "nginx-rootfs.tar"] {
            assert!(!artifact(name, &optional));
        }
    }
}
