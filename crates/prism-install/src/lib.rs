//! Install manifests (minimal-base proposal, 2026-11-16, Section 3): what a machine has
//! beyond the base system, and the package groups that make up the boot media.
//!
//! - [`parse`]: an install manifest (`system/*.install.toml`, `etc/install.toml` on the boot
//!   media, fw_cfg `opt/prism/install`) into an [`Install`].
//! - [`packages`]: the one table of what each package holds and needs.
//!
//! `no_std` + `alloc` so pkgd can read the same files xtask writes; tested on the host
//! (`cargo test -p prism-install`).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod packages;
mod toml;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub use toml::Value;

/// A parsed install manifest.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Install {
    /// `[install] name`.
    pub name: String,
    /// `[install] packages`, as written (dependencies not yet added: see [`packages::resolve`]).
    pub packages: Vec<String>,
    /// `[[network]]`: networks to define (`net define <name> vlan <id>`).
    pub networks: Vec<Network>,
    /// `[[policy]]`: rules to add (`policy allow|deny <rule>`).
    pub policies: Vec<Policy>,
    /// `[[fetch]]`: objects fetched into the store once.
    pub fetches: Vec<Fetch>,
    /// `[[start]] workload`: workloads to start.
    pub starts: Vec<String>,
    /// Sections and keys this version does not know: ignored, reported here (a newer
    /// manifest, for example `[[share]]`, still installs what this version understands).
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Network {
    pub name: String,
    pub vlan: Option<u16>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Policy {
    Allow(String),
    Deny(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Fetch {
    pub url: String,
    pub tags: Vec<String>,
}

/// Parse an install manifest. Malformed TOML (or a known key of the wrong type) is an error
/// naming the line; unknown sections and keys are warnings.
pub fn parse(text: &str) -> Result<Install, String> {
    let doc = toml::parse(text)?;
    let mut m = Install::default();
    for t in &doc {
        let at = |key: &str| format!("line {}: {}{}", t.line, t.header(), if key.is_empty() { String::new() } else { format!(" {key}") });
        match (t.name.as_str(), t.array) {
            ("install", false) => {
                for (k, v) in &t.keys {
                    match k.as_str() {
                        "name" => m.name = v.str().ok_or_else(|| format!("{}: expected a string", at(k)))?.to_string(),
                        "packages" => m.packages = v.strs().ok_or_else(|| format!("{}: expected a list of strings", at(k)))?,
                        _ => m.warnings.push(format!("{}: unknown key, ignored", at(k))),
                    }
                }
            }
            ("network", true) => {
                let mut name = None;
                let mut vlan = None;
                for (k, v) in &t.keys {
                    match k.as_str() {
                        "name" => name = Some(v.str().ok_or_else(|| format!("{}: expected a string", at(k)))?.to_string()),
                        "vlan" => {
                            let n = v.int().filter(|n| (1..=4094).contains(n)).ok_or_else(|| format!("{}: expected a VLAN id 1..4094", at(k)))?;
                            vlan = Some(n as u16);
                        }
                        _ => m.warnings.push(format!("{}: unknown key, ignored", at(k))),
                    }
                }
                m.networks.push(Network { name: name.ok_or_else(|| format!("{}: needs a name", at("")))?, vlan });
            }
            ("policy", true) => {
                let mut rule = None;
                for (k, v) in &t.keys {
                    let s = || v.str().map(|s| s.to_string()).ok_or_else(|| format!("{}: expected a string", at(k)));
                    match k.as_str() {
                        "allow" if rule.is_none() => rule = Some(Policy::Allow(s()?)),
                        "deny" if rule.is_none() => rule = Some(Policy::Deny(s()?)),
                        "allow" | "deny" => return Err(format!("{}: one rule per [[policy]]", at(k))),
                        _ => m.warnings.push(format!("{}: unknown key, ignored", at(k))),
                    }
                }
                m.policies.push(rule.ok_or_else(|| format!("{}: needs allow or deny", at("")))?);
            }
            ("fetch", true) => {
                let mut url = None;
                let mut tags = Vec::new();
                for (k, v) in &t.keys {
                    match k.as_str() {
                        "url" => url = Some(v.str().ok_or_else(|| format!("{}: expected a string", at(k)))?.to_string()),
                        "tags" => tags = v.strs().ok_or_else(|| format!("{}: expected a list of strings", at(k)))?,
                        _ => m.warnings.push(format!("{}: unknown key, ignored", at(k))),
                    }
                }
                m.fetches.push(Fetch { url: url.ok_or_else(|| format!("{}: needs a url", at("")))?, tags });
            }
            ("start", true) => {
                let mut w = None;
                for (k, v) in &t.keys {
                    match k.as_str() {
                        "workload" => w = Some(v.str().ok_or_else(|| format!("{}: expected a string", at(k)))?.to_string()),
                        _ => m.warnings.push(format!("{}: unknown key, ignored", at(k))),
                    }
                }
                m.starts.push(w.ok_or_else(|| format!("{}: needs a workload", at("")))?);
            }
            ("", false) => {
                for (k, _) in &t.keys {
                    m.warnings.push(format!("line {}: {k} outside a section, ignored", t.line));
                }
            }
            _ => m.warnings.push(format!("line {}: unknown section {}, ignored", t.line, t.header())),
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRIGATE: &str = r#"
# comment
[install]
name = "frigate-vm136"
packages = ["frigate"]   # deps follow

[[network]]
name = "cameras"
vlan = 5

[[policy]]
allow = "use network:cameras to svc:prism-frigate"
[[policy]]
allow = "use service:gpu-detect to svc:prism-frigate"

[[fetch]]
url = "http://x/yolo.onnx"
tags = [
    "model",
    "detector", # trailing comma and comment
]

[[start]]
workload = "prism-frigate"
"#;

    #[test]
    fn parses_every_section() {
        let m = parse(FRIGATE).unwrap();
        assert_eq!(m.name, "frigate-vm136");
        assert_eq!(m.packages, ["frigate"]);
        assert_eq!(m.networks, [Network { name: "cameras".into(), vlan: Some(5) }]);
        assert_eq!(m.policies.len(), 2);
        assert_eq!(m.policies[1], Policy::Allow("use service:gpu-detect to svc:prism-frigate".into()));
        assert_eq!(m.fetches, [Fetch { url: "http://x/yolo.onnx".into(), tags: vec!["model".into(), "detector".into()] }]);
        assert_eq!(m.starts, ["prism-frigate"]);
        assert!(m.warnings.is_empty(), "{:?}", m.warnings);
    }

    #[test]
    fn unknown_sections_and_keys_warn() {
        let m = parse("[install]\nname = \"x\"\ncolour = \"red\"\n[[share]]\nname = \"skydrive\"\npath = \"//s/x\"\n[[policy]]\nallow = \"use share:skydrive to svc:a\"\n").unwrap();
        assert_eq!(m.policies.len(), 1);
        assert_eq!(m.warnings.len(), 2, "{:?}", m.warnings);
        assert!(m.warnings[1].contains("[[share]]"));
    }

    #[test]
    fn empty_is_the_base() {
        let m = parse("# nothing beyond the base\n[install]\nname = \"base\"\npackages = []\n").unwrap();
        assert!(m.packages.is_empty());
        assert_eq!(parse("").unwrap(), Install::default());
    }

    #[test]
    fn errors_name_the_line() {
        assert!(parse("[install]\npackages = \"frigate\"\n").unwrap_err().contains("line 1"));
        assert!(parse("[[network]]\nname = \"a\"\nvlan = 5000\n").unwrap_err().contains("VLAN"));
        assert!(parse("[[policy]]\nallow = \"a\"\ndeny = \"b\"\n").is_err());
        assert!(parse("[install\n").unwrap_err().contains("line 1"));
        assert!(parse("[install]\nname = \"x\n").unwrap_err().contains("line 2"));
        assert!(parse("[[start]]\n").is_err());
    }
}
