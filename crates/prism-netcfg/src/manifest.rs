//! A workload's networks, as its manifest lists them:
//!
//! ```toml
//! [[network]]
//! name = "lan"                          # the default route
//! address = "dhcp"
//!
//! [[network]]
//! name = "cameras"
//! address = "static 10.20.125.50/24"   # no `via`: on-link only
//!
//! [[network]]
//! name = "internal"                     # no address: it follows from the principal
//! listen = true
//! ```
//!
//! The caller (procd's manifest parser) finds the `[[network]]` headers and hands each
//! `key = value` line of the table to [`Network::set`], then checks the list with
//! [`finish`].

use crate::defs::{self, INTERNAL};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// How an interface gets its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Address {
    Dhcp,
    /// `static <ip>/<prefix> [via <gateway>]`; `gw` 0 = none (on-link only).
    Static { ip: u32, prefix: u8, gw: u32 },
}

fn quad(ip: u32) -> String {
    let b = ip.to_be_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

impl Address {
    /// The form `parse_address` reads (and procd's `network =` takes).
    pub fn spec(&self) -> String {
        match *self {
            Address::Dhcp => String::from("dhcp"),
            Address::Static { ip, prefix, gw: 0 } => format!("static {}/{prefix}", quad(ip)),
            Address::Static { ip, prefix, gw } => format!("static {}/{prefix} via {}", quad(ip), quad(gw)),
        }
    }
}

/// `dhcp` or `static <ip>/<prefix> [via <gateway>]`.
pub fn parse_address(s: &str) -> Result<Address, String> {
    let words: Vec<&str> = s.split_whitespace().collect();
    match words.as_slice() {
        ["dhcp"] | [] => Ok(Address::Dhcp),
        ["static", cidr, rest @ ..] => {
            let (ip, prefix) = cidr.split_once('/').ok_or_else(|| format!("expected <ip>/<prefix>, not `{cidr}`"))?;
            let ip = crate::parse_ipv4(ip).ok_or_else(|| format!("bad address {cidr}"))?;
            let prefix: u8 = prefix.parse().map_err(|_| format!("bad prefix in {cidr}"))?;
            if ip == 0 || !(1..=32).contains(&prefix) {
                return Err(format!("bad address {cidr}"));
            }
            let gw = match rest {
                [] => 0,
                ["via", g] => crate::parse_ipv4(g).filter(|g| *g != 0).ok_or_else(|| format!("bad gateway {g}"))?,
                _ => return Err(format!("expected `static <ip>/<prefix> [via <gateway>]`, not `{s}`")),
            };
            Ok(Address::Static { ip, prefix, gw })
        }
        _ => Err(format!("`{s}` is not dhcp or static <ip>/<prefix> [via <gateway>]")),
    }
}

/// One `[[network]]` table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Network {
    pub name: String,
    /// None: not given (`dhcp` after [`finish`], except on `internal`, which takes none).
    pub address: Option<Address>,
    /// `listen = true|false`; None when not given.
    pub listen: Option<bool>,
}

/// A TOML basic string (`"..."`, no escapes), as manifests use them.
pub fn toml_string(v: &str) -> Option<&str> {
    v.trim().strip_prefix('"')?.strip_suffix('"')
}

impl Network {
    /// One `key = value` line of the table (`value` raw, comment removed). Unknown keys are
    /// ignored, as everywhere in a manifest.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        let value = value.trim();
        match key.trim() {
            "name" => self.name = toml_string(value).ok_or("network: name is a string")?.to_string(),
            "address" => {
                let a = toml_string(value).ok_or("network: address is a string")?;
                self.address = Some(parse_address(a).map_err(|e| format!("network {}: {e}", self.name))?);
            }
            "listen" => {
                self.listen = Some(match value {
                    "true" => true,
                    "false" => false,
                    _ => return Err(String::from("network: listen is true or false")),
                })
            }
            _ => {}
        }
        Ok(())
    }

    pub fn is_internal(&self) -> bool {
        self.name == INTERNAL
    }
}

/// Check a workload's list and fill in defaults: names valid and unique, `internal` without
/// an address, the others `dhcp` when not given, at most one `listen = true`.
pub fn finish(list: &mut [Network]) -> Result<(), String> {
    for (i, n) in list.iter().enumerate() {
        if n.name.is_empty() {
            return Err(String::from("network without a name"));
        }
        defs::valid_name(&n.name).map_err(|e| format!("network {}: {e}", n.name))?;
        if list[..i].iter().any(|m| m.name == n.name) {
            return Err(format!("network {} listed twice", n.name));
        }
        if n.is_internal() && n.address.is_some() {
            return Err(String::from("network internal: takes no address (it follows from the principal)"));
        }
    }
    if list.iter().filter(|n| n.listen == Some(true)).count() > 1 {
        return Err(String::from("more than one network with listen = true"));
    }
    for n in list.iter_mut() {
        if !n.is_internal() && n.address.is_none() {
            n.address = Some(Address::Dhcp);
        }
    }
    Ok(())
}

/// Every `[[network]]` table of a manifest, checked ([`finish`]). The tables run from their
/// header to the next header; `#` comments are removed. (procd's manifest parser does the
/// same as part of the whole manifest; this is for tools and tests.)
pub fn parse_networks(text: &str) -> Result<Vec<Network>, String> {
    let mut out: Vec<Network> = Vec::new();
    let mut inside = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            inside = line == "[[network]]";
            if inside {
                out.push(Network::default());
            }
            continue;
        }
        if inside && let Some((k, v)) = line.split_once('=') {
            out.last_mut().unwrap().set(k, v)?;
        }
    }
    finish(&mut out)?;
    Ok(out)
}

/// The network a wildcard listener (`0.0.0.0`) is on: the one with `listen = true`, else
/// `internal` if listed, else the first. None for an empty list.
pub fn listen_index(list: &[Network]) -> Option<usize> {
    list.iter()
        .position(|n| n.listen == Some(true))
        .or_else(|| list.iter().position(|n| n.is_internal()))
        .or(if list.is_empty() { None } else { Some(0) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(lines: &[(&str, &str)]) -> Network {
        let mut n = Network::default();
        for (k, v) in lines {
            n.set(k, v).unwrap();
        }
        n
    }

    #[test]
    fn addresses() {
        assert_eq!(parse_address("dhcp"), Ok(Address::Dhcp));
        assert_eq!(parse_address(""), Ok(Address::Dhcp));
        assert_eq!(
            parse_address("static 10.20.125.50/24"),
            Ok(Address::Static { ip: 0x0a14_7d32, prefix: 24, gw: 0 })
        );
        assert_eq!(
            parse_address("static 10.20.25.9/24 via 10.20.25.1"),
            Ok(Address::Static { ip: 0x0a14_1909, prefix: 24, gw: 0x0a14_1901 })
        );
        assert!(parse_address("static 10.0.0.1").is_err());
        assert!(parse_address("static 10.0.0.1/33").is_err());
        assert!(parse_address("static 10.0.0.1/0").is_err());
        assert!(parse_address("static 0.0.0.0/8").is_err());
        assert!(parse_address("static 10.0.0.1/8 via").is_err());
        assert!(parse_address("static 10.0.0.1/8 via 0.0.0.0").is_err());
        assert!(parse_address("static 10.0.0.1/8 through 10.0.0.2").is_err());
        assert!(parse_address("bootp").is_err());
    }

    #[test]
    fn spec_round_trips() {
        for s in ["dhcp", "static 10.20.125.50/24", "static 10.0.0.2/8 via 10.0.0.1"] {
            assert_eq!(parse_address(s).unwrap().spec(), s);
        }
    }

    #[test]
    fn frigate() {
        let mut list = alloc::vec![
            net(&[("name", "\"lan\""), ("address", "\"dhcp\"")]),
            net(&[("name", "\"cameras\""), ("address", " \"static 10.20.125.50/24\" ")]),
            net(&[("name", "\"internal\""), ("listen", "true")]),
        ];
        finish(&mut list).unwrap();
        assert_eq!(list[0].address, Some(Address::Dhcp));
        assert_eq!(list[1].address, Some(Address::Static { ip: 0x0a14_7d32, prefix: 24, gw: 0 }));
        assert_eq!(list[2].address, None);
        assert_eq!(listen_index(&list), Some(2));
    }

    #[test]
    fn defaults() {
        let mut list = alloc::vec![net(&[("name", "\"lan\"")]), net(&[("name", "\"cameras\""), ("colour", "\"blue\"")])];
        finish(&mut list).unwrap();
        assert_eq!(list[0].address, Some(Address::Dhcp));
        assert_eq!(list[1].address, Some(Address::Dhcp));
        assert_eq!(listen_index(&list), Some(0));
    }

    #[test]
    fn listen_choice() {
        let mut list = alloc::vec![net(&[("name", "\"lan\"")]), net(&[("name", "\"internal\"")])];
        finish(&mut list).unwrap();
        assert_eq!(listen_index(&list), Some(1), "internal when present");
        let mut list = alloc::vec![net(&[("name", "\"lan\"")]), net(&[("name", "\"internal\"")]), net(&[("name", "\"cameras\""), ("listen", "true")])];
        finish(&mut list).unwrap();
        assert_eq!(listen_index(&list), Some(2), "an explicit listen wins");
        let mut list = alloc::vec![net(&[("name", "\"cameras\"")]), net(&[("name", "\"lan\""), ("listen", "false")])];
        finish(&mut list).unwrap();
        assert_eq!(listen_index(&list), Some(0));
        assert_eq!(listen_index(&[]), None);
    }

    /// The Frigate manifests (V5): the LAN first (its MAC, lease and default route), then the
    /// camera VLAN, both by DHCP; the VLAN comes from the machine's `cameras` definition.
    #[test]
    fn frigate_manifests() {
        for text in [
            include_str!("../../../linux/frigate/frigate.manifest.toml"),
            include_str!("../../../linux/frigate-live-check/frigate-live-check.manifest.toml"),
        ] {
            assert!(!text.lines().any(|l| l.split('#').next().unwrap().trim().starts_with("network =")), "one form only");
            let n = parse_networks(text).unwrap();
            let names: Vec<&str> = n.iter().map(|n| n.name.as_str()).collect();
            assert_eq!(names, ["lan", "cameras"]);
            assert!(n.iter().all(|n| n.address == Some(Address::Dhcp)));
            assert_eq!(listen_index(&n), Some(0), "Frigate's port 5000 is on the LAN");
        }
    }

    #[test]
    fn parse_tables() {
        let text = "[program]\nname = \"x\"\nnetwork_note = 1\n[[network]]\nname = \"lan\" # c\n[[component]]\nname = \"y\"\n[[network]]\nname = \"cameras\"\naddress = \"static 10.0.0.2/24\"\n";
        let n = parse_networks(text).unwrap();
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].address, Some(Address::Dhcp));
        assert_eq!(n[1].address, Some(Address::Static { ip: 0x0a00_0002, prefix: 24, gw: 0 }));
        assert!(parse_networks("[[network]]\nname = \"a\"\n[[network]]\nname = \"a\"\n").is_err());
        assert!(parse_networks("[program]\n").unwrap().is_empty());
    }

    #[test]
    fn errors() {
        let mut list = alloc::vec![net(&[("name", "\"lan\"")]), net(&[("name", "\"lan\"")])];
        assert!(finish(&mut list).unwrap_err().contains("twice"));
        let mut list = alloc::vec![net(&[("name", "\"internal\""), ("address", "\"dhcp\"")])];
        assert!(finish(&mut list).is_err());
        let mut list = alloc::vec![Network::default()];
        assert!(finish(&mut list).is_err());
        let mut list = alloc::vec![net(&[("name", "\"Bad Name\"")])];
        assert!(finish(&mut list).is_err());
        let mut list = alloc::vec![net(&[("name", "\"a\""), ("listen", "true")]), net(&[("name", "\"b\""), ("listen", "true")])];
        assert!(finish(&mut list).is_err());
        let mut n = Network::default();
        assert!(n.set("listen", "yes").is_err());
        assert!(n.set("name", "lan").is_err());
        assert!(n.set("address", "\"static 1.2.3.4\"").is_err());
    }
}
