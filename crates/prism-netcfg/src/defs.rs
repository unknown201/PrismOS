//! The machine's networks: `lan` (the untagged network the nodes are on), `internal` (the
//! cluster's internal network, G2) and those an admin defines, one store node each at
//! `/etc/networks/<name>` with the attribute `vlan=<id>`:
//!
//! ```text
//! net define cameras vlan 125
//! net undefine cameras
//! ```

use crate::vlan::MAX_VID;

/// The untagged network the node itself is on: always there, open by default.
pub const LAN: &str = "lan";
/// The cluster's internal network: always there, never defined.
pub const INTERNAL: &str = "internal";
/// Where definitions live in the store.
pub const DIR: &str = "/etc/networks";
/// The attribute holding a definition's VLAN id.
pub const VLAN_ATTR: &str = "vlan";
/// Names are at most this long (they end up in netd's interface names and audit lines).
pub const MAX_NAME: usize = 32;

/// A network name: a lowercase letter, then lowercase letters, digits and `-`.
pub fn valid_name(name: &str) -> Result<(), &'static str> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > MAX_NAME {
        return Err("a network name is 1 to 32 characters");
    }
    if !b[0].is_ascii_lowercase() || !b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-') {
        return Err("a network name is a lowercase letter, then letters, digits and -");
    }
    Ok(())
}

/// Whether an admin may define (or undefine) a network of this name.
pub fn definable(name: &str) -> Result<(), &'static str> {
    valid_name(name)?;
    if name == LAN || name == INTERNAL {
        return Err("lan and internal are built in");
    }
    Ok(())
}

/// A VLAN id as `net define` and the `vlan` attribute give it: 1 to 4094.
pub fn parse_vlan(s: &str) -> Result<u16, &'static str> {
    match s.trim().parse::<u16>() {
        Ok(v) if (1..=MAX_VID).contains(&v) => Ok(v),
        _ => Err("a VLAN id is 1 to 4094"),
    }
}

/// `net define <name> vlan <id>` (the words after `define`): the name and its VLAN.
pub fn parse_define<'a>(words: &[&'a str]) -> Result<(&'a str, u16), &'static str> {
    match words {
        [name, "vlan", id] => {
            definable(name)?;
            Ok((name, parse_vlan(id)?))
        }
        _ => Err("usage: net define <name> vlan <1-4094>"),
    }
}

/// The policy object a workload needs `use` on to have this network.
pub fn object(name: &str) -> alloc::string::String {
    alloc::format!("network:{name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(valid_name("cameras").is_ok());
        assert!(valid_name("vlan-125").is_ok());
        assert!(valid_name("lan").is_ok());
        assert!(valid_name("").is_err());
        assert!(valid_name("1abc").is_err());
        assert!(valid_name("Cameras").is_err());
        assert!(valid_name("a b").is_err());
        assert!(valid_name("a/b").is_err());
        assert!(valid_name(&"a".repeat(33)).is_err());
        assert!(valid_name(&"a".repeat(32)).is_ok());
        assert!(definable("lan").is_err());
        assert!(definable("internal").is_err());
        assert!(definable("cameras").is_ok());
    }

    #[test]
    fn vlans() {
        assert_eq!(parse_vlan("125"), Ok(125));
        assert_eq!(parse_vlan("1"), Ok(1));
        assert_eq!(parse_vlan("4094"), Ok(4094));
        assert!(parse_vlan("0").is_err());
        assert!(parse_vlan("4095").is_err());
        assert!(parse_vlan("-1").is_err());
        assert!(parse_vlan("x").is_err());
    }

    #[test]
    fn define() {
        assert_eq!(parse_define(&["cameras", "vlan", "125"]), Ok(("cameras", 125)));
        assert!(parse_define(&["cameras", "125"]).is_err());
        assert!(parse_define(&["lan", "vlan", "5"]).is_err());
        assert!(parse_define(&["cameras", "vlan", "5000"]).is_err());
        assert_eq!(object("cameras"), "network:cameras");
    }
}
