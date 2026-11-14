//! Network configuration shared by netd, procd and linuxd (VLAN proposal, 2026-11-13):
//!
//! - [`vlan`]: 802.1Q frames: classify, strip and insert a tag.
//! - [`manifest`]: a workload's `[[network]]` tables and the addresses they name.
//! - [`defs`]: the machine's network definitions (`/etc/networks/<name>`, `vlan=<id>`).
//! - [`route`]: which of a workload's networks a destination leaves on, and which one a
//!   wildcard listener is on.
//!
//! Pure functions over bytes and strings, tested on the host (`cargo test -p prism-netcfg`).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod defs;
pub mod manifest;
pub mod route;
pub mod vlan;

/// Dotted quad to a big-endian `u32` (`10.20.125.50` → `0x0a147d32`).
pub fn parse_ipv4(s: &str) -> Option<u32> {
    let mut out = 0u32;
    let mut n = 0;
    for part in s.split('.') {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out = (out << 8) | part.parse::<u8>().ok()? as u32;
        n += 1;
    }
    (n == 4).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4() {
        assert_eq!(parse_ipv4("10.20.125.50"), Some(0x0a14_7d32));
        assert_eq!(parse_ipv4("0.0.0.0"), Some(0));
        assert_eq!(parse_ipv4("256.0.0.1"), None);
        assert_eq!(parse_ipv4("1.2.3"), None);
        assert_eq!(parse_ipv4("1.2.3.4.5"), None);
        assert_eq!(parse_ipv4("1..3.4"), None);
        assert_eq!(parse_ipv4("+1.2.3.4"), None);
    }
}
