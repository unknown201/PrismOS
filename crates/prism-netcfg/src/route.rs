//! Which of a workload's networks traffic uses (proposal Section 3.5):
//!
//! 1. the network whose subnet holds the destination, the longest prefix winning;
//! 2. else the network with the default route: the first one with a gateway, where a
//!    network that takes its address by DHCP counts as having one before its lease arrives
//!    (a later network's lease must not make it the default for a moment);
//! 3. else none (`ENETUNREACH`).
//!
//! A wildcard listener is on one network only: the one flagged [`LISTEN`], else the
//! [`INTERNAL`] one, else the first.

/// The network wildcard listeners are on.
pub const LISTEN: u32 = 1 << 0;
/// The cluster's internal network.
pub const INTERNAL: u32 = 1 << 1;
/// Its address (and gateway) come from DHCP.
pub const DHCP: u32 = 1 << 2;

/// One network's address as the workload holds it. `ip` 0: not configured yet (no lease).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Iface {
    pub ip: u32,
    pub prefix: u8,
    /// 0 = none.
    pub gw: u32,
    pub flags: u32,
}

/// The subnet mask of a prefix length (0 for 0).
pub fn mask(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        p if p >= 32 => u32::MAX,
        p => u32::MAX << (32 - p),
    }
}

impl Iface {
    /// Whether `dst` is on this network's subnet.
    pub fn on_link(&self, dst: u32) -> bool {
        self.ip != 0 && (1..=32).contains(&self.prefix) && (self.ip ^ dst) & mask(self.prefix) == 0
    }
}

/// The network `dst` leaves on, by the rules above.
pub fn choose(nets: &[Iface], dst: u32) -> Option<usize> {
    let mut best: Option<(usize, u8)> = None;
    for (i, n) in nets.iter().enumerate() {
        if n.on_link(dst) && best.is_none_or(|(_, p)| n.prefix > p) {
            best = Some((i, n.prefix));
        }
    }
    best.map(|(i, _)| i).or_else(|| default_index(nets))
}

/// The network with the default route (and whose DNS servers a workload uses): the first
/// with a gateway, or that takes its address by DHCP (its gateway may not be known yet).
pub fn default_index(nets: &[Iface]) -> Option<usize> {
    nets.iter().position(|n| n.gw != 0 || n.flags & DHCP != 0)
}

/// The network holding the address `src` (a socket bound to it uses that network).
pub fn by_address(nets: &[Iface], src: u32) -> Option<usize> {
    if src == 0 {
        return None;
    }
    nets.iter().position(|n| n.ip == src)
}

/// The network a wildcard listener is on. None for no networks.
pub fn listen_index(nets: &[Iface]) -> Option<usize> {
    nets.iter()
        .position(|n| n.flags & LISTEN != 0)
        .or_else(|| nets.iter().position(|n| n.flags & INTERNAL != 0))
        .or(if nets.is_empty() { None } else { Some(0) })
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn ip(a: u8, b: u8, c: u8, d: u8) -> u32 {
        u32::from_be_bytes([a, b, c, d])
    }

    fn frigate() -> [Iface; 3] {
        [
            Iface { ip: ip(10, 20, 25, 9), prefix: 24, gw: ip(10, 20, 25, 1), flags: 0 },
            Iface { ip: ip(10, 20, 125, 50), prefix: 24, gw: 0, flags: 0 },
            Iface { ip: ip(100, 64, 0, 7), prefix: 16, gw: 0, flags: INTERNAL },
        ]
    }

    #[test]
    fn masks() {
        assert_eq!(mask(0), 0);
        assert_eq!(mask(8), 0xff00_0000);
        assert_eq!(mask(24), 0xffff_ff00);
        assert_eq!(mask(32), u32::MAX);
    }

    #[test]
    fn on_link_first() {
        let n = frigate();
        assert_eq!(choose(&n, ip(10, 20, 125, 31)), Some(1), "an Amcrest on the camera VLAN");
        assert_eq!(choose(&n, ip(10, 20, 25, 40)), Some(0), "a Reolink on the LAN");
        assert_eq!(choose(&n, ip(100, 64, 3, 1)), Some(2), "the gate");
        assert_eq!(choose(&n, ip(1, 1, 1, 1)), Some(0), "the internet, through the LAN's gateway");
    }

    #[test]
    fn longest_prefix_wins() {
        let n = [
            Iface { ip: ip(10, 0, 0, 2), prefix: 8, gw: ip(10, 0, 0, 1), flags: 0 },
            Iface { ip: ip(10, 20, 125, 50), prefix: 24, gw: 0, flags: 0 },
            Iface { ip: ip(10, 20, 0, 9), prefix: 16, gw: 0, flags: 0 },
        ];
        assert_eq!(choose(&n, ip(10, 20, 125, 9)), Some(1));
        assert_eq!(choose(&n, ip(10, 20, 9, 9)), Some(2));
        assert_eq!(choose(&n, ip(10, 9, 9, 9)), Some(0));
    }

    #[test]
    fn unreachable_without_a_gateway() {
        let n = [Iface { ip: ip(10, 20, 125, 50), prefix: 24, gw: 0, flags: 0 }];
        assert_eq!(choose(&n, ip(8, 8, 8, 8)), None);
        assert_eq!(choose(&[], ip(8, 8, 8, 8)), None);
        assert_eq!(default_index(&n), None);
    }

    #[test]
    fn unconfigured_is_not_on_link() {
        let n = [
            Iface { ip: 0, prefix: 0, gw: 0, flags: 0 },
            Iface { ip: ip(10, 0, 0, 2), prefix: 8, gw: ip(10, 0, 0, 1), flags: 0 },
        ];
        assert_eq!(choose(&n, 0), Some(1));
        assert_eq!(choose(&n, ip(10, 1, 1, 1)), Some(1));
    }

    #[test]
    fn first_gateway_is_the_default() {
        let n = [
            Iface { ip: ip(192, 168, 1, 2), prefix: 24, gw: 0, flags: 0 },
            Iface { ip: ip(10, 0, 0, 2), prefix: 8, gw: ip(10, 0, 0, 1), flags: 0 },
            Iface { ip: ip(172, 16, 0, 2), prefix: 12, gw: ip(172, 16, 0, 1), flags: 0 },
        ];
        assert_eq!(default_index(&n), Some(1));
        assert_eq!(choose(&n, ip(9, 9, 9, 9)), Some(1));
    }

    #[test]
    fn a_later_lease_never_takes_the_default() {
        // Frigate: lan and cameras both by DHCP; the cameras' lease (with a router) comes
        // first.
        let mut n = [
            Iface { ip: 0, prefix: 0, gw: 0, flags: DHCP },
            Iface { ip: ip(10, 20, 125, 77), prefix: 24, gw: ip(10, 20, 125, 1), flags: DHCP },
        ];
        assert_eq!(default_index(&n), Some(0));
        assert_eq!(choose(&n, ip(1, 1, 1, 1)), Some(0), "never out through the camera VLAN");
        assert_eq!(choose(&n, ip(10, 20, 125, 31)), Some(1), "the cameras stay on-link");
        // Both leased.
        n[0] = Iface { ip: ip(10, 20, 25, 40), prefix: 24, gw: ip(10, 20, 25, 1), flags: DHCP };
        assert_eq!(default_index(&n), Some(0));
        assert_eq!(choose(&n, ip(10, 20, 25, 9)), Some(0));
        assert_eq!(choose(&n, ip(8, 8, 8, 8)), Some(0));
        // A static network without a gateway before a DHCP one: the DHCP one is the default.
        let m = [Iface { ip: ip(192, 168, 9, 2), prefix: 24, gw: 0, flags: 0 }, Iface { ip: 0, prefix: 0, gw: 0, flags: DHCP }];
        assert_eq!(default_index(&m), Some(1));
    }

    #[test]
    fn addresses_and_listening() {
        let n = frigate();
        assert_eq!(by_address(&n, ip(10, 20, 125, 50)), Some(1));
        assert_eq!(by_address(&n, ip(10, 20, 125, 51)), None);
        assert_eq!(by_address(&n, 0), None);
        assert_eq!(listen_index(&n), Some(2), "internal when there is one");
        let mut m = n;
        m[1].flags |= LISTEN;
        assert_eq!(listen_index(&m), Some(1), "an explicit listen wins");
        assert_eq!(listen_index(&n[..2]), Some(0), "else the first");
        assert_eq!(listen_index(&[]), None);
    }
}
