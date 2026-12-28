//! Who counts as one client when something is shared out.

use std::net::{IpAddr, Ipv6Addr};

/// The clients that share one allowance: a single IPv4 address, or an IPv6 /64,
/// because a device can use any address in its network.
///
/// Every limit "per client" uses this, so that they all mean the same thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientGroup(IpAddr);

#[cfg(test)]
impl ClientGroup {
    /// For tests that need only one client.
    pub(crate) const LOCAL: Self = Self(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
}

impl From<IpAddr> for ClientGroup {
    fn from(address: IpAddr) -> Self {
        // IPv4-mapped addresses become IPv4 ones, or all of them would share.
        Self(match address.to_canonical() {
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
            v4 @ IpAddr::V4(_) => v4,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_groups_by_address_and_ipv6_by_network() {
        let group = |text: &str| ClientGroup::from(text.parse::<IpAddr>().unwrap());
        for (one, other, same) in [
            ("10.0.0.1", "10.0.0.2", false),
            ("10.0.0.1", "::ffff:10.0.0.1", true),
            ("::ffff:10.0.0.1", "::ffff:10.0.0.2", false),
            ("fd00:0:0:1::1", "fd00:0:0:1:ffff::9", true),
            ("fd00:0:0:1::1", "fd00:0:0:2::1", false),
        ] {
            assert_eq!(group(one) == group(other), same, "{one} and {other}");
        }
    }
}
