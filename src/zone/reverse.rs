//! Which reverse zones exist without being written down.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hickory_proto::rr::{LowerName, Name};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// Networks whose addresses mean something different in every home. Public name
/// servers know nothing about them, so questions would only tell strangers what is in
/// use here (RFC 6303 section 4).
const PRIVATE: [IpNet; 4] = [
    v4([10, 0, 0, 0], 8),
    v4([172, 16, 0, 0], 12),
    v4([192, 168, 0, 0], 16),
    IpNet::V6(Ipv6Net::new_assert(
        Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
        7,
    )),
];

pub(super) const fn v4(octets: [u8; 4], prefix: u8) -> IpNet {
    let [a, b, c, d] = octets;
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(a, b, c, d), prefix))
}

/// The private networks and these.
pub(super) fn networks(more: impl IntoIterator<Item = IpNet>) -> Vec<IpNet> {
    PRIVATE.into_iter().chain(more).collect()
}

/// The largest network, as the length of its prefix, that a file can name. More would
/// be the network of somebody else.
pub fn shortest_prefix(network: IpNet) -> u8 {
    match network {
        IpNet::V4(_) => 8,
        IpNet::V6(_) => 32,
    }
}

/// Whether a name is in the reverse zone of a private network, or is one.
pub fn is_private(name: &Name) -> bool {
    let name = LowerName::new(name);
    PRIVATE
        .into_iter()
        .flat_map(zones_of)
        .any(|zone| LowerName::new(&zone).zone_of(&name))
}

/// The zones that together cover a network and nothing else: at most 128. The names
/// of reverse zones have one label for 8 bits of an IPv4 address and for 4 bits of an
/// IPv6 one, so a network in between needs several.
pub(super) fn zones_of(network: IpNet) -> Vec<Name> {
    let step = match network {
        IpNet::V4(_) => 8,
        IpNet::V6(_) => 4,
    };
    let prefix = network.prefix_len().next_multiple_of(step);
    let Ok(subnets) = network.subnets(prefix) else {
        return Vec::new();
    };
    subnets
        .map(|subnet| {
            let host_labels = (subnet.max_prefix_len() - prefix) / step;
            let whole = address_name(subnet.network());
            let labels = whole.num_labels().saturating_sub(host_labels);
            whole.trim_to(labels.into())
        })
        .collect()
}

/// The name under which an address has its PTR record.
pub(super) fn address_name(address: IpAddr) -> Name {
    let mut name = Name::from(address);
    name.set_fqdn(true);
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zones(network: &str) -> Vec<String> {
        let zones = zones_of(network.parse().unwrap());
        zones.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_network_becomes_zones_that_cover_it_exactly() {
        assert_eq!(zones("10.0.0.0/8"), ["10.in-addr.arpa."]);
        assert_eq!(zones("192.168.7.0/24"), ["7.168.192.in-addr.arpa."]);
        assert_eq!(zones("203.0.113.9/32"), ["9.113.0.203.in-addr.arpa."]);
        assert_eq!(zones("fc00::/7"), ["c.f.ip6.arpa.", "d.f.ip6.arpa."]);
        assert_eq!(
            zones("2001:db8:1::/48"),
            ["1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."]
        );
        let twelve = zones("172.16.0.0/12");
        assert_eq!(twelve.len(), 16);
        assert_eq!(twelve[0], "16.172.in-addr.arpa.");
        assert_eq!(twelve[15], "31.172.in-addr.arpa.");
        let half = zones("203.0.113.0/25");
        assert_eq!(half.len(), 128);
        assert_eq!(half[127], "127.113.0.203.in-addr.arpa.");
    }

    #[test]
    fn private_names_are_known() {
        for (name, private) in [
            ("168.192.in-addr.arpa.", true),
            ("1.1.168.192.IN-ADDR.arpa.", true),
            ("192.in-addr.arpa.", false),
            ("32.172.in-addr.arpa.", false),
            ("0.0.d.f.ip6.arpa.", true),
            ("e.f.ip6.arpa.", false),
            ("home.arpa.", false),
        ] {
            assert_eq!(is_private(&name.parse().unwrap()), private, "{name}");
        }
    }
}
