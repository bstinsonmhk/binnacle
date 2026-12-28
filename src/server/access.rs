//! Who may use this server.

use std::net::IpAddr;

use ipnet::IpNet;

/// The networks served unless configured otherwise: this machine and private,
/// shared (RFC 6598) and link-local addresses. A server that is reachable from
/// the internet by mistake then refuses to take part in amplification attacks.
///
/// Devices that use a global IPv6 address are not covered, because their prefix
/// is different in every home.
pub const DEFAULT_ALLOWED: [&str; 9] = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

/// The client access list. Whatever is not listed is refused.
///
/// Hickory has an access list too, but it decides per address family and lets
/// everybody in when a family has no entries. Here an address family that is not
/// mentioned is refused, and an empty list refuses everybody.
#[derive(Clone, Debug)]
pub struct AccessList(Vec<IpNet>);

impl AccessList {
    /// Allows clients in these networks and nobody else.
    pub fn new(allowed: Vec<IpNet>) -> Self {
        Self(allowed)
    }

    /// Whether this client may use the server. An IPv4-mapped IPv6 address, which
    /// is how an IPv4 client appears on an IPv6 socket, counts as IPv4.
    pub fn allows(&self, client: IpAddr) -> bool {
        let client = client.to_canonical();
        self.0.iter().any(|network| network.contains(&client))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(networks: &[&str]) -> AccessList {
        AccessList::new(networks.iter().map(|net| net.parse().unwrap()).collect())
    }

    fn check(list: &AccessList, allowed: &[&str], refused: &[&str]) {
        for (addresses, expected) in [(allowed, true), (refused, false)] {
            for address in addresses {
                assert_eq!(list.allows(address.parse().unwrap()), expected, "{address}");
            }
        }
    }

    #[test]
    fn the_default_covers_a_home_network_and_not_the_internet() {
        check(
            &list(&DEFAULT_ALLOWED),
            &[
                "127.0.0.1",
                "10.42.0.7",
                "172.31.255.255",
                "192.168.1.20",
                "100.100.1.1",
                "169.254.9.9",
                "::ffff:192.168.1.1",
                "::1",
                "fd12:3456::1",
                "fe80::1",
            ],
            &[
                "8.8.8.8",
                "172.32.0.1",
                "192.169.0.1",
                "100.128.0.1",
                "0.0.0.0",
                "255.255.255.255",
                "::ffff:8.8.8.8",
                "2001:4860:4860::8888",
                "::",
                "::2",
                // IPv4-compatible (long deprecated), not IPv4-mapped.
                "::192.168.1.1",
                // NAT64 of a private address.
                "64:ff9b::c0a8:101",
            ],
        );
    }

    #[test]
    fn a_family_without_entries_is_refused() {
        check(
            &list(&["192.168.0.0/16"]),
            &["192.168.1.1", "::ffff:192.168.1.1"],
            &["::1", "fd00::1", "127.0.0.1"],
        );
        check(
            &list(&["fd00::/8"]),
            &["fd00::1"],
            &["127.0.0.1", "192.168.1.1", "::ffff:127.0.0.1"],
        );
        // Everything in IPv6 does not include IPv4 clients on an IPv6 socket.
        check(&list(&["::/0"]), &["2001:db8::1"], &["::ffff:8.8.8.8"]);
    }

    #[test]
    fn an_empty_list_refuses_everybody() {
        check(&list(&[]), &[], &["127.0.0.1", "::1", "192.168.1.1"]);
    }
}
