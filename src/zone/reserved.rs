//! Names that public DNS knows nothing about, so that nobody is asked.
//!
//! A question for one would only tell the root servers what is in use at home. Each is
//! a zone in lockdown that needs no seed file. A zone in the seed file takes its place
//! or a part of it, and is in lockdown too.
//!
//! `docs/reference.md` lists them.

use std::{collections::HashSet, sync::LazyLock};

use hickory_proto::rr::{LowerName, Name};
use ipnet::{IpNet, Ipv6Net};

use super::{Key, key, reverse};
use crate::{block::WireName, seed::HOME_ONLY};

/// Always this machine, for whoever asks (RFC 6761).
pub(super) const LOCALHOST: &str = "localhost.";

/// Tor. Such names must not get into DNS (RFC 7686).
const ONION: &str = "onion.";

/// The domains, with everything under them: those that exist only at home, and two in
/// which a seed file has no use for zones.
///
/// Of the former, `test` is still looked up. It is for trying things out, also with name
/// servers of one's own, and does not tell what is in use at home. The same goes for
/// `invalid` and `example`, which RFC 6761 reserves too.
fn domains() -> impl Iterator<Item = String> {
    let home = HOME_ONLY.iter().filter(|name| **name != "test");
    home.map(|name| format!("{name}."))
        .chain([LOCALHOST, ONION].map(str::to_owned))
}

/// Networks whose reverse zones are empty in public DNS, besides the private ones (RFC
/// 6303 and RFC 7793). Those for documentation are left out: no device has them.
const NETWORKS: [IpNet; 8] = [
    reverse::v4([0, 0, 0, 0], 8),
    reverse::v4([100, 64, 0, 0], 10),
    reverse::v4([127, 0, 0, 0], 8),
    reverse::v4([169, 254, 0, 0], 16),
    reverse::v4([255, 255, 255, 255], 32),
    v6(0, 0, 128),
    v6(0, 1, 128),
    v6(0xfe80, 0, 10),
];

const fn v6(first: u16, last: u16, prefix: u8) -> IpNet {
    IpNet::V6(Ipv6Net::new_assert(
        std::net::Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, last),
        prefix,
    ))
}

static KEYS: LazyLock<HashSet<Key>> = LazyLock::new(|| zones().map(|zone| key(&zone)).collect());

/// The zones for these names.
pub(super) fn zones() -> impl Iterator<Item = Name> {
    let networks = reverse::networks(NETWORKS);
    let domains = domains().filter_map(|name| Name::from_ascii(name).ok());
    domains.chain(networks.into_iter().flat_map(reverse::zones_of))
}

/// Whether nobody is ever asked about this name.
pub fn is_reserved(name: &Name) -> bool {
    let name = WireName::from(&LowerName::new(name));
    (0..name.labels()).any(|skip| KEYS.contains(name.parent(skip)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_documentation_lists_them() {
        let text = include_str!("../../docs/reference.md");
        let (_, list) = text
            .split_once("### Names that are never looked up")
            .unwrap();
        let (list, _) = list.split_once("\n- ").unwrap();
        for name in domains() {
            assert!(
                list.contains(&format!("`{}`", name.trim_end_matches('.'))),
                "{name}"
            );
        }
        for network in reverse::networks(NETWORKS) {
            let text = match network.prefix_len() == network.max_prefix_len() {
                true => network.addr().to_string(),
                false => network.to_string(),
            };
            assert!(list.contains(&format!("`{text}`")), "{network}");
        }
    }

    #[test]
    fn reserved_names_are_known() {
        assert_eq!(zones().count(), KEYS.len());
        for (name, reserved) in [
            ("home.arpa.", true),
            ("NAS.Home.ARPA.", true),
            ("arpa.", false),
            ("x.internal.", true),
            ("internal.example.", false),
            ("printer.local.", true),
            ("localhost.", true),
            ("x.onion.", true),
            ("printer.lan.", true),
            ("lan.example.", false),
            ("home.", true),
            ("x.corp.", true),
            ("x.intranet.", true),
            ("x.private.", true),
            ("x.localdomain.", true),
            ("x.test.", false),
            ("x.invalid.", false),
            ("x.example.", false),
            (".", false),
            ("1.0.0.10.in-addr.arpa.", true),
            ("31.172.in-addr.arpa.", true),
            ("32.172.in-addr.arpa.", false),
            ("64.100.in-addr.arpa.", true),
            ("127.100.in-addr.arpa.", true),
            ("128.100.in-addr.arpa.", false),
            ("63.100.in-addr.arpa.", false),
            ("254.169.in-addr.arpa.", true),
            ("255.255.255.255.in-addr.arpa.", true),
            ("254.255.255.255.in-addr.arpa.", false),
            ("d.f.ip6.arpa.", true),
            ("b.e.f.ip6.arpa.", true),
            ("c.e.f.ip6.arpa.", false),
            ("8.b.d.0.1.0.0.2.ip6.arpa.", false),
        ] {
            assert_eq!(is_reserved(&name.parse().unwrap()), reserved, "{name}");
        }
    }
}
