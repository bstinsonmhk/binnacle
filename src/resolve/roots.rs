//! Where recursion starts: root server addresses and the DNSSEC trust anchor.
//!
//! Both are parsed and checked here, because Hickory panics on an empty root list.

use std::{fmt::Display, fs, net::IpAddr, path::Path, str::FromStr};

use hickory_proto::{
    dnssec::{PublicKey, TrustAnchors},
    rr::Name,
    serialize::txt::{Parser, trust_anchor},
};

use super::BuildError;

/// The IANA root hints.
const ROOT_HINTS: &str = include_str!("root.hints");

/// Root server addresses, from `file` or built in. Never empty.
pub(super) fn root_servers(file: Option<&Path>) -> Result<Vec<IpAddr>, BuildError> {
    match file {
        Some(path) => parse_hints(&read("root hints", path)?)
            .map_err(|reason| invalid("root hints", path, reason)),
        None => parse_hints(ROOT_HINTS)
            .map_err(|reason| BuildError(format!("built-in root hints: {reason}"))),
    }
}

/// The keys to trust, from `file` or the IANA root keys that Hickory carries.
/// There is always at least one key for the root.
pub(super) fn trust_anchors(file: Option<&Path>) -> Result<TrustAnchors, BuildError> {
    match file {
        Some(path) => parse_anchors(&read("trust anchor", path)?)
            .map_err(|reason| invalid("trust anchor", path, reason)),
        None => Ok(TrustAnchors::default()),
    }
}

fn read(what: &str, path: &Path) -> Result<String, BuildError> {
    fs::read_to_string(path).map_err(|error| invalid(what, path, error))
}

fn invalid(what: &str, path: &Path, reason: impl Display) -> BuildError {
    BuildError(format!("{what} file {}: {reason}", path.display()))
}

fn parse_hints(text: &str) -> Result<Vec<IpAddr>, String> {
    // Without a path, the parser refuses relative $INCLUDEs instead of
    // panicking on a path that has no parent.
    let (_, records) = Parser::new(text, None, Some(Name::root()))
        .parse()
        .map_err(|error| error.to_string())?;
    let servers: Vec<IpAddr> = records
        .values()
        .flat_map(|set| set.records_without_rrsigs())
        .filter_map(|record| record.data.ip_addr())
        .collect();
    if servers.is_empty() {
        return Err("no A or AAAA records".to_owned());
    }
    Ok(servers)
}

fn parse_anchors(text: &str) -> Result<TrustAnchors, String> {
    // `TrustAnchors` forgets the flags, so look at the records first. Neither a
    // revoked key nor one that may not sign zones can anchor anything.
    for entry in trust_anchor::Parser::new(text)
        .parse()
        .map_err(|error| error.to_string())?
    {
        let trust_anchor::Entry::DNSKEY(record) = entry else {
            return Err("only DNSKEY records are supported".to_owned());
        };
        let key = record.data();
        if !key.zone_key() || key.revoke() {
            return Err(format!(
                "the key for {} is not a usable zone key",
                record.name()
            ));
        }
        if !key.public_key().algorithm().is_supported() {
            let algorithm = key.public_key().algorithm();
            return Err(format!("key algorithm {algorithm} is not supported"));
        }
    }
    let anchors = TrustAnchors::from_str(text).map_err(|error| error.to_string())?;
    if anchors.is_empty() {
        return Err("no DNSKEY record for the root".to_owned());
    }
    Ok(anchors)
}

#[cfg(test)]
mod tests {
    use hickory_proto::dnssec::rdata::DNSKEY;

    use super::*;

    #[test]
    fn built_in_hints_hold_every_root_server() {
        let servers = root_servers(None).unwrap();
        assert_eq!(servers.iter().filter(|ip| ip.is_ipv4()).count(), 13);
        assert_eq!(servers.iter().filter(|ip| ip.is_ipv6()).count(), 13);
    }

    #[test]
    fn built_in_anchors_are_the_2017_and_2024_root_keys() {
        let anchors = trust_anchors(None).unwrap();
        let tags: Vec<u16> = (0..anchors.len())
            .map(|index| {
                DNSKEY::from_key(anchors.get(index).unwrap())
                    .calculate_key_tag()
                    .unwrap()
            })
            .collect();
        assert_eq!(tags, [20326, 38696]);
    }

    #[test]
    fn unusable_hints_are_errors_not_panics() {
        for text in [
            "",
            "\n\n",
            "; only a comment\n",
            ". 3600 IN NS a.root.\n",
            "this is not a zone file",
            ". 3600000 IN A",
            "a. 1 IN A 300.1.2.3\n",
            "a. 1 IN A 1.2.3.4 (",
            "\"",
            "\\",
            "$INCLUDE other\n",
            "$ORIGIN",
            "\u{0}\u{fffd}",
        ] {
            assert!(parse_hints(text).is_err(), "{text:?}");
        }
        assert!(root_servers(Some(Path::new("/does/not/exist"))).is_err());
    }

    /// Cuts the real hints at every byte. A cut inside an address can still
    /// parse, so the only claim is that nothing panics.
    #[test]
    fn truncated_hints_do_not_panic() {
        for hints in (0..600).filter_map(|end| ROOT_HINTS.get(..end)) {
            let _ = parse_hints(hints);
        }
    }

    #[test]
    fn unusable_anchors_are_errors_not_panics() {
        let key = "A6EHv/POEl4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";
        for text in [
            String::new(),
            "; nothing here\n".to_owned(),
            ". IN DNSKEY 257 3 8\n".to_owned(),
            ". IN DNSKEY 257 3 8 !!!!\n".to_owned(),
            ". IN DS 20326 8 2 E06D44B8\n".to_owned(),
            "garbage".to_owned(),
            format!("test. IN DNSKEY 257 3 15 {key}\n"),
            format!(". IN DNSKEY 1 3 15 {key}\n"),
            format!(". IN DNSKEY 385 3 15 {key}\n"),
            format!(". IN DNSKEY 257 3 99 {key}\n"),
        ] {
            assert!(parse_anchors(&text).is_err(), "{text:?}");
        }
        let good = format!(". IN DNSKEY 257 3 15 {key}\n");
        assert_eq!(parse_anchors(&good).unwrap().len(), 1);
        assert!(trust_anchors(Some(Path::new("/does/not/exist"))).is_err());
    }
}
