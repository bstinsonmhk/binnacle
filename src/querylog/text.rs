//! The words and texts that the log and the events share.

use std::{
    fmt::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use hickory_proto::{
    op::ResponseCode,
    rr::{Name, RecordType},
};

use crate::{
    cache::CacheLookup,
    dns::DnssecStatus,
    pipeline::{Outcome, Transport},
};

/// A name as people write it, without the final dot: `www.example.com`, or `.` for
/// the root.
///
/// The result is always printable ASCII without spaces, whatever the labels hold.
/// Bytes that mean something in zone files get a backslash, and all other odd ones
/// become `\DDD`, as in `dig` (RFC 4343 section 2.1). A dot always separates two
/// labels. At most 1,003 characters, since a name has at most 255 bytes.
pub fn presentation(name: &Name) -> String {
    if name.is_root() {
        return ".".to_owned();
    }
    join(name.iter())
}

/// The same with the labels in the opposite order: `com.example.www`. All names
/// under a domain are neighbours in this order, which is what makes them quick to
/// find. Empty for the root.
pub fn reversed(name: &Name) -> String {
    join(name.iter().rev())
}

fn join<'a>(labels: impl Iterator<Item = &'a [u8]>) -> String {
    let mut text = String::with_capacity(64);
    for (index, label) in labels.enumerate() {
        if index > 0 {
            text.push('.');
        }
        for &byte in label {
            match byte {
                b'.' | b'\\' | b'"' | b'(' | b')' | b';' | b'@' | b'$' => {
                    text.push('\\');
                    text.push(byte.into());
                }
                b'!'..=b'~' => text.push(byte.into()),
                _ => {
                    // Writing to a string cannot fail.
                    let _ = write!(text, "\\{byte:03}");
                }
            }
        }
    }
    text
}

/// The word for how a query ended. Metrics have words of their own, because they
/// count allowed queries as answered or cached.
pub fn outcome(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Answered => "answered",
        Outcome::Blocked => "blocked",
        Outcome::Allowed => "allowed",
        Outcome::Cached => "cached",
        Outcome::Failed => "failed",
    }
}

/// The longest name to store. Host names have at most 253 characters, so they are
/// always stored whole. Only names full of odd bytes are longer, up to four times,
/// and nobody should be able to push everybody else's queries out of the log at that
/// rate.
const MAX_STORED: usize = 255;

/// Stands for the labels that were left out. No name can look like this, because a
/// real parenthesis gets a backslash.
const CUT: &str = "(cut)";

/// [`presentation`] for the database: without the first labels if it is too long.
pub fn stored(name: &Name) -> String {
    let text = presentation(name);
    if text.len() <= MAX_STORED {
        return text;
    }
    let mut labels = kept(name);
    labels.push(CUT.to_owned());
    labels.reverse();
    labels.join(".")
}

/// [`reversed`] for the database, with the same labels as [`stored`]. What is kept is
/// the end of the name, so searching for everything under a domain still works.
pub fn stored_reversed(name: &Name) -> String {
    let text = reversed(name);
    if text.len() <= MAX_STORED {
        return text;
    }
    let mut labels = kept(name);
    labels.push(CUT.to_owned());
    labels.join(".")
}

/// The last labels, as many as fit, the last one first.
fn kept(name: &Name) -> Vec<String> {
    let mut left = MAX_STORED - CUT.len();
    name.iter()
        .rev()
        .map(|label| join(std::iter::once(label)))
        .take_while(|label| match left.checked_sub(label.len() + 1) {
            Some(rest) => {
                left = rest;
                true
            }
            None => false,
        })
        .collect()
}

/// The address to record: as it is, or shortened to its network.
pub fn client(address: IpAddr, anonymise: bool) -> IpAddr {
    match address.to_canonical() {
        address if !anonymise => address,
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from_bits(v4.to_bits() & (u32::MAX << 8))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 80))),
    }
}

/// `A`, `HTTPS`, or `TYPE65400` for a type without a name (RFC 3597 section 5).
pub fn record_type(record_type: RecordType) -> String {
    match record_type {
        RecordType::Unknown(code) => format!("TYPE{code}"),
        known => known.to_string(),
    }
}

/// `NOERROR`, or `RCODE9` for a code that we never send ourselves.
pub fn response_code(code: ResponseCode) -> String {
    match code {
        ResponseCode::NoError => "NOERROR",
        ResponseCode::FormErr => "FORMERR",
        ResponseCode::ServFail => "SERVFAIL",
        ResponseCode::NXDomain => "NXDOMAIN",
        ResponseCode::NotImp => "NOTIMP",
        ResponseCode::Refused => "REFUSED",
        other => return format!("RCODE{}", u16::from(other)),
    }
    .to_owned()
}

/// What the client speaks: `udp`, `tcp`, `dot` or `doh`.
pub fn transport(transport: Transport) -> &'static str {
    match transport {
        Transport::Udp => "udp",
        Transport::Tcp => "tcp",
        Transport::Dot => "dot",
        Transport::Doh => "doh",
    }
}

/// What carries that: `udp` or `tcp`.
pub fn transport_layer(transport: Transport) -> &'static str {
    match transport {
        Transport::Udp => "udp",
        Transport::Tcp | Transport::Dot | Transport::Doh => "tcp",
    }
}

/// The same words as in the metric `cache_lookups`.
pub fn cache(lookup: CacheLookup) -> &'static str {
    match lookup {
        CacheLookup::Hit => "hit",
        CacheLookup::Stale => "stale",
        CacheLookup::Miss => "miss",
        CacheLookup::RememberedFailure => "remembered_failure",
    }
}

/// What validation concluded.
pub fn dnssec(status: DnssecStatus) -> &'static str {
    match status {
        DnssecStatus::Secure => "secure",
        DnssecStatus::Insecure => "insecure",
        DnssecStatus::Bogus => "bogus",
        DnssecStatus::Unchecked => "unchecked",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(labels: &[&[u8]]) -> Name {
        Name::from_labels(labels.iter().copied()).unwrap()
    }

    #[test]
    fn names_are_printable_whatever_they_hold() {
        let cases: [(&[&[u8]], &str, &str); 7] = [
            (&[], ".", ""),
            (
                &[b"www", b"example", b"com"],
                "www.example.com",
                "com.example.www",
            ),
            (&[b"_sip-1", b"test"], "_sip-1.test", "test._sip-1"),
            // A dot inside a label is not a separator.
            (&[b"a.b", b"test"], r"a\.b.test", r"test.a\.b"),
            (
                &[b"\0\n\x7f \xff\xc3\xa9", b"x"],
                r"\000\010\127\032\255\195\169.x",
                r"x.\000\010\127\032\255\195\169",
            ),
            (&[br#"'";\"#, b"x"], r#"'\"\;\\.x"#, r#"x.'\"\;\\"#),
            (&[b"%_*<b>", b"x"], "%_*<b>.x", "x.%_*<b>"),
        ];
        for (labels, forward, backward) in cases {
            let name = name(labels);
            assert_eq!(presentation(&name), forward);
            assert_eq!(reversed(&name), backward);
        }
    }

    #[test]
    fn the_longest_name_has_a_bounded_text() {
        let label = [0; 63];
        let name = name(&[&label, &label, &label, &label[..61]]);
        let text = presentation(&name);
        assert_eq!(text.len(), 250 * 4 + 3);
        assert!(text.bytes().all(|byte| byte.is_ascii_graphic()));
    }

    #[test]
    fn only_names_that_are_no_host_names_are_cut() {
        // As long as a host name can be.
        let (plain, short) = ([b'a'; 63], [b'b'; 61]);
        let longest = name(&[&short, &plain, &plain, &plain]);
        assert_eq!(stored(&longest).len(), 253);
        assert_eq!(stored(&longest), presentation(&longest));
        assert_eq!(stored_reversed(&longest), reversed(&longest));

        let odd = [0xff; 40];
        let hostile = name(&[b"1", &odd, &odd, b"ads", b"com"]);
        let label = r"\255".repeat(40);
        assert_eq!(stored(&hostile), format!("(cut).{label}.ads.com"));
        assert_eq!(stored_reversed(&hostile), format!("com.ads.{label}.(cut)"));
        // Not even the last label fits.
        let label = [0; 63];
        let hostile = name(&[&label, &label, &label]);
        assert_eq!(stored(&hostile), "(cut)");
        assert_eq!(stored_reversed(&hostile), "(cut)");
        // Somebody who asks for the marker does not get it.
        assert_eq!(stored(&name(&[b"(cut)", b"com"])), r"\(cut\).com");
    }

    #[test]
    fn addresses_are_shortened_only_on_request() {
        for (address, shortened) in [
            ("192.168.1.77", "192.168.1.0"),
            ("::ffff:192.168.1.77", "192.168.1.0"),
            ("2001:db8:1234:5678::9", "2001:db8:1234::"),
        ] {
            let address: IpAddr = address.parse().unwrap();
            assert_eq!(client(address, false), address.to_canonical());
            assert_eq!(client(address, true), shortened.parse::<IpAddr>().unwrap());
        }
    }

    #[test]
    fn unknown_codes_have_a_text_too() {
        assert_eq!(record_type(RecordType::AAAA), "AAAA");
        assert_eq!(record_type(RecordType::Unknown(65_400)), "TYPE65400");
        assert_eq!(response_code(ResponseCode::NXDomain), "NXDOMAIN");
        assert_eq!(response_code(ResponseCode::from(1, 7)), "RCODE23");
    }
}
