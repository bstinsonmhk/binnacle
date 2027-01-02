//! Protection against DNS rebinding.
//!
//! A web page can get its own name to lead to a device in the home, whose address it
//! then reaches from the visitor's browser. So an answer from public DNS that contains
//! an address of a private network is refused, unless the name is exempt.
//!
//! This looks at the finished answer, whether from the cache or not, because the cache
//! must hold what public DNS said: exceptions can change at any time. Only the name
//! that was asked for counts, not those that an alias leads to. A browser ties the page
//! to the first, and a stranger could point an alias at an exempt name.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Mutex,
    time::{Duration, Instant},
};

use hickory_proto::{
    op::ResponseCode,
    rr::{RData, rdata::svcb::SvcParamValue},
};
use ipnet::{Ipv4Net, Ipv6Net};

use super::blocklist::{BlockedAnswer, no_record};
use crate::{
    block::AllowRules,
    dns::{ExtendedError, Question, Reply},
};

/// Networks in which a device at home, or the client itself, can be.
const PRIVATE_V4: [Ipv4Net; 8] = [
    // "This host". On many systems it leads to the machine itself.
    v4([0, 0, 0, 0], 8),
    v4([10, 0, 0, 0], 8),
    v4([100, 64, 0, 0], 10),
    v4([127, 0, 0, 0], 8),
    v4([169, 254, 0, 0], 16),
    v4([172, 16, 0, 0], 12),
    v4([192, 168, 0, 0], 16),
    v4([255, 255, 255, 255], 32),
];

const PRIVATE_V6: [Ipv6Net; 4] = [
    // Unspecified, loopback, and IPv4 addresses in an old form.
    v6(0, 0, 96),
    // Translation of IPv4 within one network (RFC 8215).
    Ipv6Net::new_assert(Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
    v6(0xfc00, 0, 7),
    // Link-local, and site-local as it was before.
    v6(0xfe80, 0, 9),
];

/// Prefixes that are followed by an IPv4 address.
const WITH_V4: [Ipv6Net; 1] = [Ipv6Net::new_assert(
    Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),
    96,
)];

const fn v4(octets: [u8; 4], prefix: u8) -> Ipv4Net {
    let [a, b, c, d] = octets;
    Ipv4Net::new_assert(Ipv4Addr::new(a, b, c, d), prefix)
}

const fn v6(first: u16, second: u16, prefix: u8) -> Ipv6Net {
    Ipv6Net::new_assert(Ipv6Addr::new(first, second, 0, 0, 0, 0, 0, 0), prefix)
}

/// How often the log says that an answer was refused.
const WARNING_INTERVAL: Duration = Duration::from_secs(3600);

/// Refuses private addresses in public answers.
#[derive(Debug)]
pub struct PrivateAnswers {
    exempt: AllowRules,
    ttl: u32,
}

impl Default for PrivateAnswers {
    /// Refuses them for every name.
    fn default() -> Self {
        Self::new(AllowRules::default(), BlockedAnswer::default().ttl)
    }
}

impl PrivateAnswers {
    /// Refuses them for all names but these. Clients keep the refusal for `ttl` seconds.
    pub fn new(exempt: AllowRules, ttl: u32) -> Self {
        Self { exempt, ttl }
    }

    /// What to answer instead, if this reply has to be refused.
    ///
    /// All of it, even if other addresses in it are public: an attack uses both. The
    /// client hears that there is no such record, because with an error it would go on
    /// to ask another server.
    pub(super) fn check(&self, question: &Question, reply: &Reply) -> Option<Reply> {
        let address = reply
            .answers
            .iter()
            .find_map(|record| private_address(&record.data))?;
        if self.exempt.find(&question.name).is_some() {
            return None;
        }
        tracing::debug!(
            name = %question.name,
            record_type = %question.record_type,
            %address,
            "refused an answer with a private address"
        );
        let refused = Reply::empty(ResponseCode::NoError).with_error(ExtendedError::Blocked);
        Some(Reply {
            authorities: vec![no_record(question, self.ttl)],
            ..refused
        })
    }
}

/// The first private address that a client could connect to because of this record.
/// Without allocating, because every public answer comes here.
fn private_address(data: &RData) -> Option<IpAddr> {
    let private = |address: IpAddr| is_private(address).then_some(address);
    let service = match data {
        RData::A(address) => return private(address.0.into()),
        RData::AAAA(address) => return private(address.0.into()),
        RData::HTTPS(https) => &https.0,
        RData::SVCB(service) => service,
        _ => return None,
    };
    service
        .svc_params
        .iter()
        .find_map(|(_, value)| match value {
            SvcParamValue::Ipv4Hint(all) => all.0.iter().find_map(|it| private(it.0.into())),
            SvcParamValue::Ipv6Hint(all) => all.0.iter().find_map(|it| private(it.0.into())),
            _ => None,
        })
}

fn is_private(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => PRIVATE_V4.iter().any(|network| network.contains(&address)),
        IpAddr::V6(address) if WITH_V4.iter().any(|network| network.contains(&address)) => {
            let [.., a, b, c, d] = address.octets();
            is_private(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
        }
        IpAddr::V6(address) => PRIVATE_V6.iter().any(|network| network.contains(&address)),
    }
}

/// Tells the operator now and then that answers are refused. Without the name, because
/// the log does not say what anybody asked for.
#[derive(Debug, Default)]
pub(super) struct Warning(Mutex<Option<Instant>>);

impl Warning {
    pub(super) fn give(&self) {
        let mut last = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_some_and(|last| last.elapsed() < WARNING_INTERVAL) {
            return;
        }
        *last = Some(Instant::now());
        tracing::warn!(
            "refused a public answer with a private address, which can be an attack on devices \
             at home (DNS rebinding); the query log and debug messages have the name, and \
             \"private_answers\" in the seed file permits it; this message comes once an hour \
             at most"
        );
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::{
        DNSClass, Name, Record, RecordType,
        rdata::{
            A, AAAA, CNAME, HTTPS, SVCB, TXT,
            svcb::{Alpn, IpHint, SvcParamKey},
        },
    };

    use super::*;

    #[test]
    fn private_addresses_are_known_in_every_form() {
        for (address, private) in [
            ("0.0.0.0", true),
            ("10.255.0.1", true),
            ("11.0.0.1", false),
            ("100.64.0.1", true),
            ("100.128.0.1", false),
            ("127.0.0.53", true),
            ("169.254.169.254", true),
            ("172.15.255.255", false),
            ("172.31.0.1", true),
            ("172.32.0.1", false),
            ("192.168.178.1", true),
            ("192.169.0.1", false),
            ("255.255.255.255", true),
            ("192.0.2.1", false),
            ("::", true),
            ("::1", true),
            ("::10.0.0.1", true),
            ("::ffff:10.0.0.1", true),
            ("::ffff:8.8.8.8", false),
            ("64:ff9b::192.168.0.1", true),
            ("64:ff9b::8.8.8.8", false),
            ("64:ff9b:1::1", true),
            ("fc00::1", true),
            ("fdff::1", true),
            ("fe80::1", true),
            ("fec0::1", true),
            ("ff02::1", false),
            ("2001:db8::1", false),
            ("2606:4700::1", false),
        ] {
            assert_eq!(is_private(address.parse().unwrap()), private, "{address}");
        }
    }

    fn https(value: SvcParamValue) -> RData {
        let key = match value {
            SvcParamValue::Ipv4Hint(_) => SvcParamKey::Ipv4Hint,
            _ => SvcParamKey::Ipv6Hint,
        };
        RData::HTTPS(HTTPS(SVCB::new(1, Name::root(), vec![(key, value)])))
    }

    #[test]
    fn one_private_address_anywhere_is_enough() {
        let private = A::new(192, 168, 0, 1);
        let public = A::new(192, 0, 2, 1);
        let ula = AAAA::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let alias = RData::CNAME(CNAME("other.example.".parse().unwrap()));
        let text = TXT::try_new([&b"10.0.0.1"[..]].into_iter()).unwrap();
        let hint = |all: Vec<A>| https(SvcParamValue::Ipv4Hint(IpHint(all)));
        let service = |params| RData::SVCB(SVCB::new(1, Name::root(), params));
        let hint_of = |address| {
            let hint = SvcParamValue::Ipv4Hint(IpHint(vec![address]));
            (SvcParamKey::Ipv4Hint, hint)
        };
        let alpn = SvcParamValue::Alpn(Alpn(vec!["h2".to_owned()]));
        let alpn = (SvcParamKey::Alpn, alpn);
        for (data, refused) in [
            (vec![], false),
            (vec![RData::A(public)], false),
            (vec![RData::A(public), RData::A(private)], true),
            (vec![alias.clone(), RData::A(private)], true),
            (vec![alias, RData::A(public)], false),
            (vec![RData::AAAA(ula)], true),
            (vec![hint(vec![public])], false),
            (vec![hint(vec![public, private])], true),
            (
                vec![https(SvcParamValue::Ipv6Hint(IpHint(vec![ula])))],
                true,
            ),
            (vec![service(vec![alpn.clone()])], false),
            (vec![service(vec![alpn, hint_of(private)])], true),
            (vec![RData::TXT(text.clone())], false),
        ] {
            let question = Question {
                name: "www.example.".parse().unwrap(),
                record_type: RecordType::A,
                class: DNSClass::IN,
            };
            let owner = Name::from(&question.name);
            let shown = format!("{data:?}");
            let records = data.into_iter();
            let reply = Reply {
                answers: records
                    .map(|data| Record::from_rdata(owner.clone(), 60, data))
                    .collect(),
                ..Reply::empty(ResponseCode::NoError)
            };
            let check = |rules: &[&str]| {
                let rules = rules.iter().map(|rule| rule.parse().unwrap()).collect();
                PrivateAnswers::new(rules, 7).check(&question, &reply)
            };
            let found = check(&[]);
            assert_eq!(found.is_some(), refused, "{shown}");
            if let Some(found) = found {
                assert!(found.answers.is_empty(), "{shown}");
                assert_eq!(found.response_code, ResponseCode::NoError);
                assert_eq!(found.extended_error, Some(ExtendedError::Blocked));
                assert_eq!(found.authorities[0].ttl, 7);
            }
            assert!(check(&["*.example"]).is_none() && check(&["www.example"]).is_none());
            // The name that the alias leads to does not count.
            assert_eq!(check(&["other.example"]).is_some(), refused, "{shown}");
        }
    }
}
