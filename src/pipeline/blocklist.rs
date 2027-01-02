//! Blocked names.

use std::{collections::BTreeSet, fmt, sync::Arc};

use hickory_proto::{
    op::ResponseCode,
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA, SOA},
    },
};

use super::{Filter, QueryContext, Verdict};
use crate::{
    block::Blocklists,
    dns::{ExtendedError, Question, Reply},
};

/// The name server and mailbox in the SOA record of a blocked name. Nobody can
/// own a name under `invalid`, and this one tells a person what happened.
const SOA_NAME: [&str; 2] = ["blocked", "invalid"];

/// The remaining times in that record. Only secondary servers use them.
const SOA_REFRESH: i32 = 3600;
const SOA_RETRY: i32 = 600;
const SOA_EXPIRE: i32 = 86_400;

/// What clients hear about a blocked name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BlockedForm {
    /// The null address (`0.0.0.0` or `::`) for A and AAAA, and "no such record"
    /// for every other type.
    #[default]
    NullAddress,
    /// "No such name" for every type.
    NxDomain,
}

impl fmt::Display for BlockedForm {
    /// As in the seed file.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NullAddress => "null-address",
            Self::NxDomain => "nxdomain",
        })
    }
}

/// How to answer a query for a blocked name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockedAnswer {
    /// The answer.
    pub form: BlockedForm,
    /// How long clients may keep it, in seconds. Short, so that allowing a name
    /// has an effect soon.
    pub ttl: u32,
}

impl Default for BlockedAnswer {
    fn default() -> Self {
        Self {
            form: BlockedForm::default(),
            ttl: 2,
        }
    }
}

impl BlockedAnswer {
    /// Writes the answer.
    ///
    /// It never claims anything that is not so. It is not authoritative, because
    /// the zone is somebody else's. It was not validated, so AD stays off, and a
    /// client that set DO gets no signatures: there are none. If such a client
    /// validates and the zone is signed, it rejects the answer, and the name is
    /// blocked just the same.
    fn reply(self, question: &Question) -> Reply {
        let name = || Name::from(&question.name);
        let record = |data| Record::from_rdata(name(), self.ttl, data);
        let (response_code, data) = match (self.form, question.record_type) {
            (BlockedForm::NxDomain, _) => (ResponseCode::NXDomain, None),
            (BlockedForm::NullAddress, RecordType::A) => {
                (ResponseCode::NoError, Some(RData::A(A::new(0, 0, 0, 0))))
            }
            (BlockedForm::NullAddress, RecordType::AAAA) => (
                ResponseCode::NoError,
                Some(RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 0))),
            ),
            (BlockedForm::NullAddress, _) => (ResponseCode::NoError, None),
        };
        let mut reply = Reply::empty(response_code).with_error(ExtendedError::Blocked);
        match data {
            Some(data) => reply.answers.push(record(data)),
            None => reply.authorities.push(no_record(question, self.ttl)),
        }
        reply
    }
}

/// The SOA record for an answer that says "no such record" or "no such name" although
/// that is not so.
///
/// Without one, clients would not keep the answer at all (RFC 2308 section 5), and ask
/// again at once. It belongs to the name itself, so that it says nothing about the rest
/// of the zone.
pub(super) fn no_record(question: &Question, ttl: u32) -> Record {
    let nobody = Name::from_labels(SOA_NAME).unwrap_or_default();
    let soa = SOA::new(
        nobody.clone(),
        nobody,
        1,
        SOA_REFRESH,
        SOA_RETRY,
        SOA_EXPIRE,
        ttl,
    );
    Record::from_rdata(Name::from(&question.name), ttl, RData::SOA(soa))
}

/// Answers queries for names that a blocklist matches.
#[derive(Default)]
pub struct Blocklist {
    /// `None` blocks nothing.
    lists: Option<Arc<Blocklists>>,
    /// The labels of those that do not count.
    off: BTreeSet<Arc<str>>,
    answer: BlockedAnswer,
}

impl Blocklist {
    /// Blocks what the lists match, whatever they say at the time of the query.
    pub fn new(lists: Arc<Blocklists>, answer: BlockedAnswer) -> Self {
        Self {
            lists: Some(lists),
            off: BTreeSet::new(),
            answer,
        }
    }

    /// Ignores the lists with these labels.
    pub fn without(mut self, off: BTreeSet<Arc<str>>) -> Self {
        self.off = off;
        self
    }
}

/// Whether queries of this type are answered even if the name is blocked.
///
/// A client that validates needs the keys of a zone, and the hash of them in the
/// zone above, for every name in the zone. If a hosts file lists `example.com`,
/// `www.example.com` must keep working. Neither record leads to a server.
fn is_part_of_the_chain_of_trust(record_type: RecordType) -> bool {
    matches!(record_type, RecordType::DS | RecordType::DNSKEY)
}

impl Filter for Blocklist {
    fn check(&self, context: &mut QueryContext) -> Option<Reply> {
        // Before the lists are asked, so that the query is recorded as an ordinary
        // one and not as if a list had had a say in it.
        if is_part_of_the_chain_of_trust(context.question.record_type) {
            return None;
        }
        let mut matching = self.lists.as_ref()?.matching(&context.question.name);
        matching.retain(|list| !self.off.contains(list));
        if matching.is_empty() {
            return None;
        }
        // Worth knowing for an allowed name too: what would have blocked it?
        context.policy.lists = matching;
        if context.policy.verdict == Verdict::Allowed {
            return None;
        }
        context.policy.verdict = Verdict::Blocked;
        Some(self.answer.reply(&context.question))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use hickory_proto::rr::DNSClass;

    use super::*;
    use crate::{dns::DnssecStatus, dns::QueryFlags, pipeline::Transport};

    const URL: &str = "https://lists.example/ads";
    const LIST: &str = "https://lists.example#ab4ec394";

    fn ask(
        form: BlockedForm,
        name: &str,
        record_type: RecordType,
    ) -> (Option<Reply>, QueryContext) {
        let lists = Blocklists::with_content(&[(URL, "ads.test\n")]);
        ask_lists(&Arc::new(lists), form, name, record_type)
    }

    fn ask_lists(
        lists: &Arc<Blocklists>,
        form: BlockedForm,
        name: &str,
        record_type: RecordType,
    ) -> (Option<Reply>, QueryContext) {
        let stage = Blocklist::new(Arc::clone(lists), BlockedAnswer { form, ttl: 2 });
        let mut context = QueryContext::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Transport::Udp,
            Question {
                name: name.parse().unwrap(),
                record_type,
                class: DNSClass::IN,
            },
            QueryFlags::default(),
        );
        (stage.check(&mut context), context)
    }

    #[test]
    fn address_queries_get_the_null_address_and_others_nothing() {
        for record_type in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::HTTPS,
            RecordType::TXT,
            // Also about DNSSEC, but nobody needs to ask for these.
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::CDS,
            RecordType::CDNSKEY,
            RecordType::Unknown(4711),
        ] {
            let (reply, context) = ask(BlockedForm::NullAddress, "www.ads.test.", record_type);
            let reply = reply.unwrap();
            assert_eq!(context.policy.verdict, Verdict::Blocked);
            assert_eq!(context.policy.lists, [LIST.into()]);
            assert_eq!(reply.response_code, ResponseCode::NoError);
            assert_eq!(reply.extended_error, Some(ExtendedError::Blocked));
            assert_eq!(reply.dnssec, DnssecStatus::Unchecked);
            assert!(!reply.authoritative);
            let addresses: Vec<IpAddr> = reply
                .answers
                .iter()
                .filter_map(|record| record.data.ip_addr())
                .collect();
            let expected: &[IpAddr] = match record_type {
                RecordType::A => &[Ipv4Addr::UNSPECIFIED.into()],
                RecordType::AAAA => &[Ipv6Addr::UNSPECIFIED.into()],
                _ => &[],
            };
            assert_eq!(addresses, expected, "{record_type}");
            assert_eq!(reply.answers.len(), expected.len());
            assert_eq!(reply.authorities.is_empty(), !expected.is_empty());
            for record in reply.answers.iter().chain(&reply.authorities) {
                assert_eq!(record.ttl, 2);
                assert_eq!(record.name, "www.ads.test.".parse().unwrap());
            }
        }
    }

    #[test]
    fn the_chain_of_trust_passes_whatever_the_format() {
        for format in ["auto", "hosts", "domains"] {
            let source = format!("{format}={URL}");
            let lists = Blocklists::with_content(&[(&source, "0.0.0.0 ads.test\n")]);
            let lists = Arc::new(lists);
            for form in [BlockedForm::NullAddress, BlockedForm::NxDomain] {
                for name in ["ads.test.", "www.ads.test."] {
                    for record_type in [RecordType::DS, RecordType::DNSKEY] {
                        let (reply, context) = ask_lists(&lists, form, name, record_type);
                        assert!(reply.is_none(), "{format} {name} {record_type}");
                        assert_eq!(context.policy, super::super::PolicyMatch::default());
                    }
                }
                // The control.
                let (reply, _) = ask_lists(&lists, form, "ads.test.", RecordType::A);
                assert!(reply.is_some(), "{format}");
            }
        }
    }

    #[test]
    fn a_missing_name_carries_an_soa_that_expires_as_soon() {
        for record_type in [RecordType::A, RecordType::TXT] {
            let (reply, _) = ask(BlockedForm::NxDomain, "ads.test.", record_type);
            let reply = reply.unwrap();
            assert_eq!(reply.response_code, ResponseCode::NXDomain);
            assert!(reply.answers.is_empty());
            let [soa] = &reply.authorities[..] else {
                panic!("{reply:?}")
            };
            let RData::SOA(data) = &soa.data else {
                panic!("{soa}")
            };
            assert_eq!((soa.ttl, data.minimum), (2, 2));
        }
    }

    #[test]
    fn other_names_pass() {
        let (reply, context) = ask(BlockedForm::NullAddress, "test.", RecordType::A);
        assert!(reply.is_none());
        assert_eq!(context.policy, super::super::PolicyMatch::default());
    }
}
