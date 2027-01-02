//! [`HickoryResolver`] against [`Internet`]: real sockets, real signatures.

use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use hickory_proto::{
    dnssec::{
        Algorithm, Proof, PublicKeyBuf,
        rdata::{DNSKEY, DNSSECRData, RRSIG},
    },
    op::{Message, Query, ResponseCode},
    rr::{DNSClass, Name, RData, Record, RecordType, rdata},
};
use hickory_resolver::{
    net::{DnsError, NetError},
    recursor::RecursorError,
};
use tokio::time::timeout;

use super::{
    ResolveCounts, ResolveError, ResolveStats, Resolver,
    fake::{Fate, Internet, Mood, TTL, Zone, a, cname, name},
    guard::{MAX_UPSTREAM_QUERIES, Usage},
    recursor::HickoryResolver,
};
use crate::dns::{DnssecStatus, Question, Reply};

const A: RecordType = RecordType::A;
const AAAA: RecordType = RecordType::AAAA;

struct Lab {
    internet: Internet,
    resolver: HickoryResolver,
}

impl Lab {
    /// The root, a signed `test.`, and the given zones below it.
    async fn new(leaves: impl IntoIterator<Item = Zone>) -> Self {
        let mut zones = vec![Zone::signed("."), Zone::signed("test.")];
        zones.extend(leaves);
        Self::with_zones(zones).await
    }

    async fn with_zones(zones: Vec<Zone>) -> Self {
        let internet = Internet::start(zones).await;
        let resolver = HickoryResolver::new(&internet.config()).unwrap();
        Self { internet, resolver }
    }

    async fn ask(&self, name: &str, record_type: RecordType) -> Result<Reply, ResolveError> {
        self.resolver
            .resolve(&question(name, record_type), &unread())
            .await
    }

    /// A summary for comparisons: code, status and addresses.
    async fn verdict(&self, name: &str, record_type: RecordType) -> String {
        match self.ask(name, record_type).await {
            Ok(reply) => {
                let addresses = reply.answers.iter().filter(|r| r.data.ip_addr().is_some());
                let (code, count) = (reply.response_code, addresses.count());
                format!("{:?} {code:?} {count}", reply.dnssec)
            }
            Err(error) => format!("{error:?}"),
        }
    }
}

fn question(name: &str, record_type: RecordType) -> Question {
    Question {
        name: name.parse::<Name>().unwrap().into(),
        record_type,
        class: DNSClass::IN,
    }
}

/// For tests that do not look at the statistics.
fn unread() -> Arc<ResolveStats> {
    Arc::default()
}

fn types(records: &[Record]) -> Vec<RecordType> {
    records.iter().map(Record::record_type).collect()
}

/// A leaf zone with one of everything.
fn leaf(zone: Zone) -> Zone {
    let origin = zone.origin.to_string();
    let at = |label: &str| format!("{label}.{origin}");
    zone.with(a(&at("www"), 1))
        .with(cname(&at("alias"), &at("www")))
        .with(cname(&at("c1"), &at("c2")))
        .with(cname(&at("c2"), &at("www")))
        .with(cname(&at("tonx"), &at("nope")))
        .with(a(&at("*.wild"), 2))
        .with(cname(&at("towild"), &at("x.wild")))
        .with(cname(&at("*.wc"), &at("www")))
        .with(a(&at("real.wc"), 3))
        .with(cname(&at("tosigned"), "www.signed.test."))
        .with(cname(&at("toplain"), "www.plain.test."))
}

async fn valid() -> Lab {
    Lab::new([
        leaf(Zone::signed("signed.test.")),
        leaf(Zone::unsigned("plain.test.")),
    ])
    .await
}

// ------------------------------------------------------------ what is valid

#[tokio::test]
async fn valid_names_get_the_right_answer_and_status() {
    let lab = valid().await;
    for (name, record_type, expected) in [
        ("www.signed.test.", A, "Secure NoError 1"),
        ("www.signed.test.", AAAA, "Secure NoError 0"),
        ("nope.signed.test.", A, "Secure NXDomain 0"),
        ("wc.signed.test.", A, "Secure NoError 0"), // empty non-terminal
        ("nope.test.", A, "Secure NXDomain 0"),
        ("signed.test.", RecordType::DS, "Secure NoError 0"),
        ("signed.test.", RecordType::DNSKEY, "Secure NoError 0"),
        ("plain.test.", RecordType::DS, "Secure NoError 0"), // proven absent
        (".", RecordType::NS, "Secure NoError 0"),
        (".", RecordType::DS, "Secure NoError 0"),
        ("www.plain.test.", A, "Insecure NoError 1"),
        ("www.plain.test.", AAAA, "Insecure NoError 0"),
        ("nope.plain.test.", A, "Insecure NXDomain 0"),
        // Aliases, with and without what they lead to.
        ("alias.signed.test.", A, "Secure NoError 1"),
        ("alias.signed.test.", AAAA, "Secure NoError 0"),
        ("alias.signed.test.", RecordType::HTTPS, "Secure NoError 0"),
        ("alias.signed.test.", RecordType::CNAME, "Secure NoError 0"),
        ("c1.signed.test.", A, "Secure NoError 1"),
        ("c1.signed.test.", AAAA, "Secure NoError 0"),
        ("tonx.signed.test.", A, "Secure NXDomain 0"),
        ("alias.plain.test.", A, "Insecure NoError 1"),
        ("alias.plain.test.", AAAA, "Insecure NoError 0"),
        ("tonx.plain.test.", A, "Insecure NXDomain 0"),
        // The weakest zone on the way decides.
        ("toplain.signed.test.", A, "Insecure NoError 1"),
        ("toplain.signed.test.", AAAA, "Insecure NoError 0"),
        ("tosigned.plain.test.", A, "Insecure NoError 1"),
        ("tosigned.plain.test.", AAAA, "Insecure NoError 0"),
        // Wildcards.
        ("x.wild.signed.test.", A, "Secure NoError 1"),
        ("x.y.wild.signed.test.", A, "Secure NoError 1"),
        ("x.wild.signed.test.", AAAA, "Secure NoError 0"),
        ("towild.signed.test.", A, "Secure NoError 1"),
        ("towild.signed.test.", AAAA, "Secure NoError 0"),
        ("x.wc.signed.test.", A, "Secure NoError 1"),
        ("x.wc.signed.test.", AAAA, "Secure NoError 0"),
        ("q.real.wc.signed.test.", A, "Secure NXDomain 0"),
        ("x.wild.plain.test.", A, "Insecure NoError 1"),
    ] {
        assert_eq!(
            lab.verdict(name, record_type).await,
            expected,
            "{name} {record_type}"
        );
    }
}

#[tokio::test]
async fn replies_carry_the_alias_chain_and_the_denial() {
    use RecordType::{CNAME, NSEC, RRSIG, SOA};
    let lab = valid().await;

    let reply = lab.ask("c1.signed.test.", A).await.unwrap();
    assert_eq!(
        types(&reply.answers),
        [CNAME, RRSIG, CNAME, RRSIG, A, RRSIG]
    );
    let owners: Vec<String> = reply.answers.iter().map(|r| r.name.to_string()).collect();
    let [c1, c2, www] = ["c1.signed.test.", "c2.signed.test.", "www.signed.test."];
    assert_eq!(owners, [c1, c1, c2, c2, www, www], "in order and lowercase");
    assert_eq!(reply.authorities, vec![]);
    assert!(!reply.authoritative);

    let reply = lab.ask("alias.signed.test.", AAAA).await.unwrap();
    assert_eq!(types(&reply.answers), [CNAME, RRSIG]);
    assert_eq!(reply.authorities[0].record_type(), SOA);
    assert!(types(&reply.authorities).contains(&NSEC));

    // The second time it comes out of Hickory's cache.
    for _ in 0..2 {
        let reply = lab.ask("tonx.plain.test.", A).await.unwrap();
        assert_eq!(types(&reply.answers), [CNAME]);
        assert_eq!(types(&reply.authorities), [SOA]);
    }

    // The wildcard's denial is for clients that validate.
    let reply = lab.ask("x.wild.signed.test.", A).await.unwrap();
    assert_eq!(types(&reply.authorities), [NSEC, RRSIG]);
}

#[tokio::test]
async fn an_aliased_answer_keeps_its_ttl() {
    let lab = valid().await;
    for name in ["alias.signed.test.", "toplain.signed.test."] {
        let reply = lab.ask(name, A).await.unwrap();
        let ttls: Vec<u32> = reply.answers.iter().map(|record| record.ttl).collect();
        assert!(ttls.iter().all(|ttl| *ttl + 5 >= TTL), "{name}: {ttls:?}");
    }
}

#[tokio::test]
async fn question_case_does_not_reach_the_reply() {
    let lab = valid().await;
    let reply = lab.ask("www.signed.test.", A).await.unwrap();
    assert!(
        reply
            .answers
            .iter()
            .all(|r| r.name.to_string() == "www.signed.test.")
    );
}

// ------------------------------------------------------------ what is not

/// Says whether a query is one that an attack on `target` should touch. NS and DS
/// queries are left alone so that the attack reaches the validator.
fn hits(query: &Query, target: &str) -> bool {
    let probe = matches!(query.query_type(), RecordType::NS | RecordType::DS);
    *query.name() == name(target) && !probe
}

#[tokio::test]
async fn forged_answers_are_bogus_and_never_silent() {
    // A changed address under the old signature.
    let lab = Lab::new([
        leaf(Zone::signed("signed.test.")).tamper(|query, _, reply| {
            if hits(query, "www.signed.test.") && query.query_type() == A {
                reply.answers[0].data = a("x.", 66).data;
            }
        }),
    ])
    .await;
    for name in ["www.signed.test.", "alias.signed.test."] {
        assert_eq!(lab.verdict(name, A).await, "Bogus NoError 1", "{name}");
    }

    // No signature at all.
    let lab = Lab::new([leaf(Zone::signed("signed.test.")).tamper(|_, _, reply| {
        reply
            .answers
            .retain(|r| r.record_type() != RecordType::RRSIG);
    })])
    .await;
    assert_eq!(lab.verdict("www.signed.test.", A).await, "Bogus NoError 1");
}

#[tokio::test]
async fn unproven_denials_are_bogus() {
    let lab = Lab::new([leaf(Zone::signed("signed.test.")).tamper(|_, _, reply| {
        let proof = |r: &Record| r.record_type() == RecordType::NSEC;
        reply.authorities.retain(|record| !proof(record));
    })])
    .await;
    for (name, record_type) in [
        ("nope.signed.test.", A),
        ("www.signed.test.", AAAA),
        ("alias.signed.test.", AAAA),
        ("tonx.signed.test.", A),
    ] {
        let reply = lab.ask(name, record_type).await.unwrap();
        assert_eq!(reply.dnssec, DnssecStatus::Bogus, "{name}");
    }
}

#[tokio::test]
async fn a_wrong_trust_anchor_makes_everything_bogus() {
    let lab = valid().await;
    let other = Internet::start(vec![Zone::signed(".")]).await;
    let mut config = lab.internet.config();
    config.trust_anchor = other.config().trust_anchor;
    let resolver = HickoryResolver::new(&config).unwrap();
    let reply = resolver
        .resolve(&question("www.signed.test.", A), &unread())
        .await;
    assert_eq!(reply.unwrap().dnssec, DnssecStatus::Bogus);
}

/// The verifier's `junkunsigned`: the target's denial is replaced by one unrelated
/// record. Hickory drops that record and calls the lone CNAME secure.
fn junkunsigned() -> Zone {
    leaf(Zone::signed("signed.test.")).tamper(|query, _, reply| {
        if hits(query, "www.signed.test.") {
            reply.answers = vec![a("junk.signed.test.", 66)];
            reply.authorities.clear();
        }
    })
}

/// The verifier's `deepwild`: `*.wc` is applied below `real.wc`, which stops it.
fn deepwild(junk_nsec3: bool) -> Zone {
    leaf(Zone::signed("signed.test.")).tamper(move |query, zone, reply| {
        if hits(query, "q.real.wc.signed.test.") {
            let alias = cname("*.wc.signed.test.", "www.signed.test.");
            reply.metadata.response_code = ResponseCode::NoError;
            reply.answers = zone.sign(vec![alias], Some(query.name()));
            reply.authorities = zone.nsec(query.name());
            if junk_nsec3 {
                let junk = rdata::NULL::with(vec![1, 0, 0, 0, 0, 0]);
                let data = RData::Unknown {
                    code: RecordType::NSEC3,
                    rdata: junk,
                };
                let owner = name("0123456789abcdefghijklmnopqrstuv.signed.test.");
                reply.add_authority(Record::from_rdata(owner, TTL, data));
            }
        }
    })
}

#[tokio::test]
async fn attacks_that_hickory_accepts_are_bogus_here() {
    let lab = Lab::new([junkunsigned()]).await;
    let error = lab.ask("alias.signed.test.", AAAA).await.unwrap_err();
    assert_eq!(error, ResolveError::Bogus);

    // An unvalidated NSEC3 record must not switch the NSEC check off either.
    for junk_nsec3 in [false, true] {
        let lab = Lab::new([deepwild(junk_nsec3)]).await;
        for record_type in [A, AAAA, RecordType::CNAME] {
            let reply = lab.ask("q.real.wc.signed.test.", record_type).await;
            let refused = match &reply {
                Ok(reply) => reply.dnssec == DnssecStatus::Bogus,
                Err(error) => *error == ResolveError::Bogus,
            };
            assert!(refused, "{record_type}, {junk_nsec3}: {reply:?}");
        }
    }
}

/// If this fails after an upgrade, Hickory fixed something: see whether
/// `resolve::chase` is still needed.
#[tokio::test]
async fn plain_hickory_still_needs_chase() {
    async fn plain(lab: &Lab, asked: &str, kind: RecordType) -> Result<Vec<Proof>, Proof> {
        let usage = Arc::new(Usage::default());
        match lab.resolver.ask(name(asked), kind, &usage).await {
            Ok(message) => Ok(message.answers.iter().map(|record| record.proof).collect()),
            Err(RecursorError::Net(NetError::Dns(DnsError::Nsec { proof, .. }))) => Err(proof),
            Err(error) => panic!("{error:?}"),
        }
    }
    let lab = valid().await;
    // Valid, but called bogus.
    for (name, kind) in [
        ("alias.signed.test.", AAAA),
        ("tonx.signed.test.", A),
        ("toplain.signed.test.", AAAA),
        ("x.wild.signed.test.", A),
    ] {
        assert_eq!(plain(&lab, name, kind).await, Err(Proof::Bogus), "{name}");
    }
    // Bogus, but called secure.
    let secure = Ok(vec![Proof::Secure; 2]);
    let lab = Lab::new([junkunsigned()]).await;
    assert_eq!(plain(&lab, "alias.signed.test.", AAAA).await, secure);
    let lab = Lab::new([deepwild(false)]).await;
    let deep = plain(&lab, "q.real.wc.signed.test.", RecordType::CNAME).await;
    assert_eq!(deep, secure);
}

#[tokio::test]
async fn signatures_can_be_asked_for_but_are_never_secure() {
    let signed = leaf(Zone::signed("signed.test."));
    let records = signed.sign(vec![a("www.signed.test.", 1)], None);
    let lab = Lab::new([signed.with(records[1].clone())]).await;
    let reply = lab.ask("www.signed.test.", RecordType::RRSIG).await;
    let reply = reply.unwrap();
    assert!(types(&reply.answers).contains(&RecordType::RRSIG));
    assert_eq!(reply.dnssec, DnssecStatus::Insecure);
}

#[tokio::test]
async fn names_in_data_keep_their_case_but_not_ours() {
    for zone in [Zone::signed("mixed.test."), Zone::unsigned("mixed.test.")] {
        // Parsing a string would make it lowercase.
        let target = Name::from_ascii("Some.OthEr.mixed.test.").unwrap();
        let mut odd = cname("odd.mixed.test.", ".");
        odd.data = RData::CNAME(rdata::CNAME(target));
        let zone = leaf(zone).with(odd);
        let lab = Lab::new([zone]).await;
        for index in 0..8 {
            // Each is a new question, so that a new random case is sent.
            let owner = format!("x{index}.wc.mixed.test.");
            let reply = lab.ask(&owner, RecordType::CNAME).await.unwrap();
            assert_eq!(reply.answers[0].data.to_string(), "www.mixed.test.");
            let reply = lab.ask(&format!("nope{index}.mixed.test."), A).await;
            for record in reply.unwrap().authorities {
                let text = format!("{} {}", record.name, record.data);
                let is_soa = record.record_type() == RecordType::SOA;
                assert!(!is_soa || text == text.to_lowercase(), "{text}");
            }
        }
        let reply = lab.ask("odd.mixed.test.", RecordType::CNAME).await.unwrap();
        assert_eq!(reply.answers[0].data.to_string(), "Some.OthEr.mixed.test.");
    }
}

/// Clients that disabled checking get to see these.
#[tokio::test]
async fn bogus_denials_are_kept_and_marked() {
    let zone = leaf(Zone::signed("signed.test.")).tamper(|query, _, reply| {
        // The chain of trust stays intact.
        if !matches!(query.query_type(), RecordType::DNSKEY | RecordType::NS) {
            reply
                .authorities
                .retain(|record| !record.record_type().is_dnssec());
        }
    });
    let lab = Lab::new([zone]).await;
    for (name, kind, expected, aliases) in [
        ("nope.signed.test.", A, ResponseCode::NXDomain, 0),
        ("www.signed.test.", AAAA, ResponseCode::NoError, 0),
        ("alias.signed.test.", AAAA, ResponseCode::NoError, 1),
        ("tonx.signed.test.", A, ResponseCode::NXDomain, 1),
    ] {
        let reply = lab.ask(name, kind).await;
        let reply = reply.unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(reply.dnssec, DnssecStatus::Bogus, "{name}");
        assert_eq!(reply.response_code, expected, "{name}");
        let kinds = types(&reply.answers);
        let found = kinds.iter().filter(|kind| **kind == RecordType::CNAME);
        assert_eq!(found.count(), aliases, "{name}");
        assert_eq!(types(&reply.authorities)[0], RecordType::SOA, "{name}");
    }
}

#[tokio::test]
async fn records_of_another_class_are_the_servers_fault() {
    let zone = leaf(Zone::unsigned("plain.test.")).tamper(|query, _, reply| {
        if hits(query, "www.plain.test.") {
            reply.answers[0].dns_class = DNSClass::CH;
        }
    });
    let lab = Lab::new([zone]).await;
    let error = lab.ask("www.plain.test.", A).await.unwrap_err();
    assert_eq!(error, ResolveError::Upstream(ResponseCode::FormErr));
}

/// Zones shaped like the ones above `2001:4860:4860::8888`. `refuses` lets the last
/// server refuse questions about names above its zone, although the zone was
/// delegated to it from further up.
fn reverse(refuses: bool) -> (Vec<Zone>, String) {
    let owner = "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.";
    let at = |labels: u8| name(owner).trim_to(labels.into()).to_string();
    let pointer = RData::PTR(rdata::PTR(name("dns.test.")));
    let last = Zone::unsigned(&at(14)).with(Record::from_rdata(name(owner), TTL, pointer));
    let top = last.origin.clone();
    let middle = Zone::unsigned(&at(10)).tamper(move |query, _, reply| {
        if refuses && !top.zone_of(query.name()) {
            reply.answers.clear();
            reply.authorities.clear();
            reply.metadata.authoritative = false;
            reply.metadata.response_code = ResponseCode::Refused;
        }
    });
    let zones = vec![
        Zone::signed("."),
        Zone::signed("arpa."),
        Zone::signed("ip6.arpa."),
        Zone::signed(&at(8)),
        middle,
        last,
    ];
    (zones, owner.to_owned())
}

#[tokio::test]
async fn ipv6_reverse_names_take_few_questions() {
    for refuses in [false, true] {
        let (zones, owner) = reverse(refuses);
        let lab = Lab::with_zones(zones).await;
        let reply = lab.ask(&owner, RecordType::PTR).await.unwrap();
        assert_eq!(types(&reply.answers), [RecordType::PTR]);
        assert_eq!(reply.dnssec, DnssecStatus::Insecure);
        let log = lab.internet.take_log();
        assert!(log.len() <= 40, "{refuses}: {} {log:#?}", log.len());
        let missing = owner.replacen('8', "9", 1);
        let reply = lab.ask(&missing, RecordType::PTR).await.unwrap();
        assert_eq!(reply.response_code, ResponseCode::NXDomain);
        assert!(lab.internet.take_log().len() <= 20);
    }
}

/// How servers of unsigned zones answer questions that only resolvers ask.
#[derive(Clone, Copy, Debug)]
enum Habit {
    Correct,
    /// Answers for the child zone, which it also has.
    ChildSide,
    Refuses,
    Empty,
    NxDomain,
    BareNxDomain,
    /// Predates DNSSEC, and refers to the child as for any other type.
    Refers,
    /// Has one answer to everything.
    Parrot,
}

impl Habit {
    fn apply(self, child: &str, reply: &mut Message) {
        if matches!(self, Self::Correct) {
            return;
        }
        reply.answers.clear();
        reply.authorities.clear();
        reply.additionals.clear();
        reply.metadata.response_code = match self {
            Self::Refuses => ResponseCode::Refused,
            Self::NxDomain | Self::BareNxDomain => ResponseCode::NXDomain,
            _ => ResponseCode::NoError,
        };
        reply.metadata.authoritative = !matches!(self, Self::Refuses | Self::Empty);
        if matches!(self, Self::ChildSide | Self::NxDomain) {
            reply.authorities = Zone::unsigned(child).soa();
        }
        if matches!(self, Self::Refers) {
            reply.metadata.authoritative = false;
            let server = RData::NS(rdata::NS(name(&format!("ns0.{child}"))));
            reply.authorities = vec![Record::from_rdata(name(child), TTL, server)];
        }
        if matches!(self, Self::Parrot) {
            reply.answers = vec![a(&reply.queries[0].name().to_string(), 9)];
        }
    }
}

/// `a.b.sub.plain.test.`, where the server of `plain.test.` also has `sub`.
#[tokio::test]
async fn nested_unsigned_zones_are_insecure_whatever_their_servers_say() {
    use Habit::{BareNxDomain, ChildSide, Correct, Empty, NxDomain, Parrot, Refers, Refuses};
    let mut failed = Vec::new();
    for ds in [
        Correct,
        ChildSide,
        Refuses,
        Empty,
        NxDomain,
        BareNxDomain,
        Refers,
        Parrot,
    ] {
        for ns in [Correct, Refuses, Empty, NxDomain, BareNxDomain, Parrot] {
            let zone = Zone::unsigned("plain.test.").tamper(move |query, _, reply| {
                if query.query_type() == RecordType::DS && *query.name() == name("sub.plain.test.")
                {
                    ds.apply("sub.plain.test.", reply);
                }
            });
            let sub = Zone::unsigned("sub.plain.test.").with(a("a.b.sub.plain.test.", 1));
            let sub = sub.tamper(move |query, _, reply| match query.query_type() {
                RecordType::NS => ns.apply("sub.plain.test.", reply),
                RecordType::DS => ds.apply("sub.plain.test.", reply),
                _ => {}
            });
            let lab = Lab::new([zone, sub]).await;
            let verdict = lab.verdict("a.b.sub.plain.test.", A).await;
            let sent = lab.internet.take_log().len();
            if verdict != "Insecure NoError 1" || sent > 40 {
                failed.push(format!("DS {ds:?}, NS {ns:?}: {verdict}, {sent} queries"));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

#[tokio::test]
async fn alias_loops_end() {
    let lab = Lab::new([Zone::signed("signed.test.")
        .with(cname("a.signed.test.", "b.signed.test."))
        .with(cname("b.signed.test.", "a.signed.test."))])
    .await;
    let error = lab.ask("a.signed.test.", A).await.unwrap_err();
    assert!(matches!(error, ResolveError::LimitExceeded(_)), "{error}");
}

#[tokio::test]
async fn questions_that_are_not_for_recursion_are_refused() {
    let lab = Lab::new([]).await;
    for kind in [RecordType::ANY, RecordType::AXFR, RecordType::OPT] {
        assert!(lab.ask("test.", kind).await.is_err(), "{kind}");
    }
    let mut chaos = question("version.bind.", RecordType::TXT);
    chaos.class = DNSClass::CH;
    assert!(lab.resolver.resolve(&chaos, &unread()).await.is_err());
    assert!(lab.internet.take_log().is_empty());
}

// ------------------------------------------------------------ bounds

/// A normal answer padded with unsigned records, each of which costs Hickory at
/// least one query to classify.
fn padded(records: usize) -> Zone {
    pad(Zone::unsigned("plain.test."), records)
}

fn pad(zone: Zone, records: usize) -> Zone {
    let zone = zone.with(a("www.plain.test.", 1));
    zone.tamper(move |query, _, reply| {
        if hits(query, "www.plain.test.") {
            for index in 0..records {
                reply.add_answer(a(&format!("x{index}.plain.test."), 9));
            }
        }
    })
}

#[tokio::test]
async fn one_question_cannot_cause_more_than_the_budget() {
    let lab = Lab::new([padded(400)]).await;
    let verdict = lab.verdict("www.plain.test.", A).await;
    assert_eq!(verdict, "LimitExceeded(\"upstream queries\")");
    let sent = lab.internet.take_log().len();
    assert!(sent <= MAX_UPSTREAM_QUERIES as usize, "{sent}");
    assert!(
        sent > 100,
        "the attack no longer works, so this tests nothing: {sent}"
    );

    // Running out must not make a signed zone look unsigned.
    let signed = Lab::new([pad(Zone::signed("plain.test."), 400)]).await;
    let verdict = signed.verdict("www.plain.test.", A).await;
    assert!(!verdict.starts_with("Insecure"), "{verdict}");

    // The budget is per question, not for ever.
    assert_eq!(
        lab.verdict("test.", RecordType::SOA).await,
        "Secure NoError 0"
    );
}

#[tokio::test]
async fn replies_with_too_many_records_are_dropped() {
    let lab = Lab::new([padded(600)]).await;
    let error = lab.ask("www.plain.test.", A).await.unwrap_err();
    assert_eq!(
        error,
        ResolveError::LimitExceeded("records per reply".into())
    );
    assert!(lab.internet.take_log().len() < 30);
}

#[tokio::test]
async fn a_broken_server_does_not_stop_the_next_one() {
    let broken = [
        ResponseCode::Refused,
        ResponseCode::ServFail,
        ResponseCode::NotImp,
        ResponseCode::FormErr,
    ];
    // The recursor tries new servers in random order, so repeat.
    for mood in broken.map(Mood::Fails).into_iter().chain([Mood::Lost]) {
        for _ in 0..4 {
            let zone = leaf(Zone::signed("signed.test.")).servers(&[mood.clone(), Mood::Healthy]);
            let lab = Lab::new([zone]).await;
            let verdict = lab.verdict("www.signed.test.", A).await;
            assert_eq!(verdict, "Secure NoError 1", "{mood:?}");
        }
    }
}

#[tokio::test]
async fn a_lame_server_does_not_stop_the_next_one() {
    for signed in [true, false] {
        for _ in 0..4 {
            let zone = if signed { Zone::signed } else { Zone::unsigned };
            let lame = Mood::Fails(ResponseCode::NoError);
            let zone = leaf(zone("lame.test.")).servers(&[lame, Mood::Healthy]);
            let lab = Lab::new([zone]).await;
            let verdict = lab.verdict("www.lame.test.", A).await;
            assert!(verdict.ends_with("ecure NoError 1"), "{verdict}");
        }
    }
    // Nothing but lame servers. An empty reply proves nothing in a signed zone.
    let lame = [Mood::Fails(ResponseCode::NoError)];
    let lab = Lab::new([
        Zone::unsigned("plain.test.").servers(&lame),
        Zone::signed("signed.test.").servers(&lame),
    ])
    .await;
    let verdict = lab.verdict("www.plain.test.", A).await;
    assert_eq!(verdict, "Insecure NoError 0");
    let verdict = lab.verdict("www.signed.test.", A).await;
    assert_eq!(verdict, "Bogus NoError 0");
}

/// As at types.wb.sidnlabs.nl: one of the listed servers only has the parent zone.
/// Which one is asked first is random, for each kind of question.
#[tokio::test]
async fn a_server_without_the_zone_does_not_stop_the_next_one() {
    for (make, status) in [
        (Zone::signed as fn(&str) -> Zone, "Secure"),
        (Zone::unsigned, "Insecure"),
    ] {
        for _ in 0..12 {
            let zone = leaf(make("lame.test.")).servers(&[Mood::Lame, Mood::Healthy]);
            let below = leaf(make("below.lame.test."));
            let lab = Lab::new([zone, below]).await;
            for (name, kind, expected) in [
                ("www.lame.test.", A, "NoError 1"),
                ("www.lame.test.", AAAA, "NoError 0"),
                ("nope.lame.test.", A, "NXDomain 0"),
                ("www.below.lame.test.", A, "NoError 1"),
            ] {
                let verdict = lab.verdict(name, kind).await;
                assert_eq!(verdict, format!("{status} {expected}"), "{name} {kind}");
            }
        }
    }
    let lab = Lab::new([Zone::unsigned("lame.test.").servers(&[Mood::Lame])]).await;
    let error = lab.ask("www.lame.test.", A).await.unwrap_err();
    assert!(matches!(error, ResolveError::Unreachable(_)), "{error:?}");
}

/// As at powerdns.knot.delegations.wb.sidnlabs.nl: most of the listed servers answer
/// the question for the zone's keys with a referral to the zone itself. Taking that
/// for an answer means that there are no keys, and everything in the zone is bogus,
/// also the next time.
#[tokio::test]
async fn a_referral_is_no_answer_to_a_question_for_keys() {
    let lame = Mood::LameAbout(RecordType::DNSKEY);
    for _ in 0..8 {
        let moods = [lame.clone(), lame.clone(), lame.clone(), Mood::Healthy];
        let lab = Lab::new([leaf(Zone::signed("keys.test.")).servers(&moods)]).await;
        for (name, expected) in [
            ("www.keys.test.", "Secure NoError 1"),
            ("nope.keys.test.", "Secure NXDomain 0"),
        ] {
            assert_eq!(lab.verdict(name, A).await, expected, "{name}");
        }
    }
}

#[tokio::test]
async fn a_closed_port_costs_no_time() {
    for _ in 0..4 {
        let zone = leaf(Zone::signed("signed.test.")).servers(&[Mood::Closed, Mood::Healthy]);
        let lab = Lab::new([zone]).await;
        let start = Instant::now();
        assert_eq!(lab.verdict("www.signed.test.", A).await, "Secure NoError 1");
        let took = start.elapsed();
        assert!(took < Duration::from_millis(500), "{took:?}");
    }
}

#[tokio::test]
async fn servers_without_edns_are_understood_but_not_trusted() {
    let lab = Lab::new([
        leaf(Zone::unsigned("plain.test.")).servers(&[Mood::Old]),
        leaf(Zone::signed("signed.test.")).servers(&[Mood::Old]),
    ])
    .await;
    let verdict = lab.verdict("www.plain.test.", A).await;
    assert_eq!(verdict, "Insecure NoError 1");
    let verdict = lab.verdict("www.signed.test.", A).await;
    assert!(verdict.starts_with("Bogus"), "{verdict}");
}

/// Refuses to say anything about name servers.
fn secretive(zone: Zone) -> Zone {
    zone.tamper(|query, _, reply| {
        if query.query_type() == RecordType::NS {
            reply.metadata.authoritative = false;
            reply.metadata.response_code = ResponseCode::Refused;
            reply.answers.clear();
            reply.authorities.clear();
            reply.additionals.clear();
        }
    })
}

#[tokio::test]
async fn refusing_to_list_name_servers_does_no_harm() {
    let deep = |zone: Zone| {
        let owner = format!("a.b.{}", zone.origin);
        secretive(leaf(zone).with(a(&owner, 4)))
    };
    let lab = Lab::new([
        deep(Zone::unsigned("plain.test.")),
        deep(Zone::signed("signed.test.")),
    ])
    .await;
    for (name, expected) in [
        ("www.plain.test.", "Insecure NoError 1"),
        ("a.b.plain.test.", "Insecure NoError 1"),
        ("nope.plain.test.", "Insecure NXDomain 0"),
        ("www.signed.test.", "Secure NoError 1"),
        ("a.b.signed.test.", "Secure NoError 1"),
        ("nope.signed.test.", "Secure NXDomain 0"),
    ] {
        assert_eq!(lab.verdict(name, A).await, expected, "{name}");
    }
}

/// Runs `test` with as much stack as Tokio gives its threads by default.
/// `STACK_KIB` changes that, to find out how much it takes.
fn on_a_small_stack<F: Future<Output = ()>>(test: impl FnOnce() -> F + Send + 'static) {
    let size = std::env::var("STACK_KIB").map_or(2_048, |size| size.parse().unwrap());
    let run = move || {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let runtime = runtime.enable_all().build().unwrap();
        runtime.block_on(test());
    };
    let thread = std::thread::Builder::new().stack_size(size * 1024);
    thread.spawn(run).unwrap().join().unwrap();
}

/// The parent's denial of a DS record, replaced by the child's own records.
#[test]
fn a_denial_of_ds_by_the_child_does_not_go_in_circles() {
    on_a_small_stack(|| async {
        let child = leaf(Zone::signed("signed.test."));
        let proof = [child.nsec(&child.origin), child.soa()].concat();
        let owner = child.origin.clone();
        let test = Zone::signed("test.").tamper(move |query, _, reply| {
            if owner.zone_of(query.name()) {
                let is_ds = |r: &Record| r.name == owner && r.record_type().is_dnssec();
                reply.answers.retain(|record| !is_ds(record));
                reply.authorities.retain(|record| !is_ds(record));
                if query.query_type() == RecordType::DS {
                    reply.authorities.clone_from(&proof);
                }
            }
        });
        let lab = Lab::with_zones(vec![Zone::signed("."), test, child]).await;
        let verdict = lab.verdict("www.signed.test.", A).await;
        assert!(!verdict.contains("ecure"), "{verdict}");
        let sent = lab.internet.take_log().len();
        assert!(sent < 60, "{sent}");
    });
}

/// Every reply about name servers brings up another name to look into.
#[test]
fn records_that_lead_sideways_are_not_followed() {
    on_a_small_stack(|| async {
        let next = AtomicU32::new(0);
        let zone = Zone::unsigned("plain.test.").with(a("www.plain.test.", 1));
        let zone = zone.tamper(move |query, zone, reply| {
            if query.query_type() == RecordType::NS {
                let mut soa = zone.soa().remove(0);
                let index = next.fetch_add(1, Relaxed);
                soa.name = name(&format!("n{index}.plain.test."));
                reply.authorities = vec![soa];
            }
        });
        let lab = Lab::new([zone]).await;
        let verdict = lab.verdict("www.plain.test.", A).await;
        let sent = lab.internet.take_log().len();
        assert_eq!(verdict, "Insecure NoError 1", "{sent}");
        assert!(sent < 60, "{sent}");
    });
}

/// `depth` signed zones, one inside the other, and a name in the innermost.
fn nested(depth: usize) -> (Vec<Zone>, String) {
    let mut zones = vec![Zone::signed("."), Zone::signed("test.")];
    let mut origin = "test.".to_owned();
    for _ in 0..depth {
        origin.insert_str(0, "x.");
        zones.push(Zone::signed(&origin).with(a(&format!("www.{origin}"), 1)));
    }
    (zones, format!("www.{origin}"))
}

#[test]
fn zones_may_be_nested_but_not_without_end() {
    on_a_small_stack(|| async {
        for (depth, expected) in [
            (7, "Secure NoError 1"),
            (12, "LimitExceeded(\"nested zones\")"),
        ] {
            let (zones, name) = nested(depth);
            let lab = Lab::with_zones(zones).await;
            assert_eq!(lab.verdict(&name, A).await, expected, "{depth}");
        }
    });
}

/// Signed zones on different servers, below a label that is not a zone. The parent
/// of the innermost loses replies about its DS record, some or all over UDP.
#[test]
fn a_long_chain_survives_a_lossy_link() {
    on_a_small_stack(|| async {
        for (lost, has_tcp) in [(0, true), (1, true), (1, false), (u32::MAX, true)] {
            let innermost = "bind.power.knot.chain.wb.lab.test.";
            let mut zones = vec![Zone::signed("."), Zone::signed("test.")];
            for origin in ["lab.test.", "wb.lab.test.", "knot.chain.wb.lab.test."] {
                zones.push(Zone::signed(origin));
            }
            let seen = AtomicU32::new(0);
            let lossy = Zone::signed("power.knot.chain.wb.lab.test.").limit(move |query, udp| {
                let is_ds = query.query_type() == RecordType::DS;
                if udp && is_ds && seen.fetch_add(1, Relaxed) < lost {
                    Fate::Lost
                } else {
                    Fate::Sent
                }
            });
            zones.push(if has_tcp { lossy } else { lossy.without_tcp() });
            zones.push(Zone::signed(innermost).with(a(innermost, 1)));
            let lab = Lab::with_zones(zones).await;
            let start = Instant::now();
            let verdict = lab.verdict(innermost, A).await;
            let (took, sent) = (start.elapsed(), lab.internet.take_log().len());
            assert_eq!(
                verdict, "Secure NoError 1",
                "{lost} {has_tcp} {took:?} {sent}"
            );
            assert!(
                took < Duration::from_millis(2_500),
                "{lost} {has_tcp} {took:?}"
            );
        }
    });
}

/// The name server of each zone is in the next zone, which is no better.
#[test]
fn name_servers_in_ever_other_zones_are_given_up_on() {
    on_a_small_stack(|| async {
        let zone = Zone::unsigned("plain.test.").tamper(|query, _, reply| {
            let labels = query.name().iter().rev().nth(2).unwrap_or_default();
            let label = String::from_utf8_lossy(labels).to_string();
            let Some(index) = label.strip_prefix('g').and_then(|n| n.parse::<u32>().ok()) else {
                return;
            };
            let server = rdata::NS(name(&format!("ns.g{}.plain.test.", index + 1)));
            let owner = name(&format!("g{index}.plain.test."));
            reply.metadata.authoritative = false;
            reply.metadata.response_code = ResponseCode::NoError;
            reply.authorities = vec![Record::from_rdata(owner, TTL, RData::NS(server))];
        });
        let lab = Lab::new([zone]).await;
        let error = lab.ask("www.g0.plain.test.", A).await;
        assert!(error.is_err(), "{error:?}");
        let sent = lab.internet.take_log().len();
        assert!(sent > 20, "the attack does not work: {sent}");
        assert!(sent <= MAX_UPSTREAM_QUERIES as usize, "{sent}");
    });
}

#[test]
fn labels_are_not_zones() {
    on_a_small_stack(|| async {
        for (zone, expected) in [
            (Zone::unsigned("deep.test."), "Insecure NoError 1"),
            (Zone::signed("deep.test."), "Secure NoError 1"),
        ] {
            let long = format!("{}deep.test.", "x.".repeat(40));
            let lab = Lab::new([zone.with(a(&long, 1))]).await;
            assert_eq!(lab.verdict(&long, A).await, expected);
        }
    });
}

#[tokio::test]
async fn a_silent_server_costs_one_timeout() {
    for _ in 0..4 {
        let zone = leaf(Zone::signed("signed.test.")).servers(&[Mood::Silent, Mood::Healthy]);
        let lab = Lab::new([zone]).await;
        // Untried servers go first, so the silent one is met by the first or the
        // second question, and passed over from then on.
        let mut times = Vec::new();
        for index in 0..6 {
            let start = Instant::now();
            let verdict = lab.verdict(&format!("nope{index}.signed.test."), A).await;
            assert_eq!(verdict, "Secure NXDomain 0");
            times.push(start.elapsed());
        }
        let slow = times
            .iter()
            .filter(|time| **time >= Duration::from_millis(500));
        assert_eq!(slow.count(), 1, "{times:?}");
        assert!(
            times.iter().max() < Some(&Duration::from_secs(3)),
            "{times:?}"
        );
    }
}

#[tokio::test]
async fn a_server_that_was_silent_is_asked_if_there_is_no_other() {
    let silent = Arc::new(AtomicBool::new(true));
    let mood = Mood::Moody(silent.clone());
    let lab = Lab::new([leaf(Zone::signed("signed.test.")).servers(&[mood])]).await;
    assert_eq!(lab.verdict("www.signed.test.", A).await, "Timeout");
    silent.store(false, Relaxed);
    let start = Instant::now();
    assert_eq!(lab.verdict("www.signed.test.", A).await, "Secure NoError 1");
    assert!(start.elapsed() < Duration::from_millis(500));
}

/// A server that limits its rate drops some replies, and truncates others although
/// it does not accept TCP. Whatever it does it to, the name resolves.
#[tokio::test]
async fn servers_that_limit_their_rate_are_asked_again() {
    for kind in [RecordType::DS, RecordType::DNSKEY, RecordType::NS, A] {
        for truncated in [0, 1, 2] {
            let limit = move || {
                let seen = AtomicU32::new(0);
                move |query: &Query, over_udp: bool| {
                    let is_affected = over_udp && query.query_type() == kind;
                    if is_affected && seen.fetch_add(1, Relaxed) < truncated {
                        Fate::Truncated
                    } else {
                        Fate::Sent
                    }
                }
            };
            let test = Zone::signed("test.").limit(limit()).without_tcp();
            let zone = leaf(Zone::signed("signed.test."));
            let zone = zone.limit(limit()).without_tcp();
            let lab = Lab::with_zones(vec![Zone::signed("."), test, zone]).await;
            let start = Instant::now();
            let verdict = lab.verdict("www.signed.test.", A).await;
            assert_eq!(verdict, "Secure NoError 1", "{kind} {truncated}");
            let took = start.elapsed();
            assert!(took < Duration::from_millis(1_800), "{kind}: {took:?}");
        }
    }
}

/// Such as large ones, if the network drops fragments.
#[tokio::test]
async fn replies_that_only_get_through_over_tcp_are_fetched_over_tcp() {
    for kind in [RecordType::DNSKEY, A] {
        let zone = leaf(Zone::signed("signed.test."));
        let zone = zone.limit(move |query, over_udp| {
            if over_udp && query.query_type() == kind {
                Fate::Lost
            } else {
                Fate::Sent
            }
        });
        let lab = Lab::new([zone]).await;
        let start = Instant::now();
        let verdict = lab.verdict("www.signed.test.", A).await;
        assert_eq!(verdict, "Secure NoError 1", "{kind}");
        assert!(start.elapsed() < Duration::from_millis(1_500), "{kind}");
    }
}

#[tokio::test]
async fn a_server_that_is_back_is_asked_for_keys_at_once() {
    let out = Arc::new(AtomicBool::new(true));
    let is_out = out.clone();
    let zone = leaf(Zone::signed("signed.test.")).without_tcp();
    let zone = zone.limit(move |_, _| {
        if is_out.load(Relaxed) {
            Fate::Lost
        } else {
            Fate::Sent
        }
    });
    let lab = Lab::new([zone]).await;
    assert_eq!(lab.verdict("www.signed.test.", A).await, "Timeout");
    out.store(false, Relaxed);
    assert_eq!(lab.verdict("www.signed.test.", A).await, "Secure NoError 1");
}

/// Without its keys, a zone looks bogus. That must not outlast the outage by much.
#[tokio::test]
async fn an_outage_of_keys_is_soon_forgotten() {
    let out = Arc::new(AtomicBool::new(true));
    let is_out = out.clone();
    let zone = leaf(Zone::signed("signed.test.")).without_tcp();
    let zone = zone.limit(move |query, _| {
        if query.query_type() == RecordType::DNSKEY && is_out.load(Relaxed) {
            Fate::Lost
        } else {
            Fate::Sent
        }
    });
    let lab = Lab::new([zone]).await;
    let verdict = lab.verdict("www.signed.test.", A).await;
    assert_eq!(verdict, "Bogus NoError 1");
    out.store(false, Relaxed);
    tokio::time::sleep(Duration::from_millis(6_100)).await;
    assert_eq!(lab.verdict("www.signed.test.", A).await, "Secure NoError 1");
}

/// As at qnamemin-test.internet.nl: signed zones with DS records, but below a zone
/// that is insecure, whether it is signed itself or not.
#[tokio::test]
async fn ds_records_below_an_insecure_zone_do_not_matter() {
    for top in [
        Zone::signed("top.test.").island(),
        Zone::unsigned("top.test."),
    ] {
        let alias = cname("alias.b.top.test.", "www.a.b.top.test.");
        let lab = Lab::new([
            top,
            Zone::signed("b.top.test.")
                .with(alias)
                .with(cname("tonx.b.top.test.", "nope.test.")),
            leaf(Zone::signed("a.b.top.test.")),
        ])
        .await;
        for (name, kind, expected, most) in [
            ("www.a.b.top.test.", A, "Insecure NoError 1", 22),
            ("www.a.b.top.test.", AAAA, "Insecure NoError 0", 6),
            ("nope.a.b.top.test.", A, "Insecure NXDomain 0", 6),
            ("alias.b.top.test.", A, "Insecure NoError 1", 6),
            ("tonx.b.top.test.", A, "Insecure NXDomain 0", 6),
            ("a.b.top.test.", RecordType::DS, "Insecure NoError 0", 6),
            ("b.top.test.", RecordType::DS, "Insecure NoError 0", 6),
        ] {
            assert_eq!(lab.verdict(name, kind).await, expected, "{name} {kind}");
            let sent = lab.internet.take_log().len();
            assert!(sent <= most, "{name} {kind}: {sent}");
        }
    }
}

/// Ways to make secure zones look insecure, for an attacker without their keys.
const FORGERIES: u8 = 5;

fn forge(attack: u8, query: &Query, zone: &Zone, reply: &mut Message) {
    let is_denial = |r: &Record| matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3);
    let kind = query.query_type();
    let is_signature = |r: &Record| r.record_type() == RecordType::RRSIG;
    for section in [&mut reply.answers, &mut reply.authorities] {
        match attack {
            // No signatures at all.
            0 => section.retain(|r| !is_signature(r)),
            // Nor denials, nor DS records.
            1 => section
                .retain(|r| !is_signature(r) && !is_denial(r) && r.record_type() != RecordType::DS),
            // Only data is unsigned.
            2 if !matches!(kind, RecordType::DS | RecordType::DNSKEY) => {
                section.retain(|r| !is_signature(r));
            }
            // Signatures are said to be by the zone above.
            3 => {
                for record in section.iter_mut() {
                    if let RData::DNSSEC(DNSSECRData::RRSIG(signature)) = &record.data {
                        let mut input = signature.input().clone();
                        input.signer_name = zone.origin.base_name();
                        let sig = signature.sig().to_vec();
                        let forged = DNSSECRData::RRSIG(RRSIG::from_sig(input, sig));
                        record.data = RData::DNSSEC(forged);
                    }
                }
            }
            _ => {}
        }
    }
    // An unsigned SOA record of every zone there is, for good measure.
    if matches!(kind, RecordType::SOA | RecordType::DNSKEY) && attack != 2 {
        for mut soa in zone.soa().into_iter().filter(|r| !is_signature(r)) {
            soa.name = query.name().clone();
            reply.answers.retain(|r| attack != 4 && !is_signature(r));
            if kind == RecordType::SOA {
                reply.answers = vec![soa];
            } else {
                reply.authorities.push(soa);
            }
        }
    }
    for record in &mut reply.answers {
        if let RData::A(address) = &mut record.data {
            *address = Ipv4Addr::new(6, 6, 6, 6).into();
        }
    }
}

/// The attacker controls everything below test., and wants it to look like the
/// zones in the test above.
async fn forged(attack: u8) -> Lab {
    let forge = move |query: &Query, zone: &Zone, reply: &mut Message| {
        forge(attack, query, zone, reply);
    };
    Lab::new([
        Zone::signed("top.test.").tamper(forge),
        Zone::signed("b.top.test.").tamper(forge),
        leaf(Zone::signed("a.b.top.test.")).tamper(forge),
    ])
    .await
}

#[tokio::test]
async fn secure_zones_cannot_be_made_to_look_insecure() {
    for attack in 0..FORGERIES {
        let lab = forged(attack).await;
        for name in ["www.a.b.top.test.", "nope.a.b.top.test.", "b.top.test."] {
            for kind in [A, AAAA, RecordType::SOA] {
                match lab.ask(name, kind).await {
                    Ok(reply) => assert_eq!(
                        reply.dnssec,
                        DnssecStatus::Bogus,
                        "{attack} {name} {kind}: {reply:?}"
                    ),
                    Err(error) => assert_eq!(error, ResolveError::Bogus, "{attack} {name} {kind}"),
                }
            }
        }
    }
}

/// A canary for upgrades of Hickory. `chase` calls an answer insecure if Hickory
/// says so of the SOA record of a zone above. If this fails, forged data may be
/// accepted, and that shortcut has to go.
#[tokio::test]
async fn hickory_never_calls_the_soa_of_a_secure_zone_insecure() {
    let usage = || Arc::new(Usage::default());
    for attack in 0..FORGERIES {
        let lab = forged(attack).await;
        for zone in ["test.", "top.test.", "b.top.test.", "a.b.top.test."] {
            let result = lab
                .resolver
                .ask(name(zone), RecordType::SOA, &usage())
                .await;
            // Errors carry their records too, and print them.
            let text = format!("{result:?}");
            assert!(!text.contains("proof: Insecure"), "{attack} {zone}: {text}");
        }
    }
    // It does say so where it is true, in a form that the above would notice.
    let lab = Lab::new([Zone::signed("top.test.").island()]).await;
    let usage = usage();
    let asked = lab.resolver.ask(name("top.test."), RecordType::SOA, &usage);
    let result = asked.await;
    let text = format!("{result:?}");
    assert!(text.contains("proof: Insecure"), "{text}");
}

/// Every alias is fine, but what the last leads to is forged. Hickory calls the
/// whole chain bogus at each step. No two zones share a parent, so nothing learned
/// at one step helps at the next.
#[tokio::test]
async fn aliases_to_forged_data_cost_one_rescue() {
    const HOPS: usize = 4;
    let mut zones = Vec::new();
    for hop in 0..=HOPS {
        zones.push(Zone::signed(&format!("p{hop}.test.")));
        let zone = Zone::signed(&format!("z.p{hop}.test."));
        let name = format!("www.z.p{hop}.test.");
        zones.push(if hop < HOPS {
            zone.with(cname(&name, &format!("www.z.p{}.test.", hop + 1)))
        } else {
            zone.with(a(&name, 1)).tamper(|query, _, reply| {
                if query.query_type() == A {
                    reply
                        .answers
                        .retain(|r| r.record_type() != RecordType::RRSIG);
                }
            })
        });
    }
    let lab = Lab::new(zones).await;
    assert_eq!(lab.verdict("www.z.p0.test.", A).await, "Bogus NoError 1");
    let log = lab.internet.take_log();
    let rescues = log.iter().filter(|seen| seen.kind == RecordType::SOA);
    assert_eq!(rescues.count(), 1, "{log:?}");
}

/// RFC 2308 section 2.2 allows a denial to list the zone's own name servers.
#[tokio::test]
async fn denials_that_list_name_servers_are_not_referrals() {
    for has_soa in [true, false] {
        let zone = leaf(Zone::unsigned("plain.test.")).tamper(move |query, _, reply| {
            if reply.answers.is_empty() && query.query_type() != RecordType::NS {
                let server = RData::NS(rdata::NS(name("ns0.plain.test.")));
                let server = Record::from_rdata(name("plain.test."), TTL, server);
                if !has_soa {
                    reply.authorities.clear();
                }
                reply.authorities.push(server);
            }
        });
        let lab = Lab::new([zone]).await;
        let verdict = lab.verdict("www.plain.test.", AAAA).await;
        assert_eq!(verdict, "Insecure NoError 0", "{has_soa}");
        let verdict = lab.verdict("nope.plain.test.", A).await;
        assert_eq!(verdict, "Insecure NXDomain 0", "{has_soa}");
    }
}

#[tokio::test]
async fn failures_keep_their_cause() {
    let refused = Mood::Fails(ResponseCode::Refused);
    for (mood, expected) in [
        (Mood::Silent, ResolveError::Timeout),
        (refused, ResolveError::Upstream(ResponseCode::Refused)),
    ] {
        let zone = leaf(Zone::unsigned("plain.test.")).servers(&[mood]);
        let lab = Lab::new([zone]).await;
        let error = lab.ask("www.plain.test.", A).await.unwrap_err();
        assert_eq!(error, expected);
    }
    // A delegation into a refused network. The root hints may point there.
    let lab = valid().await;
    let mut config = lab.internet.config();
    config.allow_nameserver_nets.clear();
    let resolver = HickoryResolver::new(&config).unwrap();
    let error = resolver
        .resolve(&question("www.plain.test.", A), &unread())
        .await;
    assert!(
        matches!(error, Err(ResolveError::Unreachable(_))),
        "{error:?}"
    );
    let root = lab.internet.config().root_hints;
    assert!(root.is_some());
    let strayed = lab.internet.take_log().into_iter();
    assert_eq!(
        strayed
            .filter(|seen| seen.server.to_string() != "127.0.0.2")
            .count(),
        0
    );
}

#[tokio::test]
async fn giving_up_stops_the_queries() {
    let zone =
        leaf(Zone::unsigned("plain.test.")).servers(&[Mood::Silent, Mood::Silent, Mood::Silent]);
    let lab = Lab::new([zone]).await;
    let question = question("www.plain.test.", A);
    let gave_up = timeout(
        Duration::from_millis(400),
        lab.resolver.resolve(&question, &unread()),
    )
    .await;
    assert!(gave_up.is_err());
    assert!(!lab.internet.take_log().is_empty());
    tokio::time::sleep(Duration::from_secs(4)).await;
    let after = lab.internet.take_log();
    assert!(
        after.is_empty(),
        "still sent after the caller left: {after:?}"
    );
}

// ------------------------------------------------------------ statistics

impl Lab {
    /// What a question costs, given up on after `patience`.
    async fn counts(&self, name: &str, patience: Duration) -> ResolveCounts {
        let (question, stats) = (question(name, A), Arc::default());
        let _ = timeout(patience, self.resolver.resolve(&question, &stats)).await;
        stats.counts()
    }
}

const PATIENT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn queries_are_counted_as_the_servers_see_them() {
    let lab = valid().await;
    for name in ["www.signed.test.", "nope.signed.test.", "www.signed.test."] {
        lab.internet.take_log();
        let counts = lab.counts(name, PATIENT).await;
        let expected = ResolveCounts {
            queries: lab.internet.take_log().len() as u64,
            ..ResolveCounts::default()
        };
        assert_eq!(counts, expected, "{name}");
    }
}

#[tokio::test]
async fn trouble_with_servers_is_counted() {
    let refuses = [Mood::Fails(ResponseCode::Refused)];
    let zone = leaf(Zone::unsigned("plain.test.")).servers(&refuses);
    let lab = Lab::new([zone]).await;
    let counts = lab.counts("www.plain.test.", PATIENT).await;
    assert!(counts.refusals >= 2, "{counts:?}");
    assert_eq!((counts.second_attempts, counts.timeouts), (1, 0));

    let zone = leaf(Zone::unsigned("plain.test.")).servers(&[Mood::Silent]);
    let lab = Lab::new([zone.without_tcp()]).await;
    // Counted although the caller leaves before there is a result.
    let counts = lab
        .counts("www.plain.test.", Duration::from_millis(400))
        .await;
    assert!(counts.queries > 0, "{counts:?}");
    assert_eq!(counts.timeouts, 0);
    let counts = lab.counts("www.plain.test.", PATIENT).await;
    assert!(counts.timeouts > 0, "{counts:?}");
    let counts = lab.counts("other.plain.test.", PATIENT).await;
    assert!(counts.servers_skipped > 0, "{counts:?}");
}

#[test]
fn a_limit_is_counted_once() {
    on_a_small_stack(|| async {
        let (zones, name) = nested(12);
        let lab = Lab::with_zones(zones).await;
        assert_eq!(lab.counts(&name, PATIENT).await.limits_reached, 1);
    });
}

// ------------------------------------------------------------ long names

/// 8.8.8.8 in the IPv6 mapping of Google's resolver: 34 labels.
const REVERSE: &str = "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.";

async fn reverse_lab() -> Lab {
    let ptr = RData::PTR(rdata::PTR(name("dns.google.")));
    let zones = ["arpa.", "ip6.arpa.", "1.0.0.2.ip6.arpa."].map(Zone::signed);
    let leaf = Zone::signed("0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.").with(Record::from_rdata(
        name(REVERSE),
        TTL,
        ptr,
    ));
    Lab::new(zones.into_iter().chain([leaf])).await
}

#[tokio::test]
async fn ipv6_reverse_names_resolve_within_the_budget() {
    let lab = reverse_lab().await;
    let reply = lab.ask(REVERSE, RecordType::PTR).await.unwrap();
    assert_eq!(reply.dnssec, DnssecStatus::Secure);
    assert_eq!(types(&reply.answers), [RecordType::PTR, RecordType::RRSIG]);
    // One per label and zone would be 44.
    let sent = lab.internet.take_log().len();
    assert!(sent <= 20, "{sent}");

    let missing = REVERSE
        .replacen("8.8.8.8", "7.7.7.7", 1)
        .replacen("0.6.8.4.1", "0.6.8.4.2", 1);
    assert_eq!(
        lab.verdict(&missing, RecordType::PTR).await,
        "Secure NXDomain 0"
    );
    let sent = lab.internet.take_log().len();
    assert!(sent <= 12, "{sent}");
}

// ------------------------------------------------------------ caches and cost

#[tokio::test]
async fn only_leaf_records_expire_early() {
    let lab = valid().await;
    let resolver = HickoryResolver::with_leaf_ttl(&lab.internet.config(), 1).unwrap();
    let question = question("www.signed.test.", A);
    let reply = resolver.resolve(&question, &unread()).await.unwrap();
    assert_eq!(
        reply.answers[0].ttl, TTL,
        "the cap must not reach the client"
    );
    lab.internet.take_log();
    resolver.resolve(&question, &unread()).await.unwrap();
    assert_eq!(lab.internet.take_log().len(), 0);

    tokio::time::sleep(Duration::from_millis(2100)).await;
    let reply = resolver.resolve(&question, &unread()).await.unwrap();
    assert_eq!(reply.answers[0].ttl, TTL);
    let refetched = lab.internet.take_log();
    assert_eq!(refetched.len(), 1, "{refetched:?}");
    assert_eq!(refetched[0].kind, A);
}

/// What following aliases costs, for comparison with the budget.
#[tokio::test]
async fn cost_of_following_aliases_ourselves() {
    let hops = 11;
    let mut zones: Vec<Zone> = (0..=hops)
        .map(|hop| {
            let origin = format!("z{hop}.test.");
            let next = format!("www.z{}.test.", hop + 1);
            Zone::signed(&origin).with(cname(&format!("www.{origin}"), &next))
        })
        .collect();
    zones.pop();
    let last = format!("z{hops}.test.");
    zones.push(Zone::signed(&last).with(a(&format!("www.{last}"), 1)));
    let lab = Lab::new(zones).await;

    let mut costs = Vec::new();
    for hops_left in [0, 1, 2, 4, 8, 11] {
        let start = format!("www.z{}.test.", hops - hops_left);
        for ours in [false, true] {
            // A cold recursor each time.
            let resolver = HickoryResolver::new(&lab.internet.config()).unwrap();
            lab.internet.take_log();
            if ours {
                let reply = resolver
                    .resolve(&question(&start, A), &unread())
                    .await
                    .unwrap();
                assert_eq!(reply.dnssec, DnssecStatus::Secure, "{start}");
            } else {
                let usage = Arc::new(Usage::default());
                resolver.ask(name(&start), A, &usage).await.unwrap();
            }
            costs.push((hops_left, ours, lab.internet.take_log().len()));
        }
    }
    // Nine to start with. Each alias into another signed zone costs Hickory
    // five queries and us one more: its own CNAME query. Whether a zone begins at
    // the alias is not asked again.
    for (aliases, ours, sent) in costs {
        let expected = 9 + aliases * if ours { 6 } else { 5 };
        assert_eq!(sent, expected, "{aliases} aliases, followed by us: {ours}");
        assert!(sent < MAX_UPSTREAM_QUERIES as usize);
    }
}

/// Small on the wire, but not in memory.
#[tokio::test]
async fn a_reply_that_takes_too_much_memory_is_refused() {
    let txt = |strings: usize| {
        let strings = rdata::TXT::try_new((0..strings).map(|_| *b"x")).unwrap();
        Record::from_rdata(name("www.big.test."), TTL, RData::TXT(strings))
    };
    for (strings, fits) in [(4_000, true), (28_000, false)] {
        let lab = Lab::new([Zone::unsigned("big.test.").with(txt(strings))]).await;
        let reply = lab.ask("www.big.test.", RecordType::TXT).await;
        if fits {
            assert_eq!(reply.unwrap().answers.len(), 1);
        } else {
            let limit = ResolveError::LimitExceeded("bytes per reply".into());
            assert_eq!(reply.unwrap_err(), limit);
        }
    }
}

/// A reply that is too large for the recursor for small replies sends the lookup to
/// the other one. Whoever waits for the same reply gets there as well, and nobody
/// takes that for a zone that does not check out.
#[tokio::test]
async fn a_large_reply_costs_a_second_start_and_nothing_else() {
    // The validator drops all but two keys with the same key tag. The zone's own key is
    // new each time and can have any tag. So no two of these may share one, or the real
    // key could be dropped. A tag is a sum over the key, and these differ in the last
    // byte only.
    let key = |n: u8| {
        let mut bytes = vec![1; 260];
        bytes[259] = n;
        let key = PublicKeyBuf::new(bytes, Algorithm::RSASHA256);
        let key = DNSSECRData::DNSKEY(DNSKEY::new(true, false, false, key));
        Record::from_rdata(name("big.test."), TTL, RData::DNSSEC(key))
    };
    let small = Lab::new([Zone::signed("big.test.").with(a("www.big.test.", 1))]).await;
    let cost = small.counts("www.big.test.", PATIENT).await.queries;
    for _ in 0..10 {
        let mut zone = Zone::signed("big.test.");
        for n in 1..=60 {
            zone = zone.with(key(n)).with(a(&format!("w{n}.big.test."), 1));
        }
        let lab = Lab::new([zone]).await;
        let all = (1..=20).map(|n| {
            let stats: Arc<ResolveStats> = Arc::default();
            let question = question(&format!("w{n}.big.test."), A);
            let lab = &lab;
            async move {
                let reply = lab.resolver.resolve(&question, &stats).await.unwrap();
                assert_eq!(reply.dnssec, DnssecStatus::Secure, "{question:?}");
                assert!(reply.answers.iter().any(|record| record.record_type() == A));
                stats.counts().queries
            }
        });
        let costs = futures_util::future::join_all(all).await;
        assert!(
            costs.iter().all(|sent| *sent <= 2 * cost + 6),
            "{costs:?}, {cost}"
        );
        // Not a second time, as the zone is known now.
        let later = lab.counts("w50.big.test.", PATIENT).await;
        assert!(later.queries <= 4, "{later:?}");
        assert_eq!(lab.verdict("w51.big.test.", A).await, "Secure NoError 1");
    }
}

/// More name servers or addresses than the recursor for small replies takes.
#[tokio::test]
async fn long_lists_of_servers_and_addresses_are_complete_and_secure() {
    let mut zone = Zone::signed("long.test.")
        .servers(&[const { Mood::Healthy }; 20])
        .with(a("www.long.test.", 1))
        .with(cname("alias.long.test.", "many.long.test."));
    for n in 1..=100 {
        zone = zone.with(a("many.long.test.", n));
    }
    let lab = Lab::new([zone]).await;
    assert_eq!(lab.verdict("www.long.test.", A).await, "Secure NoError 1");
    for name in ["many.long.test.", "alias.long.test."] {
        assert_eq!(lab.verdict(name, A).await, "Secure NoError 100", "{name}");
    }
    let servers = lab.ask("long.test.", RecordType::NS).await.unwrap();
    assert_eq!(servers.dnssec, DnssecStatus::Secure);
    let is_server = |record: &&Record| record.record_type() == RecordType::NS;
    assert_eq!(servers.answers.iter().filter(is_server).count(), 20);
}

/// Records that repeat, in the referral as well as in the zone's own word.
#[tokio::test]
async fn repeated_name_servers_count_once() {
    let zone = Zone::signed("twice.test.")
        .with(a("www.twice.test.", 1))
        .tamper(|query, _, reply| {
            if query.query_type() == RecordType::NS {
                let servers = reply.answers.clone();
                let is_server = |record: &Record| record.record_type() == RecordType::NS;
                reply.add_answers(servers.into_iter().filter(is_server));
            }
        });
    let lab = Lab::new([zone]).await;
    assert_eq!(lab.verdict("www.twice.test.", A).await, "Secure NoError 1");
    let servers = lab.ask("twice.test.", RecordType::NS).await.unwrap();
    assert_eq!(servers.dnssec, DnssecStatus::Secure);
    assert_eq!(servers.answers.len(), 2, "one server and the signature");
}

/// A name server with more addresses than anybody needs is as good as none. The
/// name itself can still be asked for.
#[tokio::test]
async fn a_name_server_cannot_have_any_number_of_addresses() {
    let mut elsewhere = Zone::signed("elsewhere.test.");
    for n in 1..=100 {
        elsewhere = elsewhere.with(a("ns.elsewhere.test.", n));
    }
    let server = rdata::NS(name("ns.elsewhere.test."));
    let server = Record::from_rdata(name("child.test."), TTL, RData::NS(server));
    let parent = Zone::signed("test.").with(server);
    let lab = Lab::with_zones(vec![Zone::signed("."), parent, elsewhere]).await;
    let start = Instant::now();
    assert!(lab.ask("www.child.test.", A).await.is_err());
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "a server was asked"
    );
    let verdict = lab.verdict("ns.elsewhere.test.", A).await;
    assert_eq!(verdict, "Secure NoError 100");
}
