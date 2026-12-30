//! Hickory's own recursor, without our code around it, still has the faults that
//! `src/resolve/` works around.
//!
//! These tests fail when an upgrade fixes one. That is good news: check whether
//! the workaround can go, and then delete the canary.
//!
//! `canary_d` is the other way around: it guards something that Hickory does right.

use std::{str::FromStr, sync::Arc, time::Instant};

use binnacle_dns::resolve::UpstreamPort;
use hickory_proto::{
    dnssec::{DnssecSummary, Proof, TrustAnchors},
    op::{Message, Query},
    rr::{Record, RecordType},
};
use hickory_resolver::{
    net::{DnsError, NetError},
    recursor::{DnssecConfig, DnssecPolicy, Recursor, RecursorError, RecursorOptions},
};

use crate::fake::{NSEC, NSEC3, Net, ROOT, SERVERS, Seen, Signer, TEST, internet, name, net};

const FIXED: &str = "Hickory has fixed this. See the comment at the top of canary.rs";

fn ask_hickory(net: &Net, question: &str, kind: RecordType) -> Result<Message, RecursorError> {
    let mut dnssec = DnssecConfig::default();
    dnssec.trust_anchor = Some(Arc::new(TrustAnchors::from_str(&net.anchor).unwrap()));
    let options = RecursorOptions {
        allow_server: vec![SERVERS.parse().unwrap()],
        ..RecursorOptions::default()
    };
    let recursor = Recursor::new(
        &[ROOT.into()],
        DnssecPolicy::ValidateWithStaticKey(dnssec),
        None,
        options,
        UpstreamPort::new(Some(net.port)),
    )
    .unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let query = Query::query(name(question), kind);
    runtime.block_on(recursor.resolve(query, Instant::now(), true))
}

/// A bogus answer can arrive as `Ok` or as an error.
fn is_bogus(result: &Result<Message, RecursorError>) -> bool {
    match result {
        Ok(message) => matches!(summary(message), DnssecSummary::Bogus),
        Err(RecursorError::Net(NetError::Dns(DnsError::Nsec { proof, .. }))) => {
            *proof == Proof::Bogus
        }
        Err(_) => false,
    }
}

fn summary(message: &Message) -> DnssecSummary {
    DnssecSummary::from_records(message.answers.iter())
}

/// The control: this setup does validate.
#[test]
fn canary_control() {
    let Some(net) = internet(Signer::Bind, 0, |_| {}) else {
        return;
    };
    for (question, kind) in [
        ("www.nsec.test.", RecordType::A),
        ("two.one.wild.nsec.test.", RecordType::A),
        ("one.wild.nsec3.test.", RecordType::A),
    ] {
        let message = ask_hickory(&net, question, kind).unwrap();
        assert!(
            matches!(summary(&message), DnssecSummary::Secure),
            "{question}"
        );
    }
}

#[test]
fn canary_a_cname_to_nodata_is_wrongly_bogus() {
    let Some(net) = internet(Signer::Bind, 0, |_| {}) else {
        return;
    };
    for question in ["alias.nsec.test.", "alias.nsec3.test."] {
        let result = ask_hickory(&net, question, RecordType::AAAA);
        assert!(is_bogus(&result), "{FIXED}: {question} {result:?}");
    }
}

#[test]
fn canary_b_one_label_nsec_wildcard_is_wrongly_bogus() {
    let Some(net) = internet(Signer::Bind, 0, |_| {}) else {
        return;
    };
    let result = ask_hickory(&net, "one.wild.nsec.test.", RecordType::A);
    assert!(is_bogus(&result), "{FIXED}: {result:?}");
}

/// The hole that makes our own check of every chain necessary.
#[test]
fn canary_c_missing_denial_behind_a_cname_is_wrongly_secure() {
    let Some(net) = internet(Signer::Bind, 0, |_| {}) else {
        return;
    };
    net.behave(
        NSEC,
        net::altered(|seen, reply| {
            if seen.kind != RecordType::AAAA {
                return;
            }
            if seen.name == "aboth.nsec.test." {
                reply.answers.truncate(2);
                reply.authorities.clear();
            } else if seen.name == "both.nsec.test." {
                reply.answers = vec![crate::recursion::a_record("junk.nsec.test.", "192.0.2.66")];
                reply.authorities.clear();
            }
        }),
    );
    let result = ask_hickory(&net, "aboth.nsec.test.", RecordType::AAAA);
    let still_broken = result
        .as_ref()
        .is_ok_and(|message| matches!(summary(message), DnssecSummary::Secure));
    assert!(still_broken, "{FIXED}: {result:?}");
}

/// Our check of a denial relies on this one verdict: a zone is unsigned if Hickory
/// says so about its SOA record. If that could happen to a signed zone, forged
/// denials below it would be believed. So it must not, whoever is in the way.
#[test]
fn canary_d_the_soa_of_a_signed_zone_is_never_insecure() {
    let zones = [("nsec.test.", NSEC), ("nsec3.test.", NSEC3)];
    let is_dnssec = |record: &Record| record.record_type().is_dnssec();
    let is_insecure = |result: &Result<Message, RecursorError>| {
        let is_insecure = |record: &Record| record.proof == Proof::Insecure;
        (result.as_ref()).is_ok_and(|message| message.all_sections().any(is_insecure))
    };
    // The signatures are gone, and with the second also the keys.
    let unsigned = move |_: &Seen, reply: &mut Message| {
        reply.answers.retain(|record| !is_dnssec(record));
        reply.authorities.retain(|record| !is_dnssec(record));
    };
    let no_signatures = |_: &Seen, reply: &mut Message| {
        let is_other = |record: &Record| record.record_type() != RecordType::RRSIG;
        reply.answers.retain(is_other);
        reply.authorities.retain(is_other);
    };
    // The parent claims, without proof, that there is no DS record.
    let no_ds = |_: &Seen, reply: &mut Message| {
        for section in [&mut reply.answers, &mut reply.authorities] {
            section.retain(|record| record.record_type() != RecordType::DS);
        }
    };
    for attack in ["none", "no signatures", "no keys", "no keys, no DS"] {
        for (zone, server) in zones {
            let Some(net) = internet(Signer::Bind, 0, |_| {}) else {
                return;
            };
            match attack {
                "none" => {}
                "no signatures" => net.behave(server, net::altered(no_signatures)),
                _ => net.behave(server, net::altered(unsigned)),
            }
            if attack == "no keys, no DS" {
                net.behave(TEST, net::altered(no_ds));
            }
            let result = ask_hickory(&net, zone, RecordType::SOA);
            if attack == "none" {
                let message = result.as_ref().unwrap();
                let is_secure = matches!(summary(message), DnssecSummary::Secure);
                assert!(
                    is_secure && !message.answers.is_empty(),
                    "{zone} {result:?}"
                );
            }
            assert!(
                !is_insecure(&result),
                "{zone}, attack: {attack}: {result:?}"
            );
        }
    }
    // The control: this is what it looks like for a zone that is not signed.
    let Some(net) = internet(Signer::Bind, 0, |_| {}) else {
        return;
    };
    let result = ask_hickory(&net, "plain.test.", RecordType::SOA);
    assert!(is_insecure(&result), "{result:?}");
}
