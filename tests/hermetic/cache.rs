//! What is remembered, for whom, and for how long.

use std::{
    collections::BTreeSet,
    thread::sleep,
    time::{Duration, Instant},
};

use hickory_proto::{
    op::ResponseCode,
    rr::{RData, RecordType},
};

use crate::{
    ask::{Got, Want, at_once},
    fake::{Denial, NSEC, PLAIN, ip, lab, net},
};

const A: RecordType = RecordType::A;
const AAAA: RecordType = RecordType::AAAA;

fn answer_ttl(got: &Got) -> u32 {
    got.message.answers[0].ttl
}

fn soa_ttl(got: &Got) -> u32 {
    let mut soas = got.message.authorities.iter();
    soas.find(|r| r.record_type() == RecordType::SOA)
        .unwrap()
        .ttl
}

/// The one test that has to let real time pass.
#[test]
fn h70_ttl_counts_down() {
    let Some(lab) = lab(|plan| {
        plan.zone("short.test.", &[ip(20)], Denial::Nsec, "www 5 A 192.0.2.20");
    }) else {
        return;
    };
    let want = Want::Secure(&["192.0.2.20"]);
    let first = lab.check("www.short.test.", A, want);
    assert_eq!(answer_ttl(&first), 5, "{}", first.message);
    let queries = lab.net.total();
    sleep(Duration::from_secs(2));
    let second = lab.check("www.short.test.", A, want);
    assert!((2..=4).contains(&answer_ttl(&second)), "{}", second.message);
    assert_eq!(lab.net.total(), queries, "{}", lab.net.log());
}

#[test]
fn h71_expiry_asks_upstream_again() {
    let Some(lab) = lab(|plan| {
        plan.zone(
            "short.test.",
            &[ip(20)],
            Denial::Unsigned,
            "www 1 A 192.0.2.20",
        );
    }) else {
        return;
    };
    let want = Want::Insecure(&["192.0.2.20"]);
    lab.check("www.short.test.", A, want);
    let start = Instant::now();
    while lab.net.count("www.short.test.", A) < 2 {
        assert!(start.elapsed() < Duration::from_secs(5), "never expired");
        sleep(Duration::from_millis(100));
        let got = lab.check("www.short.test.", A, want);
        assert!(answer_ttl(&got) <= 1, "{}", got.message);
    }
    assert!(
        start.elapsed() > Duration::from_millis(500),
        "not cached at all"
    );
}

/// RFC 2308: the smaller of the SOA's own TTL and its MINIMUM field.
#[test]
fn h72_negative_ttl() {
    let Some(lab) = lab(|plan| {
        for (n, origin) in [(20, "minimum.test."), (21, "ttl.test.")] {
            plan.zone(origin, &[ip(n)], Denial::Unsigned, "www A 192.0.2.20");
        }
    }) else {
        return;
    };
    for (origin, ttl, minimum) in [("minimum.test.", 300, 60), ("ttl.test.", 60, 300)] {
        lab.net.edit(origin, |zone, _| {
            let soa = &mut zone.set(origin, RecordType::SOA).records[0];
            soa.ttl = ttl;
            let RData::SOA(data) = &mut soa.data else {
                panic!("not that type")
            };
            data.minimum = minimum;
        });
        for (question, kind, want) in [
            (format!("missing.{origin}"), A, Want::NxDomain(false)),
            (format!("www.{origin}"), AAAA, Want::NoData(false)),
        ] {
            for state in ["fresh", "cached"] {
                let got = lab.check(&question, kind, want);
                let ttl = soa_ttl(&got);
                assert!((55..=60).contains(&ttl), "{question} {kind} {state}: {ttl}");
            }
            assert_eq!(lab.net.count(&question, kind), 1, "{}", lab.net.log());
        }
    }
}

/// Without an SOA there is nothing to say how long the answer holds.
#[test]
fn h73_nxdomain_without_soa_is_not_kept() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.net.behave(
        PLAIN,
        net::altered(|seen, reply| {
            if seen.name.starts_with("missing.") {
                reply.authorities.clear();
            }
        }),
    );
    let got = lab.ask("missing.plain.test.", A);
    assert!(
        [ResponseCode::NXDomain, ResponseCode::ServFail].contains(&got.code()),
        "{}",
        got.message
    );
    lab.net.recover(PLAIN);
    // As a failure it may be remembered for 5 s.
    let limit = Duration::from_secs(8);
    lab.check_within(limit, "missing.plain.test.", A, Want::NxDomain(false));
}

#[test]
fn h74_failures_are_forgotten_soon() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.net
        .behave(PLAIN, net::fails_with(ResponseCode::ServFail));
    lab.check("www.plain.test.", A, Want::ServFail);
    lab.net.recover(PLAIN);
    let limit = Duration::from_secs(8);
    lab.check_within(limit, "www.plain.test.", A, Want::Insecure(&["192.0.2.6"]));
}

/// RFC 9520: a client that retries a failing name must not cost a full
/// resolution each time.
#[test]
fn s4_failures_are_remembered_for_a_moment() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.net
        .behave(PLAIN, net::fails_with(ResponseCode::ServFail));
    lab.check("www.plain.test.", A, Want::ServFail);
    let queries = lab.net.total();
    for _ in 0..5 {
        lab.check("www.plain.test.", A, Want::ServFail);
    }
    assert_eq!(lab.net.total(), queries, "{}", lab.net.log());
}

/// One entry serves clients with and without DO, whichever came first.
#[test]
fn h75_clients_that_differ_in_do_share_an_entry() {
    let Some(lab) = lab(|_| {}) else { return };
    let with = |question: &str| {
        let got = lab.ask(question, A);
        assert!(got.authentic(), "{}", got.message);
        assert!(got.count(RecordType::RRSIG) > 0, "{}", got.message);
        lab.net.total()
    };
    let without = |question: &str| {
        let got = lab.ask_plainly(question, A);
        assert!(!got.authentic(), "{}", got.message);
        assert_eq!(got.count(RecordType::RRSIG), 0, "{}", got.message);
        assert_eq!(got.data(A).len(), 1, "{}", got.message);
        lab.net.total()
    };
    assert_eq!(with("www.nsec.test."), without("www.nsec.test."));
    assert_eq!(without("other.nsec.test."), with("other.nsec.test."));
}

#[test]
fn h76_types_are_not_confused() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.check("missing.nsec.test.", A, Want::NxDomain(true));
    lab.check("missing.nsec.test.", AAAA, Want::NxDomain(true));
    lab.check("www.nsec.test.", AAAA, Want::NoData(true));
    lab.check("www.nsec.test.", A, Want::Secure(&["192.0.2.1"]));
    lab.check("both.nsec.test.", A, Want::Secure(&["192.0.2.3"]));
    lab.check("both.nsec.test.", AAAA, Want::Secure(&["2001:db8::3"]));
}

/// Also checks that the question comes back in the client's letter case, which
/// clients that randomise it rely on.
#[test]
fn h77_letter_case_does_not_matter_but_is_echoed() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.check("wWw.PlAiN.tEsT.", A, Want::Insecure(&["192.0.2.6"]));
    let queries = lab.net.total();
    for question in ["www.plain.test.", "WWW.PLAIN.TEST."] {
        let got = lab.check(question, A, Want::Insecure(&["192.0.2.6"]));
        let echoed = got.message.queries[0].name().to_ascii();
        assert_eq!(echoed, question);
    }
    assert_eq!(lab.net.total(), queries, "{}", lab.net.log());
}

#[test]
fn h78_identical_questions_at_once_are_resolved_once() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.net.behave(NSEC, net::slow(Duration::from_millis(300)));
    let answers = at_once(&[(); 100], |()| lab.ask("www.nsec.test.", A).data(A));
    let answers: BTreeSet<_> = answers.into_iter().collect();
    assert_eq!(answers.into_iter().collect::<Vec<_>>(), [["192.0.2.1"]]);
    let queries = lab.net.count("www.nsec.test.", A);
    assert!((1..=2).contains(&queries), "{queries} queries upstream");
}
