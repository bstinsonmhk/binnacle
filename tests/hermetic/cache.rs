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
    common::{self, Server},
    fake::{Denial, Files, Lab, NSEC, PLAIN, ip, lab, lab_with, net},
    filtering::{eventually, extended_errors},
    interface::{Settings, read_log, read_metric},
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

const SHORT: &str = "www.short.test.";
/// The extended error of RFC 8914 for an answer that has expired.
const STALE: u16 = 3;

/// A lab with a signed name whose answer has a TTL of one second and has been
/// given once.
fn short_lived(settings: Settings) -> Option<Lab> {
    if common::not_for_unbound("it is set up without stale answers") {
        return None;
    }
    let lab = lab_with(settings.launch(), |plan| {
        plan.zone("short.test.", &[ip(20)], Denial::Nsec, "www 1 A 192.0.2.20");
    })?;
    let fresh = lab.check(SHORT, A, Want::Secure(&["192.0.2.20"]));
    assert!(extended_errors(&fresh.message).is_empty());
    Some(lab)
}

fn let_it_expire() {
    sleep(Duration::from_millis(1_100));
}

#[test]
fn h79_an_expired_answer_is_used_when_the_servers_go_silent() {
    let files = Files::new();
    let state = files.directory("state");
    let Some(lab) = short_lived(Settings::new().state(&state)) else {
        return;
    };
    lab.net.behave(ip(20), net::silent());
    let_it_expire();
    let queries = lab.net.count(SHORT, A);

    // Without AD, which `Insecure` checks.
    let old = Want::Insecure(&["192.0.2.20"]);
    let first = lab.check(SHORT, A, old);
    assert_eq!(extended_errors(&first.message), [STALE]);
    assert!(answer_ttl(&first) <= 30, "{}", first.message);
    assert!(lab.net.count(SHORT, A) > queries, "no fresh lookup first");
    assert!(first.took > Duration::from_secs(1), "{:?}", first.took);
    assert!(common::in_time(first.took, Duration::from_millis(2_200)));

    // Nobody else has to wait for the servers right after that.
    let second = lab.check(SHORT, A, old);
    assert_eq!(extended_errors(&second.message), [STALE]);
    assert!(common::in_time(second.took, Duration::from_millis(500)));
    // The client did not ask for DNSSEC or use EDNS, so it is not told.
    assert_eq!(lab.ask_plainly(SHORT, A).data(A), ["192.0.2.20"]);

    let metric = r#"result="stale""#;
    let stale = read_metric(&lab.server, "binnacle_cache_lookups_total", metric);
    assert_eq!(stale, Some(3.0));
    let rows = eventually("four rows", || {
        let rows = read_log(&state)?;
        let done = rows.len() == 4;
        done.then_some(())
            .ok_or(format!("{rows:#?}"))
            .map(|()| rows)
    });
    let caches: Vec<_> = rows.iter().map(|row| row.cache.as_deref()).collect();
    assert_eq!(
        caches,
        [Some("miss"), Some("stale"), Some("stale"), Some("stale")]
    );

    // The truth is back as soon as the servers are.
    lab.net.recover(ip(20));
    let fresh = Want::Secure(&["192.0.2.20"]);
    lab.check_within(Duration::from_secs(40), SHORT, A, fresh);
}

#[test]
fn h79_an_expired_answer_never_replaces_one_that_fails_validation() {
    let Some(lab) = short_lived(Settings::new()) else {
        return;
    };
    lab.net.edit("short.test.", |zone, _| {
        let set = zone.set(SHORT, A);
        set.records[0].data = RData::A("192.0.2.66".parse().unwrap());
    });
    let_it_expire();
    lab.check(SHORT, A, Want::ServFail);
    // Not later either, when the servers do not answer at all.
    lab.net.behave(ip(20), net::silent());
    let end = Instant::now() + Duration::from_secs(12);
    while Instant::now() < end {
        lab.check(SHORT, A, Want::ServFail);
        sleep(Duration::from_millis(500));
    }
    lab.check_control();
}

#[test]
fn h79_expired_answers_can_be_turned_off_or_end_at_the_limit() {
    for (settings, wait) in [
        (Settings::new().arg("--serve-stale=0"), 0),
        (Settings::new().env("BINNACLE_SERVE_STALE", "0"), 0),
        (Settings::new().arg("--serve-stale=1"), 1),
    ] {
        let Some(lab) = short_lived(settings) else {
            return;
        };
        lab.net.behave(ip(20), net::silent());
        let_it_expire();
        sleep(Duration::from_secs(wait));
        lab.check(SHORT, A, Want::ServFail);
        lab.check_control();
    }
}

/// One server with `--prefetch` and one without, on the same name servers. The
/// shortest answer that is refreshed early lives for a minute, so this waits for
/// real: until the name servers are asked again, not for a fixed time.
#[test]
fn h80_prefetch_refreshes_a_name_shortly_before_it_expires() {
    const EARLY: &str = "early.minute.test.";
    const LATE: &str = "late.minute.test.";
    if common::not_for_unbound("it has another flag for this") {
        return;
    }
    let Some(lab) = lab(|plan| {
        let text = "early 60 A 192.0.2.20\nlate 60 A 192.0.2.21";
        plan.zone("minute.test.", &[ip(20)], Denial::Nsec, text);
    }) else {
        return;
    };
    let with = lab.another(&["--prefetch"], &[]);
    let ask = |server: &Server, name: &str| {
        let reply = server.send_udp(&common::dnssec_question(name, A));
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        reply.answers[0].ttl
    };
    let start = Instant::now();
    assert_eq!((ask(&with, EARLY), ask(&lab.server, LATE)), (60, 60));
    let asked = |name| lab.net.count(name, A);
    let (early, late) = (asked(EARLY), asked(LATE));
    // Every answer comes from the cache, and one of them starts the refresh. The
    // next may already have the new TTL, so the lowest is the one that counts.
    let mut lowest = 60;
    while asked(EARLY) == early {
        sleep(Duration::from_millis(250));
        lowest = lowest.min(ask(&with, EARLY));
        assert!(start.elapsed() < Duration::from_secs(59), "no refresh");
        ask(&lab.server, LATE);
    }
    assert!((4..=7).contains(&lowest), "refreshed at {lowest} s");
    // Without the option, the same questions at the same times asked nobody.
    assert_eq!(asked(LATE), late);
    assert!(ask(&lab.server, LATE) <= 7);

    eventually("a fresh answer in the cache", || {
        let ttl = ask(&with, EARLY);
        (ttl > 50).then_some(()).ok_or(format!("TTL {ttl}"))
    });
    let metric = |server| read_metric(server, "binnacle_cache_prefetches_total", "");
    assert_eq!(metric(&with), Some(1.0));
    assert_eq!(metric(&lab.server), Some(0.0));
    let misses = r#"result="miss""#;
    let misses = read_metric(&with, "binnacle_cache_lookups_total", misses);
    assert_eq!(misses, Some(1.0), "a client had to wait");
}
