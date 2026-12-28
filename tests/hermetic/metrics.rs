//! `/metrics` counts what happened. Compares two scrapes, never absolute values.

use std::{collections::BTreeMap, time::Duration};

use hickory_proto::{op::ResponseCode, rr::RecordType};

use crate::{
    ask::Want,
    common,
    fake::{Denial, Lab, ip, lab, net},
};

const A: RecordType = RecordType::A;
const HIT: &str = r#"binnacle_cache_lookups_total{result="hit"}"#;
const MISS: &str = r#"binnacle_cache_lookups_total{result="miss"}"#;
const RESOLVED: &str = "binnacle_upstream_duration_seconds_count";
const ENTRIES: &str = "binnacle_cache_entries";

fn series(kind: &str, code: &str, outcome: &str) -> String {
    format!(r#"binnacle_queries_total{{type="{kind}",rcode="{code}",outcome="{outcome}"}}"#)
}

/// Every sample, by name and labels.
fn scrape(lab: &Lab) -> BTreeMap<String, f64> {
    let text = lab.server.metrics();
    let (_, body) = text.split_once("\r\n\r\n").unwrap();
    body.lines()
        .filter(|line| !line.starts_with('#') && line.contains(' '))
        .map(|line| {
            let (series, value) = line.rsplit_once(' ').unwrap();
            (series.to_owned(), value.parse().unwrap())
        })
        .collect()
}

/// Runs `action` and returns how much each sample grew.
fn change(lab: &Lab, action: impl FnOnce()) -> impl Fn(&str) -> f64 {
    let before = scrape(lab);
    action();
    let after = scrape(lab);
    move |series| {
        let value = |scrape: &BTreeMap<String, f64>| scrape.get(series).copied().unwrap_or(0.0);
        value(&after) - value(&before)
    }
}

fn start(build: impl FnOnce(&mut crate::fake::Plan)) -> Option<Lab> {
    if common::not_for_unbound("it has no such endpoint") {
        return None;
    }
    lab(build)
}

#[track_caller]
fn assert_changes(grew: impl Fn(&str) -> f64, expected: &[(&str, f64)]) {
    for (series, by) in expected {
        assert!(
            (grew(series) - by).abs() < 0.01,
            "{series} grew by {}",
            grew(series)
        );
    }
}

#[test]
fn m01_m02_a_cold_name_and_the_same_again() {
    let Some(lab) = start(|_| {}) else { return };
    let ask = || {
        lab.check("www.nsec.test.", A, Want::Secure(&["192.0.2.1"]));
    };
    assert_changes(
        change(&lab, ask),
        &[
            (&series("A", "NOERROR", "answered"), 1.0),
            (&series("A", "NOERROR", "cached"), 0.0),
            (MISS, 1.0),
            (HIT, 0.0),
            (RESOLVED, 1.0),
            (ENTRIES, 1.0),
        ],
    );
    assert_changes(
        change(&lab, ask),
        &[
            (&series("A", "NOERROR", "answered"), 0.0),
            (&series("A", "NOERROR", "cached"), 1.0),
            (MISS, 0.0),
            (HIT, 1.0),
            (RESOLVED, 0.0),
            (ENTRIES, 0.0),
        ],
    );
}

#[test]
fn m03_nxdomain_is_an_answer() {
    let Some(lab) = start(|_| {}) else { return };
    let grew = change(&lab, || {
        lab.check("missing.nsec.test.", A, Want::NxDomain(true));
    });
    assert_changes(grew, &[(&series("A", "NXDOMAIN", "answered"), 1.0)]);
}

#[test]
fn m04_bogus_and_dead_names_are_failures() {
    let Some(lab) = start(|plan| {
        plan.zone(
            "dead.test.",
            &[ip(20)],
            Denial::Unsigned,
            "www A 192.0.2.20",
        );
    }) else {
        return;
    };
    lab.net.edit("nsec.test.", |zone, _| {
        zone.set("www.nsec.test.", A).sigs.clear();
    });
    lab.net.behave(ip(20), net::silent());
    let grew = change(&lab, || {
        lab.check("www.nsec.test.", A, Want::ServFail);
        lab.check("www.dead.test.", A, Want::ServFail);
    });
    assert_changes(grew, &[(&series("A", "SERVFAIL", "failed"), 2.0)]);
}

#[test]
fn m05_every_query_is_counted_once() {
    let Some(lab) = start(|_| {}) else { return };
    let mut sent = 0.0;
    let before = scrape(&lab);
    for question in ["www.nsec.test.", "missing.nsec3.test.", "alias.plain.test."] {
        for kind in [A, RecordType::AAAA, RecordType::TXT] {
            for _ in 0..2 {
                lab.server.query(question, kind);
                lab.server.query_tcp(question, kind);
                sent += 2.0;
            }
        }
    }
    let answered = lab.server.query("www.nsec.test.", A);
    assert_eq!(answered.metadata.response_code, ResponseCode::NoError);
    sent += 1.0;
    let total = |scrape: &BTreeMap<String, f64>, prefix: &str| -> f64 {
        let matching = scrape
            .iter()
            .filter(|(series, _)| series.starts_with(prefix));
        matching.map(|(_, value)| value).sum()
    };
    let after = scrape(&lab);
    for prefix in [
        "binnacle_queries_total",
        "binnacle_query_duration_seconds_count",
    ] {
        let grew = total(&after, prefix) - total(&before, prefix);
        assert!((grew - sent).abs() < 0.01, "{prefix}: {grew} of {sent}");
    }
}

/// Plan id M-06. No name server is asked, and nothing counts as a query.
#[test]
fn m06_malformed_messages_are_counted() {
    let Some(lab) = start(|_| {}) else { return };
    let header = |flags: u8, questions: u8| [7, 7, flags, 0, 0, questions, 0, 0, 0, 0, 0, 0];
    let question = common::question("www.plain.test.", A).to_vec().unwrap();
    let mut cut = question.clone();
    cut.truncate(20);
    let mut response = question;
    response[2] |= 0x80;
    let messages: [&[u8]; 4] = [&header(1, 1), &cut, &header(1, 0), &response];
    let before = scrape(&lab);
    for bytes in messages {
        lab.server.exchange(bytes, Duration::from_millis(200));
    }
    let after = scrape(&lab);
    let grew = |series: &str| after.get(series).unwrap() - before.get(series).unwrap();
    let rejected = |reason| {
        grew(&format!(
            r#"binnacle_requests_rejected_total{{reason="{reason}"}}"#
        ))
    };
    assert!((rejected("malformed") - 3.0).abs() < 0.01);
    assert!((rejected("not_a_query") - 1.0).abs() < 0.01);
    assert!(
        !after
            .keys()
            .any(|s| s.starts_with("binnacle_queries_total"))
    );
    assert_eq!(lab.net.total(), 0, "{}", lab.net.log());
}
