//! Seed files made to do harm: written by mistake, or by whoever got into the
//! repository.

use std::{collections::HashSet, fmt::Write as _, path::Path, time::Instant};

use binnacle_dns::{
    dns::{DnssecStatus, Question},
    seed::{MAX_BYTES, Seed},
    zone::{Answer, Zones},
};
use hickory_proto::rr::{DNSClass, LowerName, RecordType};
use proptest::prelude::*;

use crate::{common, fake::Files, filtering::start, interface::Settings};

fn parse(text: &str) -> Result<Seed, String> {
    Seed::parse(text.as_bytes(), Path::new("seed.yaml")).map_err(|error| error.to_string())
}

fn ask(zones: &Zones, name: &str, record_type: RecordType) -> Answer {
    zones.answer(&Question {
        name: LowerName::new(&name.parse().unwrap()),
        record_type,
        class: DNSClass::IN,
    })
}

/// The most names that one address can have.
const MOST: usize = 100;

/// A file with this many names for one address, so that a short question is about all
/// of them.
fn names_for_one_address(count: usize) -> String {
    let mut text = "version: 1\nzones:\n- name: lan\n  lockdown: true\n  records:\n".to_owned();
    for n in 0..count {
        writeln!(text, "  - {{name: n{n}.lan, type: A, value: 10.0.0.1}}").unwrap();
    }
    text
}

/// A file of about this size, in which every name has an address of its own.
fn large(size: usize) -> String {
    let mut text = names_for_one_address(0);
    for n in 0_u32.. {
        let address = std::net::Ipv4Addr::from(0x0a00_0000 + n);
        let line = format!("  - {{name: n{n}.lan, type: A, value: {address}}}\n");
        if text.len() + line.len() > size {
            break;
        }
        text += &line;
    }
    text
}

/// One small question must not cost much more than another.
#[test]
fn a_reverse_lookup_of_a_busy_address_stays_cheap() {
    const ROUNDS: u32 = 200;
    let error = parse(&names_for_one_address(MOST + 1)).unwrap_err();
    assert!(error.contains("ptr: false"), "{error}");
    let files = Files::new();
    let path = files.write("seed.yaml", &names_for_one_address(MOST));
    let Some(lab) = start(Settings::new().arg(format!("--seed={path}")).launch()) else {
        return;
    };
    let cost = |name: &str, kind| {
        let (began, before) = (Instant::now(), lab.server.processor_time());
        for _ in 0..ROUNDS {
            let _ = lab.server.send_udp(&common::question(name, kind));
        }
        let cost = lab.server.processor_time().saturating_sub(before) / ROUNDS;
        common::announce(
            name,
            &format!("{cost:?} each, {:?} in all", began.elapsed()),
        );
        cost
    };
    let plain = cost("n1.lan.", RecordType::A);
    let busy = cost("1.0.0.10.in-addr.arpa.", RecordType::PTR);
    let reply = lab
        .server
        .query_tcp("1.0.0.10.in-addr.arpa.", RecordType::PTR);
    assert!(
        busy < std::time::Duration::from_millis(1)
            && !reply.metadata.truncation
            && reply.answers.len() == MOST,
        "{busy:?} for each lookup, {plain:?} for an ordinary one; over TCP: {} answers, \
         truncated: {}",
        reply.answers.len(),
        reply.metadata.truncation
    );
}

/// What is accepted can be exported, and the export can be used as a seed file.
#[test]
fn the_export_of_a_large_file_is_accepted() {
    // The canonical form is longer than this one.
    let error = parse(&large(MAX_BYTES)).unwrap_err();
    assert!(error.contains("canonical form"), "{error}");
    let mut largest = 0;
    for part in 50..100 {
        let Ok(seed) = parse(&large(MAX_BYTES / 100 * part)) else {
            break;
        };
        let text = seed.to_yaml();
        largest = text.len();
        assert_eq!(parse(&text).as_ref(), Ok(&seed), "{largest} bytes");
    }
    // It came close to the limit.
    assert!(largest > MAX_BYTES / 100 * 97, "{largest}");
}

const TYPES: [RecordType; 9] = [
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::TXT,
    RecordType::PTR,
    RecordType::DS,
    RecordType::DNSKEY,
    RecordType::SOA,
    RecordType::HTTPS,
];

/// Names from few labels, so that they often meet. Nothing in `lan` is looked up, while
/// `test` also exists only at home, but is.
fn name() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(vec!["a", "b", "c", "lan", "test"]),
        1..5,
    )
    .prop_map(|labels| labels.join("."))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]

    /// Written without the code under test: which names a file may speak for.
    #[test]
    fn no_file_answers_for_a_name_that_is_not_its_own(
        zones in prop::collection::btree_map(name(), (0_usize..3, prop::collection::vec(
            (name(), any::<bool>(), 0_usize..4, name()), 0..5)), 1..4),
        question in name(),
        kind in prop::sample::select(TYPES.to_vec()),
    ) {
        let mut text = "version: 1\nzones:\n".to_owned();
        let mut taken = HashSet::new();
        for (zone, (mode, records)) in &zones {
            let mode = ["{}", "whole_names: true", "lockdown: true"][*mode];
            let mode = if mode == "{}" { "ttl: 5" } else { mode };
            writeln!(text, "- name: {zone}\n  {mode}").unwrap();
            let mut lines = String::new();
            for (prefix, star, kind, target) in records {
                let star = if *star { "*." } else { "" };
                let name = format!("{star}{prefix}.{zone}");
                if !taken.insert(name.clone()) {
                    continue;
                }
                let (kind, value) = [("A", "10.0.0.1"), ("AAAA", "'fd00::1'"), ("TXT", "x"),
                    ("CNAME", target.as_str())][*kind];
                writeln!(lines, "  - {{name: '{name}', type: {kind}, value: {value}}}").unwrap();
            }
            if !lines.is_empty() {
                write!(text, "  records:\n{lines}").unwrap();
            }
        }
        let Ok(seed) = parse(&text) else { return Ok(()) };
        let below = |zone: &str| question == zone || question.ends_with(&format!(".{zone}"));
        let owner = seed.zones().iter()
            .filter(|zone| below(zone.name.to_ascii().trim_end_matches('.')))
            .max_by_key(|zone| zone.name.num_labels());
        let listed = owner.is_some_and(|zone| zone.entries.iter().any(|entry| {
            let name = entry.name.to_ascii();
            let name = name.trim_end_matches('.');
            name == question || name.strip_prefix("*.")
                .is_some_and(|parent| question.ends_with(&format!(".{parent}")))
        }));
        match ask(&Zones::new(&seed), &format!("{question}."), kind) {
            Answer::Pass => {}
            Answer::Reply(reply) => {
                let never_public = below("lan");
                prop_assert!(owner.is_some() || never_public, "{question} {kind} answered by\n{text}");
                // Without lockdown, only what is listed can be local. DS of a zone in
                // another one is about the zone above.
                let locked = seed.zones().iter()
                    .any(|zone| zone.lockdown && below(zone.name.to_ascii().trim_end_matches('.')));
                prop_assert!(listed || locked || never_public, "{question} {kind} answered by\n{text}");
                prop_assert_ne!(reply.dnssec, DnssecStatus::Secure);
                for record in &reply.answers[..reply.answers.len().min(1)] {
                    prop_assert_eq!(record.name.to_ascii().to_lowercase(), format!("{question}."));
                }
            }
            Answer::Partly(part) => prop_assert!(listed || part.alias_target().is_none(),
                "{question} {kind} answered by\n{text}"),
        }
    }
}
