//! Properties of the cache that must hold for every reply, not just examples.

use std::{
    hash::{BuildHasher, RandomState},
    mem::size_of,
    time::{Duration, Instant},
};

use hickory_proto::{
    op::ResponseCode,
    rr::{DNSClass, LowerName, Name, RData, Record, RecordType},
};
use proptest::{collection::vec, prelude::*};

use super::{
    CachePolicy,
    store::{Lookup, Store},
    testing::{a, bogus, cname, positive, question, soa},
    weight::weigh,
};
use crate::{
    dns::{DnssecStatus, Question, Reply},
    resolve::ResolveError,
};

const S: Duration = Duration::from_secs(1);

/// TTLs near every boundary the policy has, and anything else.
fn any_ttl() -> impl Strategy<Value = u32> {
    prop_oneof![
        3 => prop::sample::select(vec![
            0, 1, 4, 5, 6, 9, 10, 11, 30, 31, 60, 899, 900, 901, 86_399, 86_400, 86_401,
            u32::MAX - 1, u32::MAX,
        ]),
        1 => any::<u32>(),
    ]
}

/// Every assigned code and some that are not.
fn any_code() -> impl Strategy<Value = ResponseCode> {
    (0_u8..2, 0_u8..16).prop_map(|(high, low)| ResponseCode::from(high, low))
}

fn any_status() -> impl Strategy<Value = DnssecStatus> {
    prop::sample::select(vec![
        DnssecStatus::Secure,
        DnssecStatus::Insecure,
        DnssecStatus::Bogus,
        DnssecStatus::Unchecked,
    ])
}

fn any_record() -> impl Strategy<Value = Record> {
    prop_oneof![
        any_ttl().prop_map(a),
        any_ttl().prop_map(cname),
        (any_ttl(), any_ttl()).prop_map(|(ttl, minimum)| soa(ttl, minimum)),
    ]
}

fn any_reply() -> impl Strategy<Value = Reply> {
    (
        any_code(),
        any_status(),
        vec(any_record(), 0..4),
        vec(any_record(), 0..4),
    )
        .prop_map(|(code, dnssec, answers, authorities)| Reply {
            answers,
            authorities,
            dnssec,
            ..Reply::empty(code)
        })
}

fn any_policy() -> impl Strategy<Value = CachePolicy> {
    (
        0_u64..120,
        1_u64..200_000,
        1_u64..2_000,
        0_u64..100_000,
        any::<bool>(),
    )
        .prop_map(|(min, max, negative, stale, prefetch)| CachePolicy {
            min_ttl: Duration::from_secs(min),
            max_ttl: Duration::from_secs(max),
            max_negative_ttl: Duration::from_secs(negative),
            serve_stale_for: Duration::from_secs(stale),
            prefetch,
            ..CachePolicy::default()
        })
}

fn records(reply: &Reply) -> impl Iterator<Item = &Record> {
    reply.answers.iter().chain(&reply.authorities)
}

fn is_negative(reply: &Reply) -> bool {
    reply.response_code == ResponseCode::NXDomain
        || !reply
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::A)
}

proptest! {
    /// No record is ever shown with more life than its owner, the caps and its
    /// age allow, and nothing underflows, whatever arrives and whenever it is read.
    #[test]
    fn no_record_outlives_its_ttl(
        policy in any_policy(),
        given in any_reply(),
        age_ms in prop_oneof![0_u64..700_000, 0_u64..400_000_000],
    ) {
        let store = Store::new(policy.clone());
        let (q, t) = (question("a.test."), Instant::now());
        let mut shown = given.clone();
        let lifetime = store.apply_policy(&mut shown, &q);

        let cached = matches!(given.response_code, ResponseCode::NoError | ResponseCode::NXDomain);
        let is_bogus = given.dnssec == DnssecStatus::Bogus;
        prop_assert_eq!(shown.dnssec, given.dnssec);
        if !cached {
            prop_assert_eq!(lifetime, Duration::ZERO);
        } else if is_bogus {
            prop_assert!(lifetime <= 10 * S);
            prop_assert!(records(&shown).all(|r| r.ttl <= 10));
        } else {
            for (before, after) in records(&given).zip(records(&shown)) {
                let floor = policy.min_ttl.as_secs();
                prop_assert!(u64::from(after.ttl) <= u64::from(before.ttl).max(floor));
                prop_assert!(u64::from(after.ttl) <= policy.max_ttl.as_secs());
                prop_assert!(lifetime <= Duration::from_secs(after.ttl.into()));
            }
            if is_negative(&given) {
                prop_assert!(lifetime <= policy.max_negative_ttl.max(5 * S));
            }
        }

        store.insert(&q, shown.clone(), lifetime, t, t);
        let age = Duration::from_millis(age_ms);
        match store.lookup(&q, t + age) {
            Lookup::Fresh { reply, .. } => {
                prop_assert!(age < lifetime);
                prop_assert_eq!(reply.dnssec, given.dnssec);
                for (before, after) in records(&shown).zip(records(&reply)) {
                    prop_assert_eq!(u64::from(after.ttl), u64::from(before.ttl).saturating_sub(age.as_secs()));
                    prop_assert!(is_bogus || after.ttl > 0);
                }
            }
            Lookup::Stale(reply) => {
                prop_assert!(!is_bogus);
                prop_assert!(age >= lifetime && age < lifetime + policy.serve_stale_for);
                prop_assert_eq!(reply.dnssec, DnssecStatus::Unchecked);
                prop_assert!(records(&reply).all(|r| r.ttl <= 30));
            }
            Lookup::Miss => {
                let retain = if is_bogus { lifetime } else { lifetime + policy.serve_stale_for };
                prop_assert!(lifetime.is_zero() || age >= retain, "lost a live entry");
            }
        }
    }

    /// Negative answers live no longer than the SOA's own TTL and MINIMUM.
    #[test]
    fn the_floor_never_lengthens_a_negative_answer(
        floor in 0_u64..120,
        ttl in 0_u32..200,
        minimum in 0_u32..200,
    ) {
        let store = Store::new(CachePolicy {
            min_ttl: Duration::from_secs(floor),
            ..CachePolicy::default()
        });
        let mut nx = Reply {
            authorities: std::vec![soa(ttl, minimum)],
            ..Reply::empty(ResponseCode::NXDomain)
        };
        let lifetime = store.apply_policy(&mut nx, &question("a.test."));
        prop_assert_eq!(lifetime, Duration::from_secs(ttl.min(minimum).into()));
    }

    /// Whatever happens to a question, data that failed validation is always
    /// labelled so, and it ends any older answer that is not still valid.
    #[test]
    fn failed_validation_is_never_forgotten(
        steps in vec((0_u8..5, 0_u64..40), 1..40),
        stale in any::<bool>(),
    ) {
        let store = Store::new(CachePolicy {
            serve_stale_for: if stale { 86_400 * S } else { Duration::ZERO },
            ..CachePolicy::default()
        });
        let (q, mut t) = (question("a.test."), Instant::now());
        // When the last good reply expires, unless failed validation replaced it.
        let mut good_until = None;
        // Validation has not failed since, so it may be used past that time.
        let mut unblemished = false;
        for (step, wait) in steps {
            t += Duration::from_secs(wait);
            let valid = good_until.is_some_and(|until| t < until);
            match step {
                0 | 1 => {
                    let mut reply = if step == 0 { positive(30) } else { bogus(30) };
                    let lifetime = store.apply_policy(&mut reply, &q);
                    store.insert(&q, reply, lifetime, t, t);
                    unblemished = step == 0;
                    if step == 0 {
                        good_until = Some(t + 30 * S);
                    } else if !valid {
                        good_until = None;
                    }
                }
                2 => {
                    store.insert_failure(&q, ResolveError::Bogus.into(), t);
                    unblemished = false;
                    if !valid {
                        good_until = None;
                    }
                }
                3 => store.insert_failure(&q, ResolveError::Timeout.into(), t),
                _ => {}
            }
            let valid = good_until.is_some_and(|until| t < until);
            match store.lookup(&q, t) {
                Lookup::Fresh { reply, .. } if reply.dnssec == DnssecStatus::Bogus => {
                    prop_assert!(!valid);
                }
                Lookup::Fresh { .. } => prop_assert!(valid),
                Lookup::Stale(_) => prop_assert!(stale && unblemished && !valid),
                Lookup::Miss => prop_assert!(!valid),
            }
        }
    }

    /// A name is one cache key however it is capitalised, and no two different
    /// names are ever the same key. Labels hold any bytes, as on the wire.
    #[test]
    fn names_are_keys_without_case(
        labels in vec(vec(any::<u8>(), 1..12), 1..5),
        flips in vec(any::<bool>(), 60),
        changed in any::<prop::sample::Index>(),
    ) {
        let ask = |labels: &[Vec<u8>]| Question {
            name: LowerName::new(&Name::from_labels(labels.iter().map(Vec::as_slice)).unwrap()),
            record_type: RecordType::A,
            class: DNSClass::IN,
        };
        let mut flips = flips.into_iter();
        let mixed: Vec<Vec<u8>> = labels
            .iter()
            .map(|label| {
                label
                    .iter()
                    .map(|byte| match flips.next() {
                        Some(true) if byte.is_ascii_lowercase() => byte.to_ascii_uppercase(),
                        Some(true) => byte.to_ascii_lowercase(),
                        _ => *byte,
                    })
                    .collect()
            })
            .collect();
        let (plain, mixed) = (ask(&labels), ask(&mixed));
        let hasher = RandomState::new();
        prop_assert_eq!(&plain, &mixed);
        prop_assert_eq!(hasher.hash_one(&plain), hasher.hash_one(&mixed));

        let mut other = labels.clone();
        let label = changed.index(other.len());
        other[label][0] = other[label][0].to_ascii_lowercase() ^ 0x80;
        let (store, t) = (Store::new(CachePolicy::default()), Instant::now());
        store.insert(&plain, positive(300), 300 * S, t, t);
        let hit = matches!(store.lookup(&mixed, t), Lookup::Fresh { .. });
        prop_assert!(hit);
        let miss = matches!(store.lookup(&ask(&other), t), Lookup::Miss);
        prop_assert!(miss);
        let chaos = Question { class: DNSClass::CH, ..plain };
        let miss = matches!(store.lookup(&chaos, t), Lookup::Miss);
        prop_assert!(miss);
    }

    /// The estimate counts at least the records and their data as sent, and
    /// grows with every record.
    #[test]
    fn weight_covers_every_record(
        blobs in vec((1_u16..60_000, vec(any::<u8>(), 1..2_000)), 0..10),
    ) {
        let q = question("a.test.");
        let mut reply = positive(1);
        let mut last = weigh(&q, &reply);
        for (code, bytes) in blobs {
            let floor = size_of::<Record>() + bytes.len();
            let data = RData::Unknown {
                code: RecordType::Unknown(code),
                rdata: hickory_proto::rr::rdata::NULL::with(bytes),
            };
            reply.authorities.push(super::testing::record(1, data));
            let weight = weigh(&q, &reply);
            prop_assert!((weight - last) as usize >= floor);
            last = weight;
        }
    }
}
