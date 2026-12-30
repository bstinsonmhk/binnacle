//! Second round of attempts to get past the bounds on the memory of the recursor.

use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    thread,
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{
            SVCB, TXT,
            name::NS,
            svcb::{Alpn, SvcParamKey, SvcParamValue},
        },
    },
};

use crate::{
    common,
    fake::{Denial, Lab, ip, lab, net::*},
};

const MIB: u64 = 1024 * 1024;

fn ask(lab: &Lab, client: u8, name: &str, kind: RecordType) -> Option<Message> {
    let request = common::question(name, kind).to_vec().unwrap();
    let reply = lab.server.exchange_from(
        [127, 0, 0, client].into(),
        &request,
        Duration::from_secs(10),
    )?;
    Message::from_vec(&reply).ok()
}

/// 240 lookups of four clients, or fewer, until the time is up.
fn flood(lab: &Lab, what: &str, lookups: usize, seconds: u64, kind: RecordType) -> u64 {
    let (next, good) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let start = Instant::now();
    let end = start + Duration::from_secs(seconds);
    thread::scope(|scope| {
        for n in 0..lookups {
            let (next, good) = (&next, &good);
            scope.spawn(move || {
                while Instant::now() < end && lab.server.memory().0 < 3_000 * MIB {
                    let number = next.fetch_add(1, Relaxed);
                    let client = 10 + u8::try_from(n % 4).unwrap();
                    let reply = ask(lab, client, &format!("n{number}.many.test."), kind);
                    let is_good = reply.is_some_and(|r| r.response_code == ResponseCode::NoError);
                    good.fetch_add(usize::from(is_good), Relaxed);
                }
            });
        }
    });
    let (now, most) = lab.server.memory();
    eprintln!(
        "{what}: {lookups} lookups, {next:?} names, {good:?} answered, {} upstream, {:?}, now {} MiB, most {} MiB",
        lab.net.total(),
        start.elapsed(),
        now / MIB,
        most / MIB
    );
    most / MIB
}

/// Replies that stay for long, at both sizes at once.
#[test]
#[ignore = "a measurement"]
fn y2_kept_for_long() {
    type Make = fn(&Name, usize) -> Vec<Record>;
    let text: Make = |name, bytes| {
        // The most strings per byte of the estimate.
        let text = TXT::try_new((0..bytes / 56).map(|_| *b"x")).unwrap();
        vec![Record::from_rdata(name.clone(), 86_400, RData::TXT(text))]
    };
    let servers: Make = |name, bytes| {
        (0..(bytes / 500).min(490))
            .map(|n| {
                let server = name.prepend_label(format!("s{n}")).unwrap();
                Record::from_rdata(name.clone(), 86_400, RData::NS(NS(server)))
            })
            .collect()
    };
    let service: Make = |name, bytes| {
        let alpn = SvcParamValue::Alpn(Alpn(vec![String::from("x"); 1]));
        (0..(bytes / 700).min(490))
            .map(|n| {
                let n = u16::try_from(n).unwrap() + 1;
                let data = SVCB::new(n, name.clone(), vec![(SvcParamKey::Alpn, alpn.clone())]);
                Record::from_rdata(name.clone(), 86_400, RData::SVCB(data))
            })
            .collect()
    };
    for (what, kind, make) in [
        ("text", RecordType::TXT, text),
        ("servers", RecordType::NS, servers),
        ("service", RecordType::SVCB, service),
    ] {
        for wait in [0, 400] {
            let Some(lab) = lab(|plan| {
                plan.zone("many.test.", &[ip(20)], Denial::Unsigned, "* TXT \"x\"\n");
            }) else {
                return;
            };
            lab.net.behave(
                ip(20),
                std::sync::Arc::new(move |seen: &Seen, mut reply: Message| {
                    let name = reply.queries[0].name().clone();
                    if seen.kind == kind && name.to_ascii().to_lowercase().starts_with('n') {
                        let is_large = name.to_ascii().to_lowercase().contains('0');
                        reply.authorities.clear();
                        reply.answers = make(&name, if is_large { 240_000 } else { 14_000 });
                    }
                    vec![Act::Wait(Duration::from_millis(wait)), Act::Send(reply)]
                }),
            );
            flood(&lab, &format!("{what}, {wait} ms"), 240, 60, kind);
        }
    }
}

/// Somebody else's large answers while the few places for them are taken all the time.
#[test]
#[ignore = "a measurement"]
fn y3_large_answers_of_others() {
    for delay in [30, 100, 200] {
        for attackers in [0, 60, 180] {
            let long = format!("* TXT{}\n", " x".repeat(200)).repeat(1);
            let Some(lab) = lab(|plan| {
                plan.zone("many.test.", &[ip(20)], Denial::Unsigned, "* TXT \"x\"\n");
                plan.zone("mine.test.", &[ip(21)], Denial::Nsec, &long);
            }) else {
                return;
            };
            let wait = Duration::from_millis(delay);
            for far in [1, 2, 21] {
                lab.net.behave(ip(far), slow(wait));
            }
            lab.net.behave(
                ip(20),
                altered(|_, reply| {
                    let name = reply.queries[0].name().clone();
                    let text = TXT::try_new((0..4_000).map(|_| *b"x")).unwrap();
                    reply.answers = vec![Record::from_rdata(name, 86_400, RData::TXT(text))];
                }),
            );
            // Known for a while, as at home.
            for n in 0..5 {
                ask(&lab, 2, &format!("warm{n}.mine.test."), RecordType::TXT);
            }
            let busy = AtomicBool::new(true);
            let next = AtomicUsize::new(0);
            let (mut times, mut failed) = (Vec::new(), 0);
            let before = lab.net.seen_by(ip(21)).len();
            thread::scope(|scope| {
                for n in 0..attackers {
                    let (lab, next, busy) = (&lab, &next, &busy);
                    scope.spawn(move || {
                        while busy.load(Relaxed) {
                            let number = next.fetch_add(1, Relaxed);
                            let from = 10 + u8::try_from(n % 4).unwrap();
                            ask(lab, from, &format!("n{number}.many.test."), RecordType::TXT);
                        }
                    });
                }
                thread::sleep(Duration::from_secs(1));
                for n in 0..40 {
                    let start = Instant::now();
                    let reply = ask(&lab, 2, &format!("v{n}.mine.test."), RecordType::TXT);
                    times.push(start.elapsed());
                    failed += usize::from(reply.is_none_or(|r| r.answers.is_empty()));
                }
                busy.store(false, Relaxed);
            });
            times.sort();
            eprintln!(
                "{delay} ms away, {attackers} attacking lookups ({next:?} names): {failed} of 40 failed, \
                 median {:?}, longest {:?}, {} queries to the zone, {} MiB",
                times[20],
                times[39],
                lab.net.seen_by(ip(21)).len() - before,
                lab.server.memory().1 / MIB
            );
        }
    }
}

/// What ordinary failures cost once no more large names can be noted.
#[test]
#[ignore = "a measurement"]
fn y4_no_room_to_note_large_names() {
    let Some(lab) = lab(|plan| {
        plan.zone("many.test.", &[ip(20)], Denial::Unsigned, "* TXT \"x\"\n");
        plan.zone("mine.test.", &[ip(21)], Denial::Nsec, "* TXT x\n");
        plan.zone("broken.test.", &[ip(22)], Denial::Nsec, "* TXT x\n");
    }) else {
        return;
    };
    lab.net.behave(
        ip(20),
        altered(|_, reply| {
            let name = reply.queries[0].name().clone();
            let text = TXT::try_new((0..600).map(|_| *b"x")).unwrap();
            reply.answers = vec![Record::from_rdata(name, 86_400, RData::TXT(text))];
        }),
    );
    lab.net.behave(ip(22), fails_with(ResponseCode::ServFail));
    let measure = |what: &str| {
        for (zone, n) in [("mine", 10), ("broken", 10)] {
            let before = lab.net.total();
            let start = Instant::now();
            let mut good = 0;
            for n in 0..n {
                let reply = ask(&lab, 2, &format!("{what}{n}.{zone}.test."), RecordType::TXT);
                good += usize::from(reply.is_some_and(|r| !r.answers.is_empty()));
            }
            eprintln!(
                "{what}: {zone}: {good} of {n} good, {} queries, {:?}",
                lab.net.total() - before,
                start.elapsed()
            );
        }
    };
    measure("before");
    let next = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..40 {
            scope.spawn(|| {
                loop {
                    let n = next.fetch_add(1, Relaxed);
                    if n > 1_100 {
                        break;
                    }
                    ask(&lab, 10, &format!("n{n}.many.test."), RecordType::TXT);
                }
            });
        }
    });
    measure("after");
}

/// A forged large answer stays bogus on both sides of the move, also when it is asked
/// for many times at once, and right ones next to it stay secure.
#[test]
fn y6_forged_large_answers_stay_bogus() {
    let long = format!("* TXT{}\n", " x".repeat(200));
    let Some(lab) = lab(|plan| {
        plan.zone("mine.test.", &[ip(21)], Denial::Nsec, &long);
    }) else {
        return;
    };
    lab.net.behave(
        ip(21),
        altered(|_, reply| {
            let name = reply.queries[0].name().to_ascii().to_lowercase();
            if name.starts_with("forged") {
                for record in &mut reply.answers {
                    if let RData::TXT(_) = record.data {
                        let text = TXT::try_new((0..300).map(|_| *b"y")).unwrap();
                        record.data = RData::TXT(text);
                    }
                }
            } else if name.starts_with("bare") {
                (reply.answers).retain(|record| record.record_type() == RecordType::TXT);
                reply.authorities.clear();
            }
        }),
    );
    for round in 0..100 {
        thread::scope(|scope| {
            for n in 0..9 {
                let lab = &lab;
                scope.spawn(move || {
                    let what = ["forged", "bare", "good"][n % 3];
                    let name = format!("{what}{round}.mine.test.");
                    let request = common::dnssec_question(&name, RecordType::TXT);
                    let reply = lab.server.send_tcp(&request);
                    let is_good = !reply.answers.is_empty() && reply.authentic_data;
                    if what == "good" {
                        assert!(is_good, "{name} {reply:?}");
                    } else {
                        assert_eq!(
                            reply.response_code,
                            ResponseCode::ServFail,
                            "{name} {:?}",
                            (reply.metadata, reply.answers.len(), reply.answers.first())
                        );
                    }
                });
            }
        });
    }
}
