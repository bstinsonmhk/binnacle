//! Attempts to get past the bounds on the memory of the recursor.

use std::{
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};

use hickory_proto::{
    dnssec::rdata::{DNSSECRData, NSEC},
    op::{Message, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{
            TXT,
            name::{CNAME, NS},
            opt::{EdnsCode, EdnsOption},
        },
    },
};

use crate::{
    common,
    fake::{Denial, Lab, ip, lab, net::*},
};

const MIB: u64 = 1024 * 1024;
/// What the reference promises, and some room.
const LIMIT: u64 = 256;

/// Floods take turns. Each keeps a processor or more busy, here and in the binary.
/// Several at once on a small machine delay replies by more than a second, and then
/// a lookup fails because of the other tests and not because of the attack.
pub fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn strings(name: &Name, count: usize) -> Record {
    let text = TXT::try_new((0..count).map(|_| *b"x")).unwrap();
    Record::from_rdata(name.clone(), 86_400, RData::TXT(text))
}

fn world(behaviour: Behaviour) -> Option<Lab> {
    let lab = lab(|plan| {
        plan.zone("many.test.", &[ip(20)], Denial::Unsigned, "* TXT \"x\"\n");
    })?;
    lab.net.behave(ip(20), behaviour);
    Some(lab)
}

/// Clients that ask for new names until the time is up. Returns the peak, in MiB.
fn flood(
    lab: &Lab,
    what: &str,
    time: Duration,
    groups: &[(usize, &(dyn Fn(usize) -> String + Sync))],
) -> u64 {
    let next = AtomicUsize::new(0);
    let failed = AtomicUsize::new(0);
    let end = Instant::now() + time;
    thread::scope(|scope| {
        for (clients, name) in groups {
            for client in 0..*clients {
                let (next, failed) = (&next, &failed);
                scope.spawn(move || {
                    // Not in waves: spread over the time that a lookup may take.
                    thread::sleep(Duration::from_secs(5) * client as u32 / *clients as u32);
                    while Instant::now() < end {
                        let name = name(next.fetch_add(1, Relaxed));
                        let reply = lab.server.query(&name, RecordType::TXT);
                        if reply.answers.is_empty() {
                            failed.fetch_add(1, Relaxed);
                        }
                    }
                });
            }
        }
    });
    let (now, most) = lab.server.memory();
    eprintln!(
        "{what}: {} names ({} without an answer), {} upstream queries, now {} MiB, most {} MiB",
        next.load(Relaxed),
        failed.load(Relaxed),
        lab.net.total(),
        now / MIB,
        most / MIB
    );
    most / MIB
}

/// EDNS options are kept with the reply, and nobody weighs them.
#[test]
fn x1_edns_options_are_counted() {
    let _turn = turn();
    let Some(lab) = world(altered(|seen, reply| {
        if seen.kind == RecordType::TXT {
            let options = &mut reply.edns.as_mut().unwrap().options_mut().options;
            for _ in 0..15_000 {
                options.push((
                    EdnsCode::Unknown(65_001),
                    EdnsOption::Unknown(65_001, vec![]),
                ));
            }
        }
    })) else {
        return;
    };
    let name = |n| format!("n{n}.many.test.");
    let most = flood(&lab, "edns", Duration::from_secs(12), &[(60, &name)]);
    assert!(most < LIMIT, "{most} MiB");
}

/// Slow lookups must not keep anything that is not needed any more.
#[test]
fn x2_slow_lookups_do_not_keep_old_caches() {
    let _turn = turn();
    let Some(lab) = world(Arc::new(|seen: &Seen, mut reply: Message| {
        if seen.name.contains("slow") {
            return vec![Act::Wait(Duration::from_millis(1_100)), Act::Send(reply)];
        }
        if seen.kind == RecordType::TXT {
            let name = reply.queries[0].name().clone();
            reply.answers = vec![strings(&name, 5_000)];
        }
        vec![Act::Send(reply)]
    })) else {
        return;
    };
    let fast = |n| format!("n{n}.many.test.");
    let slow = |n| format!("a.b.c.slow{n}.many.test.");
    let groups: [(usize, &(dyn Fn(usize) -> String + Sync)); 2] = [(20, &fast), (38, &slow)];
    // Without the slow ones it stays within the bound.
    let without = flood(&lab, "fast alone", Duration::from_secs(20), &groups[..1]);
    let most = flood(&lab, "with slow ones", Duration::from_secs(20), &groups);
    thread::sleep(Duration::from_secs(8));
    let (now, _) = lab.server.memory();
    eprintln!("8 seconds later: {} MiB", now / MIB);
    assert!(without < LIMIT, "{without} MiB without slow lookups");
    assert!(most < LIMIT, "{most} MiB");
}

/// The same from several clients, with nearly all lookups in use that may be in
/// progress. Somebody else still gets answers from distant servers meanwhile.
#[test]
fn x5_slow_lookups_of_several_clients_do_not_keep_old_caches() {
    // Of one client, out of 64.
    const FAST: usize = 20;
    const SLOW: usize = 40;
    const CLIENTS: u8 = 4;
    /// How long the servers of somebody else take to answer.
    const DISTANCE: Duration = Duration::from_millis(200);
    if common::not_for_unbound("our bound on memory") {
        return;
    }
    let _turn = turn();
    let Some(lab) = lab(|plan| {
        plan.zone("many.test.", &[ip(20)], Denial::Unsigned, "* TXT \"x\"\n");
        plan.zone("mine.test.", &[ip(21)], Denial::Unsigned, "* TXT \"x\"\n");
    }) else {
        return;
    };
    lab.net.behave(ip(21), slow(DISTANCE));
    let behaviour = Arc::new(|seen: &Seen, mut reply: Message| {
        if seen.name.contains("slow") {
            return vec![Act::Wait(Duration::from_millis(1_100)), Act::Send(reply)];
        }
        if seen.name.contains("fast") {
            let name = reply.queries[0].name().clone();
            reply.answers = vec![strings(&name, 5_000)];
        }
        vec![Act::Send(reply)]
    });
    lab.net.behave(ip(20), behaviour);
    let ask = |client: u8, name: &str| {
        let request = common::question(name, RecordType::TXT).to_vec().unwrap();
        let reply = lab.server.exchange_from(
            [127, 0, 0, client].into(),
            &request,
            Duration::from_secs(10),
        )?;
        Message::from_vec(&reply).ok()
    };
    let (next, busy) = (AtomicUsize::new(0), AtomicBool::new(true));
    let mut failed = 0;
    let mut refused = 0;
    let mut longest = Duration::ZERO;
    thread::scope(|scope| {
        for client in 0..CLIENTS {
            for n in 0..FAST + SLOW {
                let (ask, next, busy) = (&ask, &next, &busy);
                scope.spawn(move || {
                    // Not in waves: spread over the time that a lookup may take.
                    thread::sleep(Duration::from_secs(5) * n as u32 / (FAST + SLOW) as u32);
                    let kind = if n < FAST { "fast" } else { "a.b.c.slow" };
                    while busy.load(Relaxed) {
                        let number = next.fetch_add(1, Relaxed);
                        ask(10 + client, &format!("{kind}{number}.many.test."));
                    }
                });
            }
        }
        for n in 0..60 {
            let mut start = Instant::now();
            let mut reply = ask(2, &format!("n{n}.mine.test."));
            // For moments, all 256 lookups are in use. Then it is refused at once,
            // before there can be a word from the server.
            while start.elapsed() < DISTANCE && refused < 200 {
                refused += 1;
                thread::sleep(Duration::from_millis(50));
                start = Instant::now();
                reply = ask(2, &format!("n{n}.mine.test."));
            }
            failed += usize::from(reply.is_none_or(|reply| reply.answers.is_empty()));
            longest = longest.max(start.elapsed());
        }
        busy.store(false, Relaxed);
    });
    let (now, most) = lab.server.memory();
    let line = format!(
        "{} names, {} upstream queries, now {} MiB, most {} MiB; {failed} of 60 failed, \
         {refused} times refused, \
         the longest took {longest:?}",
        next.load(Relaxed),
        lab.net.total(),
        now / MIB,
        most / MIB
    );
    eprintln!("{line}");
    assert!(most / MIB < LIMIT, "{line}");
    assert!(failed == 0, "{line}");
}

/// A lookup can take many replies.
#[test]
fn x3_one_lookup_does_not_take_many_large_replies() {
    let _turn = turn();
    let Some(lab) = world(altered(|seen, reply| {
        if seen.name.contains("deep") {
            let name = reply.queries[0].name().clone();
            reply.authorities.push(strings(&name, 4_500));
        }
    })) else {
        return;
    };
    let name = |n| format!("{}deep{n}.many.test.", "a.".repeat(36));
    let most = flood(&lab, "deep", Duration::from_secs(12), &[(60, &name)]);
    assert!(most < LIMIT, "{most} MiB");
}

/// What it costs others when somebody asks for many new names: how often the root
/// and the other shared servers are asked, and how long a new name takes.
#[test]
#[ignore = "a measurement"]
fn x4_cost_of_large_replies_for_others() {
    for (what, size) in [
        ("nobody else", 0),
        ("small replies", 1),
        ("large replies", 5_000),
    ] {
        let Some(lab) = world(altered(move |seen, reply| {
            if seen.kind == RecordType::TXT {
                let name = reply.queries[0].name().clone();
                reply.answers = vec![strings(&name, size.max(1))];
            }
        })) else {
            return;
        };
        let stop = AtomicBool::new(false);
        let asked = AtomicUsize::new(0);
        lab.check_control();
        thread::scope(|scope| {
            for _ in 0..(if size == 0 { 0 } else { 8 }) {
                scope.spawn(|| {
                    while !stop.load(Relaxed) {
                        let n = asked.fetch_add(1, Relaxed);
                        lab.server
                            .query(&format!("n{n}.many.test."), RecordType::TXT);
                        thread::sleep(Duration::from_millis(20));
                    }
                });
            }
            thread::sleep(Duration::from_millis(500));
            let before = lab.net.total() - lab.net.seen_by(ip(20)).len();
            let mut times = Vec::new();
            for n in 0..150 {
                let start = Instant::now();
                lab.server
                    .query(&format!("v{n}.remote.lab."), RecordType::A);
                times.push(start.elapsed());
                thread::sleep(Duration::from_millis(30));
            }
            stop.store(true, Relaxed);
            let after = lab.net.total() - lab.net.seen_by(ip(20)).len();
            times.sort();
            eprintln!(
                "{what}: {} attacker names, {} queries to other servers for 150 names, \
                 median {:?}, 95% {:?}",
                asked.load(Relaxed),
                after - before,
                times[75],
                times[142]
            );
        });
    }
}

/// Replies made of whatever may take more memory than it seems, from as many clients
/// as it takes to use nearly all lookups. As large as fits with the many small
/// replies that are kept, and as large as is accepted at all.
#[test]
#[ignore = "takes minutes"]
#[allow(clippy::too_many_lines, reason = "one table and one loop")]
fn x7_shapes_of_replies() {
    type Shape = fn(&Name, &mut Message, usize);
    let mixed: Shape = |name, reply, count| {
        let is_small = name.to_ascii().to_lowercase().contains('0');
        reply.answers = vec![strings(name, if is_small { 350 } else { count })];
    };
    let strings: Shape = |name, reply, count| reply.answers = vec![strings(name, count)];
    let nothing: Shape = |_, _, _| {};
    let aliases: Shape = |name, reply, count| {
        let target = |n| Name::from_ascii(format!("{n}.{}.many.test.", "a".repeat(60))).unwrap();
        reply.answers = (0..count)
            .map(|n| {
                let from = if n == 0 { name.clone() } else { target(n) };
                Record::from_rdata(from, 86_400, RData::CNAME(CNAME(target(n + 1))))
            })
            .collect();
    };
    let servers: Shape = |name, reply, count| {
        reply.answers.clear();
        reply.authorities.clear();
        for n in 0..count / 2 {
            let server = name.prepend_label(format!("ns{n}")).unwrap();
            let address = ip(20 + u8::try_from(n % 200).unwrap());
            let ns = RData::NS(NS(server.clone()));
            (reply.authorities).push(Record::from_rdata(name.clone(), 86_400, ns));
            (reply.additionals).push(Record::from_rdata(server, 86_400, RData::A(address.into())));
        }
        reply.metadata.authoritative = false;
    };
    let types: Shape = |name, reply, count| {
        let types = (0..count).map(|n| RecordType::from(1_000 + u16::try_from(n).unwrap()));
        let nsec = RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(name.clone(), types)));
        (reply.authorities).push(Record::from_rdata(name.clone(), 86_400, nsec));
    };
    let signatures: Shape = |_, reply, count| {
        let is_signature = |record: &&Record| record.record_type() == RecordType::RRSIG;
        if let Some(one) = reply.answers.iter().find(is_signature).cloned() {
            reply.answers.extend(vec![one; count]);
        }
    };
    let many = "* TXT".to_owned() + &" x".repeat(250);
    let shapes: [(_, _, _, &[usize], _, _); 7] = [
        (
            "strings",
            Denial::Unsigned,
            "* TXT x",
            &[350, 4_500],
            None,
            strings,
        ),
        ("signed strings", Denial::Nsec, &many, &[0], None, nothing),
        (
            "aliases",
            Denial::Unsigned,
            "* TXT x",
            &[31, 400],
            None,
            aliases,
        ),
        (
            "servers",
            Denial::Unsigned,
            "* TXT x",
            &[60, 490],
            Some(RecordType::NS),
            servers,
        ),
        (
            "types",
            Denial::Unsigned,
            "* TXT x",
            &[1_125, 15_000],
            None,
            types,
        ),
        (
            "signatures",
            Denial::Nsec,
            "* TXT x",
            &[37, 400],
            None,
            signatures,
        ),
        ("mixed", Denial::Unsigned, "* TXT x", &[4_500], None, mixed),
    ];
    for (what, denial, text, counts, only, shape) in shapes {
        for &count in counts {
            let Some(lab) = lab(|plan| plan.zone("many.test.", &[ip(20)], denial, text)) else {
                return;
            };
            lab.net.behave(
                ip(20),
                altered(move |seen, reply| {
                    let name = reply.queries[0].name().clone();
                    let is_one = name.to_ascii().to_lowercase().starts_with('n');
                    if is_one && only.is_none_or(|kind| kind == seen.kind) {
                        shape(&name, reply, count);
                    }
                }),
            );
            let next = AtomicUsize::new(0);
            let answered = AtomicUsize::new(0);
            let end = Instant::now() + Duration::from_secs(20);
            thread::scope(|scope| {
                for n in 0..240 {
                    let (lab, next, answered) = (&lab, &next, &answered);
                    scope.spawn(move || {
                        while Instant::now() < end {
                            let number = next.fetch_add(1, Relaxed);
                            let name = format!("n{number}.many.test.");
                            let request =
                                common::question(&name, RecordType::TXT).to_vec().unwrap();
                            let from = [127, 0, 0, 10 + n % 4].into();
                            let limit = Duration::from_secs(10);
                            if let Some(reply) = lab.server.exchange_from(from, &request, limit) {
                                let code = Message::from_vec(&reply).unwrap().response_code;
                                answered
                                    .fetch_add(usize::from(code == ResponseCode::NoError), Relaxed);
                            }
                        }
                    });
                }
            });
            let (now, most) = lab.server.memory();
            let line = format!(
                "{what} x {count}: {next:?} names, {answered:?} with an answer, {} upstream \
                 queries, now {} MiB, most {} MiB",
                lab.net.total(),
                now / MIB,
                most / MIB
            );
            eprintln!("{line}");
            assert!(most / MIB < LIMIT, "{line}");
        }
    }
}

/// How many slow lookups of somebody else fail while one client gets as many large
/// replies as it can.
#[test]
#[ignore = "a measurement"]
fn x6_slow_lookups_of_others_during_a_flood() {
    for (clients, delay) in [(20, 100), (20, 300), (60, 100), (60, 300), (60, 700)] {
        let Some(lab) = lab(|plan| {
            plan.zone("many.test.", &[ip(20)], Denial::Unsigned, "* TXT \"x\"\n");
            plan.zone("mine.test.", &[ip(21)], Denial::Unsigned, "* TXT \"x\"\n");
        }) else {
            return;
        };
        lab.net.behave(
            ip(20),
            altered(|_, reply| {
                let name = reply.queries[0].name().clone();
                reply.answers = vec![strings(&name, 5_000)];
            }),
        );
        let wait = Duration::from_millis(delay);
        lab.net.behave(
            ip(21),
            Arc::new(move |_: &Seen, reply| vec![Act::Wait(wait), Act::Send(reply)]),
        );
        let ask = |client: u8, name: &str| {
            let request = common::question(name, RecordType::TXT).to_vec().unwrap();
            let from = [127, 0, 0, client].into();
            let reply = (lab.server).exchange_from(from, &request, Duration::from_secs(10))?;
            Message::from_vec(&reply).ok()
        };
        let (next, busy) = (AtomicUsize::new(0), AtomicBool::new(true));
        let failed = AtomicUsize::new(0);
        let start = Instant::now();
        thread::scope(|scope| {
            for _ in 0..clients {
                scope.spawn(|| {
                    while busy.load(Relaxed) {
                        let number = next.fetch_add(1, Relaxed);
                        ask(10, &format!("n{number}.many.test."));
                    }
                });
            }
            let others: Vec<_> = (0..10)
                .map(|n| {
                    let (ask, failed) = (&ask, &failed);
                    scope.spawn(move || {
                        for m in 0..10 {
                            let reply = ask(20, &format!("m{n}-{m}.mine.test."));
                            let failure = reply.is_none_or(|reply| reply.answers.is_empty());
                            failed.fetch_add(usize::from(failure), Relaxed);
                        }
                    })
                })
                .collect();
            for other in others {
                other.join().unwrap();
            }
            busy.store(false, Relaxed);
        });
        eprintln!(
            "{clients} lookups at a time, {} names in {:?}; {failed:?} of 100 with {delay} ms \
             per query failed, {} queries for them, {} MiB",
            next.load(Relaxed),
            start.elapsed(),
            lab.net.seen_by(ip(21)).len(),
            lab.server.memory().1 / MIB
        );
    }
}
