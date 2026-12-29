//! Attempts to get past the bounds on the memory of the recursor.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};

use hickory_proto::{
    op::Message,
    rr::{
        Name, RData, Record, RecordType,
        rdata::{
            TXT,
            opt::{EdnsCode, EdnsOption},
        },
    },
};

use crate::fake::{Denial, Lab, ip, lab, net::*};

const MIB: u64 = 1024 * 1024;
/// What the reference promises for one client, and some room.
const LIMIT: u64 = 400;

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

/// Every lookup keeps the caches it started with. Slow ones keep one generation each.
#[test]
fn x2_slow_lookups_do_not_keep_old_caches() {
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

/// The caches are only looked at when a lookup starts. One can take many replies.
#[test]
fn x3_one_lookup_does_not_take_many_large_replies() {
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

/// What it costs others that the caches start over: how often the root and the
/// other shared servers are asked, and how long a new name takes.
#[test]
#[ignore = "a measurement"]
fn x4_cost_of_starting_over_for_others() {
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
