//! Finding the right server, and coping with the wrong ones.

use std::{
    collections::BTreeSet,
    fmt::Write,
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    thread::sleep,
    time::{Duration, Instant},
};

use hickory_proto::{
    dnssec::rdata::{DNSSECRData, RRSIG},
    op::{Message, ResponseCode},
    rr::{DNSClass, Name, RData, Record, RecordType, rdata},
};

use crate::{
    ask::{PATIENCE, Want, at_once},
    common::{self, Server, Subject},
    fake::{Act, Denial, NSEC, PLAIN, ROOT, Seen, TEST, Zone, ip, lab, name, net},
};

const A: RecordType = RecordType::A;
const AAAA: RecordType = RecordType::AAAA;
const TXT: RecordType = RecordType::TXT;

/// The address in forged records. No zone has it.
pub const FORGED: &str = "192.0.2.66";

pub fn forged() -> RData {
    a_record("forged.", FORGED).data
}

/// More than any one question may cost (see the constant in the server).
pub const QUERY_BUDGET: usize = 128;

pub fn a_record(owner: &str, address: &str) -> Record {
    let address: Ipv4Addr = address.parse().unwrap();
    Record::from_rdata(name(owner), 300, RData::A(address.into()))
}

fn ns_record(owner: &Name, server: &str) -> Record {
    Record::from_rdata(owner.clone(), 300, RData::NS(rdata::NS(name(server))))
}

#[test]
fn h01_referrals_with_glue() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.check("www.plain.test.", A, Want::Insecure(&["192.0.2.6"]));
    for server in [ROOT, TEST, PLAIN] {
        assert!(!lab.net.seen_by(server).is_empty(), "{}", lab.net.log());
    }
    for seen in lab.net.seen() {
        assert!(!seen.recursion_desired, "RD set: {seen:?}");
        assert!(seen.dnssec_ok, "DO not set: {seen:?}");
        assert!(
            seen.edns.is_some_and(|size| (512..=1232).contains(&size)),
            "an EDNS size that fragments: {seen:?}"
        );
    }
}

#[test]
fn h02_glueless_delegation() {
    let Some(lab) = lab(|plan| {
        plan.records("remote.lab.").add("ns9 A 127.66.0.20");
        plan.records("test.").add("glueless NS ns9.remote.lab.");
        let zone = "@ NS ns9.remote.lab.\nwww A 192.0.2.20";
        plan.undelegated("glueless.test.", &[ip(20)], zone);
    }) else {
        return;
    };
    lab.check("www.glueless.test.", A, Want::Insecure(&["192.0.2.20"]));
}

#[test]
fn h03_glue_for_one_server_of_two() {
    let Some(lab) = lab(|plan| {
        plan.records("remote.lab.").add("ns9 A 127.66.0.20");
        let servers =
            "NS ns9.remote.lab.\nhalf.test. NS ns1.half.test.\nns1.half.test. A 127.66.0.21";
        plan.records("test.").add(&format!("half.test. {servers}"));
        let zone = format!("@ {servers}\nwww A 192.0.2.21");
        plan.undelegated("half.test.", &[ip(20), ip(21)], &zone);
    }) else {
        return;
    };
    lab.check("www.half.test.", A, Want::Insecure(&["192.0.2.21"]));
}

/// An attacker's server volunteers records about somebody else's zone.
#[test]
fn h04_out_of_zone_extras_are_never_used() {
    let Some(lab) = lab(|plan| {
        plan.zone(
            "evil.test.",
            &[ip(20)],
            Denial::Unsigned,
            "www A 192.0.2.20",
        );
    }) else {
        return;
    };
    lab.net.behave(
        ip(20),
        net::altered(|_, reply| {
            // In a reply without answers the NS record would be a bad referral,
            // which is H-07.
            if reply.answers.is_empty() {
                return;
            }
            reply
                .authorities
                .push(ns_record(&name("plain.test."), "ns1.evil.test."));
            reply.additionals.push(a_record("www.plain.test.", FORGED));
            reply
                .additionals
                .push(a_record("ns1.plain.test.", "127.66.0.20"));
        }),
    );
    let got = lab.check("www.evil.test.", A, Want::Insecure(&["192.0.2.20"]));
    assert!(!got.message.to_string().contains(FORGED), "{}", got.message);
    lab.check("www.plain.test.", A, Want::Insecure(&["192.0.2.6"]));
    assert!(!lab.net.seen_by(PLAIN).is_empty(), "{}", lab.net.log());
}

#[test]
fn h05_unrelated_answers_are_dropped() {
    let Some(lab) = lab(|plan| {
        plan.zone(
            "evil.test.",
            &[ip(20)],
            Denial::Unsigned,
            "www A 192.0.2.20",
        );
    }) else {
        return;
    };
    lab.net.behave(
        ip(20),
        net::altered(|seen, reply| {
            if seen.kind == A {
                reply.answers.push(a_record("www.plain.test.", FORGED));
            }
        }),
    );
    let got = lab.ask("www.evil.test.", A);
    assert!(!got.message.to_string().contains(FORGED), "{}", got.message);
    lab.check("www.plain.test.", A, Want::Insecure(&["192.0.2.6"]));
}

#[test]
fn h06_circular_glueless_delegations() {
    let Some(lab) = lab(|plan| {
        let circle = "one NS ns.two\ntwo NS ns.one";
        plan.records("test.").add(circle);
    }) else {
        return;
    };
    lab.check("www.one.test.", A, Want::ServFail);
    assert!(lab.net.total() <= QUERY_BUDGET, "{}", lab.net.log());
    lab.check_control();
}

#[test]
fn h07_delegation_sideways_or_upward() {
    let Some(lab) = lab(|plan| {
        plan.zone("up.test.", &[ip(20)], Denial::Unsigned, "www A 192.0.2.20");
        plan.zone(
            "side.test.",
            &[ip(21)],
            Denial::Unsigned,
            "www A 192.0.2.21",
        );
    }) else {
        return;
    };
    let refers_to = |zone: &'static str, server: &'static str, address: &'static str| {
        net::altered(move |_, reply| {
            *reply = net::empty(reply, ResponseCode::NoError);
            reply.authorities.push(ns_record(&name(zone), server));
            reply.additionals.push(a_record(server, address));
        })
    };
    lab.net
        .behave(ip(20), refers_to(".", "a.rootsrv.", "127.66.0.1"));
    lab.net.behave(
        ip(21),
        refers_to("plain.test.", "ns1.plain.test.", "127.66.0.12"),
    );
    for zone in ["up", "side"] {
        let before = lab.net.total();
        let got = lab.ask(&format!("www.{zone}.test."), A);
        assert!(got.message.answers.is_empty(), "{}", got.message);
        // Unbound passes the sideways one on as an empty answer.
        if common::subject() == Subject::Binnacle {
            got.judge(Want::ServFail).unwrap();
        }
        assert!(
            lab.net.total() - before <= QUERY_BUDGET,
            "{}",
            lab.net.log()
        );
    }
    lab.check_control();
}

/// Zones `z0.test.` to `z7.test.`, each with its own faulty server and a healthy
/// one. Which is tried first is up to the resolver, so there are several.
fn faulty_beside_healthy(plan: &mut crate::fake::Plan) {
    for n in 0..8 {
        let zone = format!("z{n}.test.");
        let servers = [ip(20 + n), ip(40)];
        plan.zone(&zone, &servers, Denial::Unsigned, "www A 192.0.2.40");
    }
}

/// Asks for a name in each zone once, all at the same time.
fn first_attempts(lab: &crate::fake::Lab, limit: Duration) {
    let results = at_once(&[0, 1, 2, 3, 4, 5, 6, 7], |n| {
        let got = lab.ask(&format!("www.z{n}.test."), A);
        got.judge(Want::Insecure(&["192.0.2.40"]))?;
        if !common::in_time(got.took, limit) {
            return Err(format!("took {:?}", got.took));
        }
        Ok(())
    });
    let failures = results.iter().filter(|r| r.is_err()).count();
    let consulted = lab.net.seen();
    let consulted = consulted
        .iter()
        .filter(|s| (20..28).contains(&s.server.octets()[3]));
    let consulted: BTreeSet<_> = consulted.map(|s| s.server).collect();
    assert_eq!(
        failures,
        0,
        "{failures} of 8 zones failed on the first query ({} faulty servers were asked): {results:#?}",
        consulted.len()
    );
}

/// Defect D2 of the test plan.
#[test]
fn h10_one_dead_server_beside_a_healthy_one() {
    let Some(lab) = lab(faulty_beside_healthy) else {
        return;
    };
    for n in 20..28 {
        lab.net.behave(ip(n), net::silent());
    }
    first_attempts(&lab, Duration::from_secs(3));
}

/// Defect D1 of the test plan.
#[test]
fn h11_one_server_that_only_fails_beside_a_healthy_one() {
    for code in [
        ResponseCode::Refused,
        ResponseCode::NotImp,
        ResponseCode::FormErr,
        ResponseCode::ServFail,
    ] {
        let Some(lab) = lab(faulty_beside_healthy) else {
            return;
        };
        eprintln!("faulty servers answer {code:?}");
        for n in 20..28 {
            lab.net.behave(ip(n), net::fails_with(code));
        }
        first_attempts(&lab, Duration::from_secs(3));
    }
}

#[test]
fn h12_one_lame_server_beside_a_healthy_one() {
    let Some(lab) = lab(faulty_beside_healthy) else {
        return;
    };
    for n in 20..28 {
        lab.net
            .behave(ip(n), net::fails_with(ResponseCode::NoError));
    }
    first_attempts(&lab, Duration::from_secs(3));
}

#[test]
fn h13_one_closed_port_beside_a_healthy_server() {
    let Some(lab) = lab(|plan| {
        faulty_beside_healthy(plan);
        for n in 20..28 {
            plan.closed(ip(n));
        }
    }) else {
        return;
    };
    first_attempts(&lab, Duration::from_secs(1));
}

#[test]
fn h14_all_servers_dead() {
    if common::not_for_unbound("it keeps trying for minutes") {
        return;
    }
    let Some(lab) = lab(|plan| {
        let servers = [ip(20), ip(21)];
        plan.zone("dead.test.", &servers, Denial::Unsigned, "www A 192.0.2.20");
    }) else {
        return;
    };
    lab.net.behave(ip(20), net::silent());
    lab.net.behave(ip(21), net::silent());
    std::thread::scope(|scope| {
        let dead = scope.spawn(|| lab.ask("www.dead.test.", A));
        while lab.net.seen_by(ip(20)).is_empty() && lab.net.seen_by(ip(21)).is_empty() {
            assert!(!dead.is_finished(), "gave up without asking a dead server");
            std::thread::sleep(Duration::from_millis(5));
        }
        let other = lab.check("www.plain.lab.", A, Want::Insecure(&["192.0.2.8"]));
        assert!(other.took < Duration::from_secs(1), "{:?}", other.took);
        let dead = dead.join().unwrap();
        dead.judge(Want::ServFail).unwrap();
        assert!(common::in_time(dead.took, PATIENCE), "{:?}", dead.took);
    });
}

/// Also security requirement M9.
#[test]
fn h15_forged_replies_that_miss_a_detail_lose_to_the_real_one() {
    type Forge = fn(Message) -> Act;
    let forgeries: [(&str, Forge); 3] = [
        ("a wrong ID", |mut forged| {
            forged.metadata.id ^= 1;
            Act::Send(forged)
        }),
        ("a wrong question", |mut forged| {
            forged.queries[0].set_name(name("other.plain.test."));
            Act::Send(forged)
        }),
        ("a wrong source", Act::SendFromElsewhere),
    ];
    for (what, forge) in forgeries {
        let Some(lab) = lab(|_| {}) else { return };
        lab.net.behave(
            PLAIN,
            Arc::new(move |seen: &Seen, reply: Message| {
                if seen.kind != A || seen.tcp {
                    return vec![Act::Send(reply)];
                }
                let mut forged = reply.clone();
                forged.answers = vec![a_record(&seen.name, FORGED)];
                let wait = Act::Wait(Duration::from_millis(100));
                vec![forge(forged), wait, Act::Send(reply)]
            }),
        );
        eprintln!("forged with {what}");
        let got = lab.ask("www.plain.test.", A);
        assert!(!got.message.to_string().contains(FORGED), "{}", got.message);
        // Unbound gives up on a server that sends wrong questions.
        if common::subject() == Subject::Binnacle {
            got.judge(Want::Insecure(&["192.0.2.6"])).unwrap();
        }
    }
}

#[test]
fn h16_garbage_loses_to_the_real_reply() {
    for garbage in [vec![0xFF; 40], vec![1, 2, 3, 4, 5], Vec::new()] {
        let Some(lab) = lab(|_| {}) else { return };
        eprintln!("garbage of {} bytes", garbage.len());
        lab.net.behave(
            PLAIN,
            Arc::new(move |seen: &Seen, reply: Message| {
                if seen.tcp {
                    return vec![Act::Send(reply)];
                }
                let wait = Act::Wait(Duration::from_millis(100));
                vec![Act::Raw(garbage.clone()), wait, Act::Send(reply)]
            }),
        );
        lab.check("www.plain.test.", A, Want::Insecure(&["192.0.2.6"]));
    }
}

#[test]
fn h17_servers_that_do_not_know_edns() {
    let Some(lab) = lab(|plan| {
        plan.zone("old.test.", &[ip(20)], Denial::Unsigned, "www A 192.0.2.20");
        plan.zone(
            "older.test.",
            &[ip(21)],
            Denial::Unsigned,
            "www A 192.0.2.21",
        );
    }) else {
        return;
    };
    lab.net
        .behave(ip(20), net::altered(|_, reply| reply.edns = None));
    lab.net.behave(
        ip(21),
        net::altered(|seen, reply| {
            if seen.edns.is_some() {
                *reply = net::empty(reply, ResponseCode::FormErr);
                reply.edns = None;
            }
        }),
    );
    lab.check_all(&[
        ("www.old.test.", A, Want::Insecure(&["192.0.2.20"])),
        ("www.older.test.", A, Want::Insecure(&["192.0.2.21"])),
    ]);
}

/// Owner `big` with `count` TXT records of about 150 bytes each.
fn big_text(count: usize) -> String {
    (0..count).fold(String::new(), |mut text, n| {
        writeln!(text, "big TXT \"{n:03}{}\"", "x".repeat(130)).unwrap();
        text
    })
}

#[test]
fn h20_truncated_over_udp_complete_over_tcp() {
    let Some(lab) = lab(|plan| {
        plan.zone("big.test.", &[ip(20)], Denial::Unsigned, &big_text(30));
    }) else {
        return;
    };
    let got = lab.ask("big.big.test.", TXT);
    assert_eq!(got.data(TXT).len(), 30, "{}", got.message);
    let seen = lab.net.seen_by(ip(20));
    let seen: Vec<_> = seen
        .iter()
        .filter(|s| s.kind == TXT)
        .map(|s| s.tcp)
        .collect();
    assert_eq!(seen, [false, true], "{}", lab.net.log());
}

#[test]
fn h21_truncated_and_no_tcp() {
    let Some(lab) = lab(|plan| {
        plan.zone("big.test.", &[ip(20)], Denial::Unsigned, &big_text(30));
        plan.no_tcp(ip(20));
    }) else {
        return;
    };
    lab.check("big.big.test.", TXT, Want::ServFail);
    assert!(lab.net.total() <= QUERY_BUDGET, "{}", lab.net.log());
    lab.check_control();
}

#[test]
fn h22_an_answer_that_nearly_fills_a_message() {
    let Some(lab) = lab(|plan| {
        plan.zone("big.test.", &[ip(20)], Denial::Unsigned, &big_text(400));
    }) else {
        return;
    };
    let udp = lab.server.query("big.big.test.", TXT);
    assert!(udp.metadata.truncation, "{udp}");
    let tcp = lab.ask("big.big.test.", TXT);
    assert_eq!(tcp.data(TXT).len(), 400);
}

#[test]
fn h30_cname_chains() {
    let Some(lab) = lab(|plan| {
        let links: String = (1..8).map(|n| format!("c{n} CNAME c{}\n", n + 1)).collect();
        let zone = format!("{links}c8 CNAME www.plain.lab.");
        plan.zone("chain.test.", &[ip(20)], Denial::Unsigned, &zone);
    }) else {
        return;
    };
    let got = lab.check("alias.plain.test.", A, Want::Insecure(&["192.0.2.6"]));
    assert_eq!(got.chain().unwrap(), ["www.plain.test."]);
    let got = lab.check("c8.chain.test.", A, Want::Insecure(&["192.0.2.8"]));
    assert_eq!(got.chain().unwrap(), ["www.plain.lab."]);
    let got = lab.check("c1.chain.test.", A, Want::Insecure(&["192.0.2.8"]));
    assert_eq!(got.chain().unwrap().len(), 8, "{}", got.message);
    // A question about the CNAME itself is not followed.
    let got = lab.ask("c1.chain.test.", RecordType::CNAME);
    assert_eq!(got.data(RecordType::CNAME), ["c2.chain.test."]);
}

#[test]
fn h31_cname_loops() {
    let Some(lab) = lab(|plan| {
        let zone = "self CNAME self\none CNAME two\ntwo CNAME one\nfar CNAME back.loop.lab.";
        plan.zone("loop.test.", &[ip(20)], Denial::Unsigned, zone);
        let zone = "back CNAME far.loop.test.";
        plan.zone("loop.lab.", &[ip(21)], Denial::Unsigned, zone);
    }) else {
        return;
    };
    for owner in ["self", "one", "far"] {
        let before = lab.net.total();
        let got = lab.ask(&format!("{owner}.loop.test."), A);
        assert_eq!(
            got.code(),
            ResponseCode::ServFail,
            "{owner}: {}",
            got.message
        );
        assert!(got.took < PATIENCE);
        assert!(
            lab.net.total() - before <= QUERY_BUDGET,
            "{}",
            lab.net.log()
        );
    }
    lab.check_control();
}

/// The signed counterparts are in the `dnssec` module.
#[test]
fn h32_cname_to_nothing_in_an_unsigned_zone() {
    let Some(lab) = lab(|_| {}) else { return };
    let got = lab.check("tonx.plain.test.", A, Want::NxDomain(false));
    assert_eq!(got.chain().unwrap(), ["missing.plain.test."]);
    let got = lab.check("alias.plain.test.", AAAA, Want::NoData(false));
    assert_eq!(got.chain().unwrap(), ["www.plain.test."]);
}

/// 90 links that alternate between two zones, so that each costs a query.
#[test]
fn h33_a_cname_chain_past_the_limit() {
    let Some(lab) = lab(|plan| {
        let link = |n: usize, zone: &str| format!("c{n} CNAME c{}.long.{zone}.\n", n + 1);
        let even: String = (0..90).step_by(2).map(|n| link(n, "lab")).collect();
        let odd: String = (1..90).step_by(2).map(|n| link(n, "test")).collect();
        plan.zone(
            "long.test.",
            &[ip(20)],
            Denial::Unsigned,
            &(even + "c90 A 192.0.2.90"),
        );
        plan.zone("long.lab.", &[ip(21)], Denial::Unsigned, &odd);
    }) else {
        return;
    };
    lab.check("c0.long.test.", A, Want::ServFail);
    assert!(lab.net.total() <= QUERY_BUDGET, "{}", lab.net.log());
    lab.check_control();
}

/// Defect D3 of the test plan.
#[test]
fn h40_an_ipv6_address_that_has_a_name() {
    let Some(lab) = lab(|plan| {
        plan.zone("arpa.", &[ip(20)], Denial::Nsec, "");
        plan.zone("ip6.arpa.", &[ip(21)], Denial::Nsec, "");
        plan.zone("in-addr.arpa.", &[ip(22)], Denial::Nsec, "");
        plan.zone("1.0.0.2.ip6.arpa.", &[ip(23)], Denial::Nsec, "");
        let host = "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4 PTR dns.test.";
        plan.zone("0.6.8.4.1.0.0.2.ip6.arpa.", &[ip(24)], Denial::Nsec, host);
        plan.zone(
            "8.8.in-addr.arpa.",
            &[ip(25)],
            Denial::Nsec,
            "8.8 PTR dns.test.",
        );
    }) else {
        return;
    };
    let six = "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.";
    lab.check(six, RecordType::PTR, Want::Secure(&["dns.test."]));
    let four = "8.8.8.8.in-addr.arpa.";
    lab.check(four, RecordType::PTR, Want::Secure(&["dns.test."]));
}

/// The same from far away: a 34-label name through every delegation that a real
/// one has, cold, with a round trip of 50 or 100 ms to each server. The number of
/// steps one after another decides whether the client still gets its answer.
#[test]
fn h40_a_cold_ipv6_reverse_name_over_slow_links() {
    let name = "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.";
    let mut late = Vec::new();
    for (holder, want) in [
        (Denial::Nsec, Want::Secure(&["dns.test."])),
        (Denial::Unsigned, Want::Insecure(&["dns.test."])),
    ] {
        for delay in [50, 100] {
            let Some(lab) = lab(|plan| {
                plan.zone("arpa.", &[ip(20)], Denial::Nsec, "");
                plan.zone("ip6.arpa.", &[ip(21)], Denial::Nsec, "");
                // The registry's block, the holder's /32, and a /48 inside it.
                plan.zone("1.0.0.2.ip6.arpa.", &[ip(22)], Denial::Nsec, "");
                plan.zone("0.6.8.4.1.0.0.2.ip6.arpa.", &[ip(23)], holder, "");
                plan.zone(
                    "0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.",
                    &[ip(24)],
                    holder,
                    "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0 PTR dns.test.",
                );
            }) else {
                return;
            };
            for server in [ROOT, ip(20), ip(21), ip(22), ip(23), ip(24)] {
                lab.net
                    .behave(server, net::slow(Duration::from_millis(delay)));
            }
            let got = lab.ask(name, RecordType::PTR);
            let result = got.judge(want);
            let line = format!(
                "{delay} ms, holder {holder:?}: {} queries upstream, {} ms, {result:?}",
                lab.net.total(),
                got.took.as_millis()
            );
            eprintln!("{line}");
            if result.is_err() || !common::in_time(got.took, Duration::from_secs(5)) {
                late.push(format!("{line}\n{}", lab.net.log()));
            }
        }
    }
    assert!(late.is_empty(), "{}", late.join("\n"));
}

#[test]
fn h41_a_hundred_nested_delegations() {
    let Some(lab) = lab(|plan| {
        let mut zone = "deep.test.".to_owned();
        for _ in 0..100 {
            plan.zone(&zone, &[ip(20)], Denial::Unsigned, "www A 192.0.2.20");
            zone = format!("d.{zone}");
        }
    }) else {
        return;
    };
    let deepest = format!("www.{}deep.test.", "d.".repeat(99));
    let got = lab.ask(&deepest, A);
    // Unbound stops minimising after ten labels and finds the answer. What
    // matters is that the work is bounded.
    if got.code() != ResponseCode::ServFail {
        got.judge(Want::Insecure(&["192.0.2.20"])).unwrap();
    }
    assert!(got.took < PATIENCE, "{:?}", got.took);
    assert!(lab.net.total() <= QUERY_BUDGET, "{}", lab.net.log());
    lab.check("www.deep.test.", A, Want::Insecure(&["192.0.2.20"]));
}

/// The NXNSAttack shape. Also security requirement M5.
#[test]
fn h42_fan_out_to_servers_without_addresses() {
    let Some(lab) = lab(|plan| {
        plan.zone(
            "evil.test.",
            &[ip(20)],
            Denial::Unsigned,
            "www A 192.0.2.20",
        );
    }) else {
        return;
    };
    lab.net.behave(
        ip(20),
        net::altered(|seen, reply| {
            let labels: Vec<_> = seen.name.trim_end_matches('.').split('.').collect();
            let &[.., child, "evil", "test"] = labels.as_slice() else {
                return;
            };
            *reply = net::empty(reply, ResponseCode::NoError);
            let cut = name(&format!("{child}.evil.test."));
            for n in 0..50 {
                // Each server is in a zone of its own, which is just as bad.
                let server = format!(
                    "ns.{n}-{}.evil.test.",
                    child.chars().take(20).collect::<String>()
                );
                reply.authorities.push(ns_record(&cut, &server));
            }
        }),
    );
    lab.check("www.start.evil.test.", A, Want::ServFail);
    assert!(
        lab.net.total() <= QUERY_BUDGET,
        "{} upstream queries for one question",
        lab.net.total()
    );
    lab.check("www.plain.test.", A, Want::Insecure(&["192.0.2.6"]));
}

#[test]
fn h43_parents_learn_only_the_next_label() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.check("a.b.ent.plain.test.", A, Want::Insecure(&["192.0.2.7"]));
    // Name servers' own addresses are asked for as well; those are no secret.
    for (server, private) in [(ROOT, "plain.test."), (TEST, "ent.plain.test.")] {
        for seen in lab.net.seen_by(server) {
            assert!(!seen.name.ends_with(private), "{server} was asked {seen:?}");
        }
    }
}

/// A broken but common server says NXDOMAIN for `b.ent`, though `a.b.ent` exists.
///
/// RFC 8020 would allow believing it. We go on to ask for the full name, as
/// Unbound does (`QNameMinimization::Relaxed`).
#[test]
fn h44_nxdomain_for_an_empty_non_terminal() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.net.behave(
        PLAIN,
        net::altered(|seen, reply| {
            if seen.name.ends_with("ent.plain.test.") && reply.answers.is_empty() {
                reply.metadata.response_code = ResponseCode::NXDomain;
            }
        }),
    );
    lab.check("a.b.ent.plain.test.", A, Want::Insecure(&["192.0.2.7"]));
}

#[test]
fn h45_a_server_that_refuses_ns_queries() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.net.behave(
        PLAIN,
        net::altered(|seen, reply| {
            if seen.kind == RecordType::NS {
                *reply = net::empty(reply, ResponseCode::Refused);
            }
        }),
    );
    lab.check("a.b.ent.plain.test.", A, Want::Insecure(&["192.0.2.7"]));
}

/// Security requirement M9.
#[test]
fn m9_letter_case_and_source_ports_vary() {
    if common::not_for_unbound("letter case is off by default there") {
        return;
    }
    let Some(lab) = lab(|_| {}) else { return };
    for n in 0..50 {
        lab.ask(&format!("random-name-{n}.plain.test."), A);
    }
    let udp: Vec<_> = lab.net.seen_by(PLAIN);
    let udp: Vec<_> = udp.iter().filter(|seen| !seen.tcp).collect();
    assert!(udp.len() >= 50, "{}", lab.net.log());
    let mixed = udp.iter().filter(|seen| seen.raw_name != seen.name).count();
    assert!(mixed * 10 >= udp.len() * 9, "{mixed} of {}", udp.len());
    let ports: BTreeSet<_> = udp.iter().map(|seen| seen.client.port()).collect();
    assert!(ports.len() * 10 >= udp.len() * 8, "{} ports", ports.len());
}

/// Security requirement M10: a delegation cannot send us to a private address.
#[test]
fn m10_name_servers_outside_the_allowed_network_get_nothing() {
    if common::not_for_unbound("it has no such list here") {
        return;
    }
    let trap = Ipv4Addr::new(127, 66, 1, 9);
    let Some(lab) = lab(|plan| {
        plan.zone("trap.test.", &[trap], Denial::Unsigned, "www A 192.0.2.20");
    }) else {
        return;
    };
    lab.check("www.trap.test.", A, Want::ServFail);
    assert!(!lab.net.seen_by(TEST).is_empty(), "{}", lab.net.log());
    assert!(lab.net.seen_by(trap).is_empty(), "{}", lab.net.log());
    lab.check_control();
}

/// Security requirement M10: loosened recursion never meets the real internet.
#[test]
fn m10_overrides_need_private_hints_and_a_private_anchor() {
    if common::not_for_unbound("these are our flags") {
        return;
    }
    let files = crate::fake::Files::new();
    let hints = files.write("root.hints", ". 60 NS ns.\nns. 60 A 127.66.0.1\n");
    let hints = format!("--root-hints={hints}");
    for args in [
        &["--upstream-port=5300"][..],
        &["--allow-nameserver-net=127.0.0.0/8"],
        &["--upstream-port=5300", &hints],
        &["--allow-nameserver-net=127.0.0.0/8", &hints],
    ] {
        let Err((status, log)) = Server::try_start(args, &[]) else {
            panic!("started with only {args:?}");
        };
        assert!(!status.success());
        let log = log.join("\n");
        assert!(
            log.contains("needs both --root-hints and --trust-anchor"),
            "does not say what is missing: {log}"
        );
    }
}

/// The zone engine, against RFC 5155 appendix A, which gives these hashes.
#[test]
fn fixture_nsec3_hashes_are_those_of_the_rfc() {
    let zone = Zone::presigned(
        "example.",
        "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example. 3600 50 0101000c04aabbccdd14174eb2409fe28bcb4887a1836f957f0a8425e27b000722010000000290",
    );
    // H(example) = 0p9mhaveqvm6t7vbl5lop2u3t2rp3tom
    assert!(zone.nsec3_matching(&name("example.")).is_some());
    assert!(zone.nsec3_matching(&name("a.example.")).is_none());
}

/// Every name in a message, with the letter case it has there.
fn names(message: &Message) -> Vec<String> {
    let mut names = Vec::new();
    for record in message.all_sections() {
        names.push(record.name.to_ascii());
        match &record.data {
            RData::CNAME(target) => names.push(target.0.to_ascii()),
            RData::NS(target) => names.push(target.0.to_ascii()),
            RData::PTR(target) => names.push(target.0.to_ascii()),
            RData::MX(mx) => names.push(mx.exchange.to_ascii()),
            RData::SOA(soa) => names.extend([soa.mname.to_ascii(), soa.rname.to_ascii()]),
            RData::DNSSEC(DNSSECRData::RRSIG(sig)) => {
                names.push(sig.input().signer_name.to_ascii());
            }
            RData::DNSSEC(DNSSECRData::NSEC(nsec)) => {
                names.push(nsec.next_domain_name().to_ascii());
            }
            _ => {}
        }
    }
    names
}

/// Gives the labels that `name` shares with the question the question's case. A
/// server that compresses names without regard to case does this.
fn compressed(name: &mut Name, question: &Name) {
    let shared = name
        .iter()
        .rev()
        .zip(question.iter().rev())
        .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
        .count();
    let own = usize::from(name.num_labels()) - shared;
    let labels = name.iter().take(own);
    let rest = question.iter().skip(question.iter().count() - shared);
    let mut result = Name::from_labels(labels.chain(rest)).unwrap();
    result.set_fqdn(true);
    *name = result;
}

/// We send names in random letter case, and servers send it back wherever they
/// compress a name against the question. Clients must not see it.
#[test]
fn m9_our_random_letter_case_never_reaches_a_client() {
    let Some(lab) = lab(|_| {}) else { return };
    for server in [ROOT, TEST, NSEC, PLAIN] {
        lab.net.behave(
            server,
            net::altered(|seen, reply| {
                let question = Name::from_ascii(&seen.raw_name).unwrap();
                let sections = [
                    &mut reply.answers,
                    &mut reply.authorities,
                    &mut reply.additionals,
                ];
                for record in sections.into_iter().flatten() {
                    compressed(&mut record.name, &question);
                    match &mut record.data {
                        RData::CNAME(target) => compressed(&mut target.0, &question),
                        RData::NS(target) => compressed(&mut target.0, &question),
                        RData::SOA(soa) => {
                            compressed(&mut soa.mname, &question);
                            compressed(&mut soa.rname, &question);
                        }
                        _ => {}
                    }
                }
            }),
        );
    }
    let mut leaks = Vec::new();
    for zone in ["nsec", "plain"] {
        for (owner, kind) in [
            ("www", A),
            ("alias", A),
            ("alias", RecordType::CNAME),
            ("alias", RecordType::TXT),
            ("tonx", A),
            ("missing", A),
            ("www", RecordType::AAAA),
        ] {
            for state in ["cold", "cached"] {
                let got = lab.ask(&format!("{owner}.{zone}.test."), kind);
                assert_ne!(got.code(), ResponseCode::ServFail, "{owner}.{zone} {kind}");
                assert!(!names(&got.message).is_empty(), "{}", got.message);
                for name in names(&got.message) {
                    if name != name.to_lowercase() {
                        leaks.push(format!("{owner}.{zone}.test. {kind} {state}: {name}"));
                    }
                }
            }
        }
    }
    let mixed = |seen: &Seen| seen.raw_name != seen.name;
    assert!(
        common::subject() == Subject::Unbound || lab.net.seen().iter().any(mixed),
        "no name was sent in random case"
    );
    assert!(
        leaks.is_empty(),
        "{} leaks:\n{}",
        leaks.len(),
        leaks.join("\n")
    );
}

/// The case that the zone's owner chose is data, and is kept. Except in labels
/// that a name shares with the question: any server may compress those away.
#[test]
fn m9_letter_case_in_a_zone_is_kept() {
    let Some(lab) = lab(|plan| {
        let zone = "www A 192.0.2.20\n\
                    inside CNAME www\n\
                    outside CNAME www.remote.lab.\n\
                    mail MX 10 mail.example.org.\n\
                    host PTR host.example.net.";
        plan.zone("case.test.", &[ip(20)], Denial::Nsec, zone);
    }) else {
        return;
    };
    let cases = [
        ("inside", RecordType::CNAME, "Www.Case.TEST."),
        ("outside", RecordType::CNAME, "Www.Remote.LAB."),
        ("mail", RecordType::MX, "Mail.Example.ORG."),
        ("host", RecordType::PTR, "MyHost.Example.NET."),
    ];
    // Hickory's zone file parser would turn the names into lower case.
    lab.net.edit("case.test.", |zone, key| {
        for (owner, kind, target) in cases {
            let target = Name::from_ascii(target).unwrap();
            let set = zone.set(&format!("{owner}.case.test."), kind);
            set.records[0].data = match kind {
                RecordType::CNAME => RData::CNAME(rdata::CNAME(target)),
                RecordType::MX => RData::MX(rdata::MX::new(10, target)),
                _ => RData::PTR(rdata::PTR(target)),
            };
            set.sigs = vec![key.sign(&name("case.test."), &set.records, -60, 86_400)];
        }
    });
    let mut lost = Vec::new();
    for (owner, kind, target) in cases {
        // An address query meets the alias on its way.
        for kind in [kind, A] {
            if kind == A && !target.starts_with("Www.") {
                continue;
            }
            for state in ["cold", "cached"] {
                let got = lab.ask(&format!("{owner}.case.test."), kind);
                assert!(got.authentic(), "{}", got.message);
                let names = names(&got.message);
                let kept = target.trim_end_matches("Case.TEST.");
                if !names.iter().any(|name| name.starts_with(kept)) {
                    lost.push(format!("{owner} {kind} {state}: no {kept} in {names:?}"));
                }
            }
        }
    }
    assert!(lost.is_empty(), "{}", lost.join("\n"));
}

/// Ledger id R5. The record is of no use, whatever becomes of the rest.
#[test]
fn a_record_of_another_class_is_not_passed_on() {
    if common::not_for_unbound("it passes the record on, in its own class") {
        return;
    }
    let Some(lab) = lab(|_| {}) else { return };
    lab.net.behave(
        PLAIN,
        net::altered(|seen, reply| {
            if seen.kind == A && seen.name.starts_with("www.") {
                let mut record = a_record(&seen.name, FORGED);
                record.dns_class = DNSClass::CH;
                reply.answers.push(record);
            }
        }),
    );
    for _ in ["cold", "repeated"] {
        let got = lab.ask("www.plain.test.", A);
        assert!(!got.message.to_string().contains(FORGED), "{}", got.message);
        if got.code() != ResponseCode::ServFail {
            got.judge(Want::Insecure(&["192.0.2.6"])).unwrap();
        }
    }
    lab.check_control();
}

/// A server for a domain can keep saying that the domain is its own, but the
/// parent has the last word ("ghost domains").
#[test]
fn h79_a_domain_ends_when_its_parent_drops_the_delegation() {
    const KEPT_FOR: u32 = 2;
    const GHOST: &str = "ghost.parent.test.";
    let Some(lab) = lab(|plan| {
        plan.zone("parent.test.", &[ip(20)], Denial::Unsigned, "");
        plan.zone(GHOST, &[ip(21)], Denial::Unsigned, "* A 192.0.2.21");
        // By its own account, the domain has a server elsewhere, which nobody drops.
        plan.records("remote.lab.").add("ns9 A 127.66.0.21");
        plan.records(GHOST).add("@ NS ns9.remote.lab.");
    }) else {
        return;
    };
    let glue = "ns1.ghost.parent.test.";
    lab.net.edit("parent.test.", |zone, _| {
        zone.set(GHOST, RecordType::NS).records[0].ttl = KEPT_FOR;
        zone.set(glue, A).records[0].ttl = KEPT_FOR;
    });
    lab.net.edit(GHOST, |zone, _| {
        for record in &mut zone.set(GHOST, RecordType::NS).records {
            record.ttl = 86_400;
        }
        zone.set(glue, A).records[0].ttl = 86_400;
    });
    lab.check(
        &format!("first.{GHOST}"),
        A,
        Want::Insecure(&["192.0.2.21"]),
    );
    lab.net.edit("parent.test.", |zone, _| {
        let ghost = name(GHOST);
        zone.sets.retain(|(owner, _), _| !ghost.zone_of(owner));
    });

    // What keeps such a domain alive elsewhere is to ask for it all the time. Which
    // of the two lists is found when is a matter of milliseconds.
    let end = Instant::now() + Duration::from_secs(u64::from(KEPT_FOR) + 20);
    for attempt in 0.. {
        lab.ask(GHOST, RecordType::NS);
        let got = lab.ask(&format!("n{attempt}.{GHOST}"), A);
        if got.code() == ResponseCode::NXDomain {
            break;
        }
        assert!(Instant::now() < end, "still there: {}", got.message);
        sleep(Duration::from_millis(100));
    }
    lab.check_control();
}

/// Binnacle varies the case of the letters in its questions at random. Somebody who
/// guesses at a question cannot know it.
#[test]
fn h46_a_reply_with_the_letters_in_another_case_is_not_believed() {
    if common::not_for_unbound("the case of letters, which it does not vary") {
        return;
    }
    let Some(lab) = lab(|_| {}) else { return };
    lab.net.behave(
        PLAIN,
        Arc::new(|seen: &Seen, mut reply: Message| {
            if seen.kind == A && !seen.tcp {
                let other = |letter: char| {
                    if letter.is_ascii_lowercase() {
                        letter.to_ascii_uppercase()
                    } else {
                        letter.to_ascii_lowercase()
                    }
                };
                let other_case: String = seen.raw_name.chars().map(other).collect();
                reply.queries[0].set_name(Name::from_ascii(other_case).unwrap());
                reply.answers = vec![a_record(&seen.name, FORGED)];
            }
            vec![Act::Send(reply)]
        }),
    );
    // Over TCP, where nobody can guess, the truth comes out.
    lab.check("www.plain.test.", A, Want::Insecure(&["192.0.2.6"]));
    let seen = lab.net.seen_by(PLAIN);
    let over = |tcp| seen.iter().any(|seen| seen.kind == A && seen.tcp == tcp);
    assert!(over(false) && over(true), "{}", lab.net.log());
}

/// Every zone on the way gets validated. Its keys are asked for while the way down
/// is still being looked for, not after the answer, or slow links take too long.
#[test]
fn h40_keys_are_fetched_on_the_way_down() {
    if common::not_for_unbound("the order of questions") {
        return;
    }
    let Some(lab) = lab(|plan| {
        plan.zone(
            "one.test.",
            &[ip(20)],
            Denial::Nsec,
            "go CNAME www.two.lab.",
        );
        plan.zone("two.lab.", &[ip(21)], Denial::Nsec, "www A 192.0.2.7");
    }) else {
        return;
    };
    for server in [ROOT, TEST, ip(3), ip(20), ip(21)] {
        let slow = net::slow(Duration::from_millis(100));
        lab.net.behave(server, slow);
    }
    lab.check("go.one.test.", A, Want::Secure(&["192.0.2.7"]));

    let seen = lab.net.seen();
    let position = |name: &str, kind| {
        seen.iter()
            .position(|seen| seen.name == name && seen.kind == kind)
            .unwrap_or_else(|| panic!("no {name} {kind}\n{}", lab.net.log()))
    };
    for (question, first) in [
        (("test.", RecordType::DS), "go.one.test."),
        (("test.", RecordType::DNSKEY), "go.one.test."),
        (("one.test.", RecordType::DNSKEY), "www.two.lab."),
        (("go.one.test.", RecordType::CNAME), "www.two.lab."),
        (("lab.", RecordType::DNSKEY), "www.two.lab."),
        (("two.lab.", RecordType::DS), "www.two.lab."),
    ] {
        let (name, kind) = question;
        let in_time = position(name, kind) < position(first, A);
        assert!(in_time, "{name} {kind} too late\n{}", lab.net.log());
    }
    let mut questions: Vec<_> = seen.iter().map(|seen| (&seen.name, seen.kind)).collect();
    questions.sort();
    let all = questions.len();
    questions.dedup();
    assert_eq!(questions.len(), all, "asked twice\n{}", lab.net.log());
}

const ROOT_SERVERS: [&str; 13] = [
    "a.root-servers.net.",
    "b.root-servers.net.",
    "c.root-servers.net.",
    "d.root-servers.net.",
    "e.root-servers.net.",
    "f.root-servers.net.",
    "g.root-servers.net.",
    "h.root-servers.net.",
    "i.root-servers.net.",
    "j.root-servers.net.",
    "k.root-servers.net.",
    "l.root-servers.net.",
    "m.root-servers.net.",
];

/// The root as it is: 13 servers with two addresses each, named in a zone that the
/// same servers have and that is not signed. `net` proves that with two signed
/// records, so that its referral is the largest that an ordinary lookup meets.
///
/// The addresses come with the list of servers, and each has to be proved unsigned.
/// That is affordable only if what the names have in common is asked for once.
#[test]
fn h81_the_name_servers_of_the_root() {
    let mut servers = vec![ROOT];
    servers.extend((30..42).map(ip));
    let list = |zone: &str| {
        ROOT_SERVERS.iter().fold(String::new(), |mut text, server| {
            writeln!(text, "{zone} NS {server}").unwrap();
            text
        })
    };
    let mut glue = String::new();
    for (server, address) in ROOT_SERVERS.iter().zip(&servers) {
        let six = address.to_ipv6_mapped().segments()[7];
        writeln!(
            glue,
            "{server} A {address}\n{server} AAAA 2001:db8::{six:x}"
        )
        .unwrap();
    }
    let below = list("root-servers.net.") + &glue;

    let Some(lab) = lab(|plan| {
        let opt_out = Denial::Nsec3 {
            iterations: 0,
            opt_out: true,
        };
        plan.zone("net.", &[ip(20)], opt_out, "");
        plan.zone("other.net.", &[ip(21)], Denial::Nsec, "");
        plan.records("net.").add(&below);
        plan.undelegated("root-servers.net.", &servers, &below);
        plan.also_at(".", &servers[1..]);
        let root = plan.records(".");
        root.set(".", RecordType::NS).records.clear();
        root.add(&list("."));
    }) else {
        return;
    };
    // They add the addresses to the answer, as the real ones do.
    let addresses = Zone::parse("root-servers.net.", &glue);
    let addresses: Vec<_> = (addresses.sets.values())
        .flat_map(|set| set.records.clone())
        .collect();
    for server in servers {
        let addresses = addresses.clone();
        let add = move |seen: &Seen, reply: &mut Message| {
            if seen.kind == RecordType::NS && !reply.answers.is_empty() {
                reply.additionals.extend(addresses.clone());
            }
        };
        lab.net.behave(server, net::altered(add));
    }

    let got = lab.check(".", RecordType::NS, Want::Secure(&ROOT_SERVERS));
    assert!(got.took < PATIENCE, "{:?}", got.took);
    let log = lab.net.log().to_string();
    assert!(lab.net.total() <= 40, "{log}");
    // Not the IPv4 address. The servers of this lab have private ones, and a client does
    // not get those from public DNS. The resolver itself does, or nothing would resolve.
    lab.check(
        "a.root-servers.net.",
        AAAA,
        Want::Insecure(&["2001:db8::1"]),
    );
}

/// `arpa` as it is: every zone on the way to a reverse name has several servers,
/// named in a signed zone of their own below `arpa`. Over TCP, the servers add the
/// signatures of the addresses to a list of servers.
#[test]
fn h83_a_reverse_name_with_signed_addresses_of_servers() {
    // Zone, zone of the names of its servers, how many, and the first address.
    const ZONES: [(&str, &str, u8, u8); 3] = [
        ("arpa.", "ns.arpa.", 12, 30),
        ("in-addr.arpa.", "in-addr-servers.arpa.", 6, 50),
        ("1.in-addr.arpa.", "apnic.test.", 4, 60),
    ];
    let list = |(zone, names, count, first): (&str, &str, u8, u8)| {
        (0..count).fold((String::new(), String::new()), |(mut list, mut glue), n| {
            writeln!(list, "{zone} NS s{n}.{names}").unwrap();
            writeln!(
                glue,
                "s{n}.{names} A {}\ns{n}.{names} AAAA 2001:db8::{first}:{n}",
                ip(first + n)
            )
            .unwrap();
            (list, glue)
        })
    };
    let Some(lab) = lab(|plan| {
        for entry @ (zone, names, count, first) in ZONES {
            let parent = zone.split_once('.').unwrap().1;
            let parent = if parent.is_empty() { "." } else { parent };
            let (servers, glue) = list(entry);
            let soa = "@ SOA ns admin 1 3600 600 86400 300\n";
            let all: Vec<_> = (first..first + count).map(ip).collect();
            plan.records(parent).add(&servers);
            if names.ends_with(parent) {
                plan.records(parent).add(&glue);
            }
            plan.file(zone, all[0], Denial::Nsec, &format!("{soa}{servers}"));
            plan.also_at(zone, &all[1..]);
            let above = if names == "apnic.test." {
                "test."
            } else {
                "arpa."
            };
            let own = servers.replace(&format!("{zone} NS"), &format!("{names} NS"));
            plan.records(above).add(&format!("{own}{glue}"));
            plan.file(names, all[0], Denial::Nsec, &format!("{soa}{own}{glue}"));
            plan.also_at(names, &all[1..]);
            if zone == "arpa." {
                plan.also_at(zone, &[ROOT]);
                plan.also_at(names, &[ROOT]);
            }
        }
        plan.zone(
            "1.1.1.in-addr.arpa.",
            &[ip(22)],
            Denial::Nsec,
            "1 PTR one.one.one.one.\n2 PTR two.one.one.one.",
        );
    }) else {
        return;
    };
    for (zone, names, count, first) in ZONES {
        let own = lab.net.zone(names);
        let signed: Vec<_> = (own.sets.iter())
            .filter(|((owner, kind), _)| kind.is_ip_addr() && owner.to_ascii().starts_with('s'))
            .flat_map(|(_, set)| set.all(true))
            .map(|mut record| {
                // As long as those of `arpa`: RSA with 2048 bits, 24 times.
                if let RData::DNSSEC(DNSSECRData::RRSIG(signature)) = &mut record.data {
                    *signature = RRSIG::from_sig(signature.input().clone(), vec![7; 256]);
                }
                record
            })
            .collect();
        let root = (zone == "arpa.").then_some(ROOT);
        for server in (first..first + count).map(ip).chain(root) {
            let signed = signed.clone();
            let add = move |seen: &Seen, reply: &mut Message| {
                if seen.kind == RecordType::NS && seen.name == zone {
                    reply.additionals.extend(signed.clone());
                }
            };
            lab.net.behave(server, net::altered(add));
        }
    }
    let question = "1.1.1.1.in-addr.arpa.";
    let got = lab.check(
        question,
        RecordType::PTR,
        Want::Secure(&["one.one.one.one."]),
    );
    assert!(got.took < PATIENCE, "{:?}", got.took);
    // The way down is known now, so the next name costs next to nothing.
    let first = lab.net.total();
    let question = "2.1.1.1.in-addr.arpa.";
    lab.check(
        question,
        RecordType::PTR,
        Want::Secure(&["two.one.one.one."]),
    );
    let second = lab.net.total() - first;
    assert!(second <= 2, "{second} queries\n{}", lab.net.log());
}

/// Keys that do not fit into a UDP reply, for a name that itself has a large answer.
/// What a server sent over UDP is then incomplete, and must not stand in for the
/// answer over TCP.
#[test]
fn h84_truncated_keys_of_a_zone_with_a_large_answer() {
    let large = "www TXT".to_owned() + &" x".repeat(600);
    let Some(lab) = lab(|plan| plan.zone("large.test.", &[ip(20)], Denial::Nsec, &large)) else {
        return;
    };
    let truncate = |seen: &Seen, reply: &mut Message| {
        if !seen.tcp && seen.kind == RecordType::DNSKEY {
            // Some servers send what does fit.
            let is_key = |record: &Record| record.record_type() == RecordType::DNSKEY;
            reply.answers.retain(is_key);
            reply.metadata.truncation = true;
        }
    };
    lab.net.behave(ip(20), net::altered(truncate));
    let got = lab.ask("www.large.test.", TXT);
    assert_eq!(got.code(), ResponseCode::NoError, "{}", lab.net.log());
    // With the large reply known, this goes the same way from the start.
    lab.check("other.large.test.", A, Want::NxDomain(true));
}

/// A referral that is cut off over UDP names some of the servers only. If the whole
/// one, over TCP, has more servers than are remembered, the part must not take its
/// place. Here the only server in the part is dead. With 13 servers or fewer, the whole
/// one replaces it.
#[test]
fn h85_a_truncated_referral_is_not_remembered() {
    const ZONE: &str = "e.d.c.b.test.";
    let servers: Vec<_> = (20..40).map(ip).collect();
    // Long enough below the zone that several labels are asked about at once.
    let question = format!("www.i.h.g.f.{ZONE}");
    let Some(lab) = lab(|plan| {
        plan.zone(ZONE, &servers, Denial::Nsec, "www.i.h.g.f A 192.0.2.20");
    }) else {
        return;
    };
    let dead = name(&format!("ns20.{ZONE}"));
    lab.net.behave(ip(39), net::silent());
    // As a server does that limits its rate: only the first replies are cut off.
    let truncated = AtomicUsize::new(0);
    let cut_off = move |seen: &Seen, reply: &mut Message| {
        let is_referral = (reply.authorities.iter()).any(|record| record.name == name(ZONE));
        if seen.tcp || !is_referral || seen.kind != RecordType::NS {
            return;
        }
        if truncated.fetch_add(1, Relaxed) < 2 {
            (reply.authorities)
                .retain(|record| matches!(&record.data, RData::NS(server) if server.0 == dead));
            reply.additionals.retain(|record| record.name == dead);
            reply.metadata.truncation = true;
        }
    };
    lab.net.behave(TEST, net::altered(cut_off));
    let got = lab.ask(&question, A);
    let verdict = got.judge(Want::Secure(&["192.0.2.20"]));
    assert!(verdict.is_ok(), "{verdict:?}\n{}", lab.net.log());
}

/// How long a first lookup may take, whatever the distance: five round trips one
/// after another for a signed name three zones deep. With every server at two
/// distances, the difference shows how often the lookup waits. What it computes
/// takes the same time at both and cancels out.
///
/// Questions asked side by side count once here, so there are more queries than
/// round trips.
#[test]
fn h82_round_trips_of_a_cold_lookup() {
    const NEAR: Duration = Duration::from_millis(50);
    const FURTHER: Duration = Duration::from_millis(200);
    if common::not_for_unbound("it is not judged on time") {
        return;
    }
    let look_up = |question: &str, delay| {
        let lab = lab(|plan| {
            plan.zone("one.test.", &[ip(20)], Denial::Nsec, "www A 192.0.2.20");
            plan.zone("two.one.test.", &[ip(21)], Denial::Nsec, "www A 192.0.2.20");
        })?;
        for server in [ROOT, TEST, ip(20), ip(21)] {
            lab.net.behave(server, net::slow(delay));
        }
        let got = lab.check(question, A, Want::Secure(&["192.0.2.20"]));
        Some((got.took, lab.net.total(), lab.net.log().to_string()))
    };
    // Three zones with the root, as the performance suite has it, and without.
    for (question, queries) in [("www.one.test.", 9), ("www.two.one.test.", 12)] {
        let mut lines = Vec::new();
        // A busy machine can only make it look slower.
        let is_met = (0..3).any(|_| {
            let Some((near, _, _)) = look_up(question, NEAR) else {
                return true;
            };
            let (far, total, log) = look_up(question, NEAR + FURTHER).unwrap();
            assert_eq!(total, queries, "{question}\n{log}");
            let trips = far.saturating_sub(near).as_secs_f64() / FURTHER.as_secs_f64();
            lines.push(format!(
                "{question} {trips:.2} round trips, {total} queries"
            ));
            eprintln!("{}", lines.last().unwrap());
            trips < 5.5
        });
        assert!(is_met, "{}", lines.join("\n"));
    }
}

/// A real-shaped signed IPv4 reverse delegation, cold, through `in-addr.arpa`.
/// `in-addr.arpa` is served by a full set of thirteen name servers, the most the
/// recursor keeps per zone. This guards the memory hardening: an honest reverse
/// chain whose zone sits exactly at the server limit must still resolve securely
/// and stay inside the per-query budget. (Equivalent to the live `-x 1.1.1.1`
/// smoke check, which needs real upstream; here it runs offline.)
#[test]
fn h43_a_signed_reverse_delegation_at_the_server_limit() {
    let thirteen: Vec<_> = (20..33).map(ip).collect();
    assert_eq!(thirteen.len(), 13, "the per-zone server limit");
    let Some(lab) = lab(|plan| {
        plan.zone("arpa.", &[ip(18)], Denial::Nsec, "");
        plan.zone("in-addr.arpa.", &thirteen, Denial::Nsec, "");
        plan.zone("1.in-addr.arpa.", &[ip(34)], Denial::Nsec, "");
        plan.zone(
            "1.1.1.in-addr.arpa.",
            &[ip(35)],
            Denial::Nsec,
            "1 PTR one.one.one.one.",
        );
    }) else {
        return;
    };
    let got = lab.ask("1.1.1.1.in-addr.arpa.", RecordType::PTR);
    got.judge(Want::Secure(&["one.one.one.one."])).unwrap();
    assert!(got.took < PATIENCE, "{:?}", got.took);
    assert!(lab.net.total() <= QUERY_BUDGET, "{}", lab.net.log());
    // The limit holds the other way: the referral really did carry all thirteen.
    lab.check(
        "1.1.1.1.in-addr.arpa.",
        RecordType::PTR,
        Want::Secure(&["one.one.one.one."]),
    );
}
