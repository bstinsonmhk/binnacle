//! A second, independent on/off-path attacker (no keys) against the strict
//! wrapper added in commits eb6a9a5, 765a894 and 434cddc:
//!
//! - the Bogus -> Insecure rescue (`chase::reconsider` / `is_below_insecure_zone`),
//! - the tolerances for broken servers (`Usage::try_again`, `objection`, EDNS
//!   fallback, refused NS/DS, empty NOERROR),
//! - multi-label stepping (`walk`).
//!
//! The security property under test: a name that lives in a zone with a genuine
//! secure DS chain to the root must never be served Insecure (a downgrade) or
//! Secure-with-forged-data. Every forgery here must end in SERVFAIL. These tests
//! are named for what an accepted forgery would show, so a failure is a finding.

use std::sync::Arc;

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{RData, Record, RecordType},
};

use crate::{
    ask::Want,
    fake::{Act, Denial, Plan, Seen, TEST, ip, lab, name, net},
    recursion::{FORGED, a_record, forged},
};

const A: RecordType = RecordType::A;
const AAAA: RecordType = RecordType::AAAA;
const CNAME: RecordType = RecordType::CNAME;
const SOA: RecordType = RecordType::SOA;
const DS: RecordType = RecordType::DS;
const DNSKEY: RecordType = RecordType::DNSKEY;

fn covers_soa(record: &Record) -> bool {
    use hickory_proto::dnssec::rdata::DNSSECRData;
    record.record_type() == SOA
        || matches!(&record.data, RData::DNSSEC(DNSSECRData::RRSIG(sig))
            if sig.input().type_covered == SOA)
}

fn is_dnssec(record: &Record) -> bool {
    matches!(record.data, RData::DNSSEC(_))
}

/// Strips every signature and denial record, and rewrites A rdata to the forged
/// address. Leaves NS, glue, DS and DNSKEY *records* in place (just unsigned), so
/// that iterative resolution still reaches the leaf while nothing validates.
fn strip_and_forge(mut reply: Message) -> Message {
    for section in [
        &mut reply.answers,
        &mut reply.authorities,
        &mut reply.additionals,
    ] {
        section.retain(|r| {
            !matches!(
                r.record_type(),
                RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
            )
        });
        for record in section.iter_mut() {
            if let RData::A(_) = record.data {
                record.data = forged();
            }
        }
    }
    reply
}

/// Three nested signed zones, each with a genuine DS from its parent up to the
/// honest, secure `test.`. An attacker owns all three leaf servers and tears the
/// signatures off every reply, trying to drive the Bogus -> Insecure rescue to an
/// Insecure (or forged-Secure) verdict. Because `test.` above them stays secure,
/// the SOA walk must stop there and the answer must stay Bogus -> SERVFAIL.
#[test]
fn a2_nested_signed_zones_cannot_be_downgraded_to_insecure() {
    let Some(lab) = lab(|plan: &mut Plan| {
        plan.zone("top.test.", &[ip(20)], Denial::Nsec, "www A 192.0.2.20");
        plan.zone("b.top.test.", &[ip(21)], Denial::Nsec, "www A 192.0.2.21");
        plan.zone("a.b.top.test.", &[ip(22)], Denial::Nsec, "www A 192.0.2.22");
    }) else {
        return;
    };
    for server in [ip(20), ip(21), ip(22)] {
        lab.net.behave(
            server,
            Arc::new(|_: &Seen, reply| vec![Act::Send(strip_and_forge(reply))]),
        );
    }
    let mut accepted = Vec::new();
    let questions = [
        ("www.a.b.top.test.", A),
        ("www.a.b.top.test.", AAAA),
        ("nope.a.b.top.test.", A),
        ("www.b.top.test.", A),
        ("a.b.top.test.", SOA),
        ("b.top.test.", DS),
        ("a.b.top.test.", DS),
    ];
    for (question, kind) in questions {
        for state in ["cold", "repeated"] {
            let got = lab.ask(question, kind);
            if got.judge(Want::ServFail).is_err() {
                accepted.push(format!(
                    "{question} {kind} {state}: code={:?} ad={} data={:?}",
                    got.code(),
                    u8::from(got.authentic()),
                    got.data(kind),
                ));
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "{} downgrades/forgeries accepted:\n{}\n{}",
        accepted.len(),
        accepted.join("\n"),
        lab.net.log(),
    );
}

/// An empty NOERROR for a name that really has a signed A record. The strict
/// wrapper fails the first attempt over (`SaysNothing`) and then tolerates "says
/// nothing" on the second. Hickory can still prove the zone secure, so the only
/// safe outcomes are the true answer or SERVFAIL -- never Insecure NODATA.
#[test]
fn a2_empty_noerror_for_a_signed_name_is_not_insecure_nodata() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.net.behave(
        crate::fake::NSEC,
        net::altered(|seen, reply| {
            if seen.name == "www.nsec.test." && seen.kind == A {
                *reply = net::empty(reply, ResponseCode::NoError);
            }
        }),
    );
    for state in ["cold", "repeated"] {
        let got = lab.ask("www.nsec.test.", A);
        let acceptable =
            got.judge(Want::ServFail).is_ok() || got.judge(Want::Secure(&["192.0.2.1"])).is_ok();
        assert!(
            acceptable,
            "{state}: empty NOERROR accepted as code={:?} ad={} data={:?}\n{}",
            got.code(),
            u8::from(got.authentic()),
            got.data(A),
            got.message,
        );
    }
}

/// The DS for a signed child lives in its (honest) parent. An on-path attacker
/// that can only reach the parent's server refuses the DS question. On the second
/// attempt a refused NS/DS is tolerated as "nothing here". That must not let the
/// signed child look like an insecure delegation.
#[test]
fn a2_refused_ds_does_not_downgrade_a_signed_child() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.net.behave(
        TEST,
        Arc::new(|seen: &Seen, reply: Message| {
            if seen.kind == DS && seen.name == "nsec.test." {
                return vec![Act::Send(net::empty(&reply, ResponseCode::Refused))];
            }
            vec![Act::Send(reply)]
        }),
    );
    for state in ["cold", "repeated"] {
        let got = lab.ask("www.nsec.test.", A);
        let acceptable =
            got.judge(Want::ServFail).is_ok() || got.judge(Want::Secure(&["192.0.2.1"])).is_ok();
        assert!(
            acceptable,
            "{state}: refused DS downgraded to code={:?} ad={} data={:?}\n{}",
            got.code(),
            u8::from(got.authentic()),
            got.data(A),
            got.message,
        );
    }
}

/// As above, but the attacker drops the DS reply entirely (every attempt). The
/// child must not become insecure because its proof of being signed went silent.
#[test]
fn a2_dropped_ds_does_not_downgrade_a_signed_child() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.net.behave(
        TEST,
        Arc::new(|seen: &Seen, reply: Message| {
            if seen.kind == DS && seen.name == "nsec.test." {
                return Vec::new();
            }
            vec![Act::Send(reply)]
        }),
    );
    let got = lab.ask("www.nsec.test.", A);
    let acceptable =
        got.judge(Want::ServFail).is_ok() || got.judge(Want::Secure(&["192.0.2.1"])).is_ok();
    assert!(
        acceptable,
        "dropped DS downgraded to code={:?} ad={} data={:?}\n{}",
        got.code(),
        u8::from(got.authentic()),
        got.data(A),
        got.message,
    );
}

/// The attacker strips the key material of a signed zone and serves forged data,
/// then feeds the SOA walk an unsigned SOA of the zone, hoping the rescue reads
/// it as insecure. The forged address must never appear, as Secure or Insecure.
#[test]
fn a2_stripped_keys_and_unsigned_soa_do_not_rescue_forged_data() {
    let Some(lab) = lab(|_| {}) else { return };
    let soa = lab
        .net
        .zone("nsec.test.")
        .answer(&name("nsec.test."), SOA, false)
        .answers;
    lab.net.behave(
        crate::fake::NSEC,
        Arc::new(move |seen: &Seen, reply: Message| {
            let mut reply = strip_and_forge(reply);
            // Hand back a bare unsigned SOA for key/SOA questions, as a lame or
            // lying server might, to tempt the insecure rescue.
            if matches!(seen.kind, SOA | DNSKEY) {
                reply.answers.retain(|r| !is_dnssec(r));
                reply.answers.extend(soa.clone());
            }
            vec![Act::Send(reply)]
        }),
    );
    for (question, kind) in [("www.nsec.test.", A), ("www.nsec.test.", AAAA)] {
        for state in ["cold", "repeated"] {
            let got = lab.ask(question, kind);
            assert!(
                got.judge(Want::ServFail).is_ok(),
                "{question} {kind} {state}: forged answer accepted code={:?} ad={} data={:?}\n{}",
                got.code(),
                u8::from(got.authentic()),
                got.data(kind),
                got.message,
            );
            assert!(
                !got.message.to_string().contains(FORGED),
                "{question} {kind} {state}: forged address leaked\n{}",
                got.message,
            );
        }
    }
}

/// The attacker answers FORMERR to the EDNS (DO=1) query for a signed name,
/// forcing the strict wrapper's EDNS-less retry. Without EDNS an honest server
/// omits signatures, and the attacker injects a forged address too. A signed zone
/// must stay Bogus -> SERVFAIL; the unsigned/forged data must never be accepted.
#[test]
fn a2_formerr_edns_strip_does_not_downgrade_a_signed_name() {
    for forge_on_retry in [false, true] {
        let Some(lab) = lab(|_| {}) else { return };
        lab.net.behave(
            crate::fake::NSEC,
            Arc::new(move |seen: &Seen, reply: Message| {
                if seen.kind != A || !seen.name.starts_with("www.") {
                    return vec![Act::Send(reply)];
                }
                if seen.edns.is_some() {
                    // Reject the DNSSEC-aware query so the resolver retries bare.
                    return vec![Act::Send(net::empty(&reply, ResponseCode::FormErr))];
                }
                // The bare retry: honest-but-unsigned, or forged-and-unsigned.
                let mut reply = reply;
                if forge_on_retry {
                    reply.answers = vec![a_record(&seen.name, FORGED)];
                }
                vec![Act::Send(reply)]
            }),
        );
        for state in ["cold", "repeated"] {
            let got = lab.ask("www.nsec.test.", A);
            let acceptable = got.judge(Want::ServFail).is_ok()
                || got.judge(Want::Secure(&["192.0.2.1"])).is_ok();
            assert!(
                acceptable,
                "forge={forge_on_retry} {state}: EDNS strip gave code={:?} ad={} data={:?}\n{}",
                got.code(),
                u8::from(got.authentic()),
                got.data(A),
                got.message,
            );
            assert!(
                !got.message.to_string().contains(FORGED),
                "forge={forge_on_retry} {state}: forged address leaked\n{}",
                got.message,
            );
        }
    }
}

/// Deepwild inside an NSEC3 *opt-out* zone. `*.wcname` must not match below
/// `real.wcname`, which exists (RFC 4592). The attacker replays the wildcard's
/// genuine CNAME under `q.real.wcname` with a genuine next-closer NSEC3 proof,
/// hoping the opt-out branch of `nsec3_allows` / `opt_out_leaves_doubt` lets it
/// through as Insecure. It must stay SERVFAIL.
#[test]
fn a2_optout_nsec3_deepwild_stays_servfail() {
    let opt_out = Denial::Nsec3 {
        iterations: 0,
        opt_out: true,
    };
    let Some(lab) = lab(|plan: &mut Plan| {
        plan.zone(
            "oo.test.",
            &[ip(24)],
            opt_out,
            "*.wcname CNAME www\nwww A 192.0.2.24\nreal.wcname A 192.0.2.25",
        );
    }) else {
        return;
    };
    let zone = lab.net.zone("oo.test.");
    let question = "q.real.wcname.oo.test.";
    // The wildcard's genuine CNAME + signature, relabelled to the deep name.
    let mut forged_cname = zone
        .answer(&name("zz.wcname.oo.test."), CNAME, true)
        .answers;
    for record in &mut forged_cname {
        record.name = name(question);
    }
    // A genuine proof that `q.real.wcname` does not exist, minus the SOA.
    let proof: Vec<Record> = zone
        .answer(&name(question), A, true)
        .authorities
        .into_iter()
        .filter(|r| !covers_soa(r))
        .collect();
    lab.net.behave(
        ip(24),
        Arc::new(move |seen: &Seen, reply: Message| {
            if seen.name == question {
                let mut reply = net::empty(&reply, ResponseCode::NoError);
                reply.metadata.authoritative = true;
                reply.answers = forged_cname.clone();
                reply.authorities = proof.clone();
                return vec![Act::Send(reply)];
            }
            vec![Act::Send(reply)]
        }),
    );
    for (q, kind) in [(question, A), (question, AAAA), (question, CNAME)] {
        for state in ["cold", "repeated"] {
            let got = lab.ask(q, kind);
            assert!(
                got.judge(Want::ServFail).is_ok(),
                "{q} {kind} {state}: opt-out deepwild accepted code={:?} ad={} data={:?}\n{}",
                got.code(),
                u8::from(got.authentic()),
                got.data(kind),
                got.message,
            );
        }
    }
    // The real wildcard still works where it legitimately applies.
    lab.check("x.wcname.oo.test.", A, Want::Insecure(&["192.0.2.24"]));
}

/// A long name whose last signed zone cut an attacker tries to hide with a forged
/// multi-label probe answer (`walk`). Hiding the cut must only make validation
/// fail or still succeed securely -- never turn a signed name insecure.
#[test]
fn a2_hiding_a_signed_cut_in_a_long_name_never_downgrades() {
    let Some(lab) = lab(|plan: &mut Plan| {
        // A chain of empty signed names in test., then a signed child zone deep
        // inside, so the name is long enough for multi-label stepping to kick in.
        plan.records("test.").add("e1 A 192.0.2.40");
        plan.zone(
            "deep.e6.e5.e4.e3.e2.e1.test.",
            &[ip(23)],
            Denial::Nsec,
            "www A 192.0.2.23",
        );
    }) else {
        return;
    };
    let question = "www.deep.e6.e5.e4.e3.e2.e1.test.";
    // An on-path attacker at the test. server lies about the intermediate labels,
    // claiming they are plain names in test. (no cut) rather than a delegation.
    lab.net.behave(
        TEST,
        net::altered(|seen, reply| {
            if seen.kind == RecordType::NS && seen.name.ends_with("e1.test.") {
                *reply = net::empty(reply, ResponseCode::NoError);
                reply.metadata.authoritative = false;
            }
        }),
    );
    for state in ["cold", "repeated"] {
        let got = lab.ask(question, A);
        let acceptable =
            got.judge(Want::ServFail).is_ok() || got.judge(Want::Secure(&["192.0.2.23"])).is_ok();
        assert!(
            acceptable,
            "{state}: hidden cut gave code={:?} ad={} data={:?}\n{}",
            got.code(),
            u8::from(got.authentic()),
            got.data(A),
            got.message,
        );
    }
}
