//! An attacker between the resolver and the name servers, without any keys: they
//! can alter, drop, replay and invent, but not sign.
//!
//! Every attack must end in SERVFAIL. Most are ported from the lab that found
//! Hickory 0.26.4 accepting some of them, and Unbound rejects them all. They run
//! on an NSEC and an NSEC3 zone, each signed by this process and by BIND.

use std::{str::FromStr, sync::Arc};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata},
};

use crate::{
    ask::{PATIENCE, Want},
    fake::{Act, NSEC, NSEC3, Seen, Signer, TEST, Zone, lab_signed_by, name, net},
    recursion::{FORGED, a_record, forged},
};

const A: RecordType = RecordType::A;
const AAAA: RecordType = RecordType::AAAA;
const TXT: RecordType = RecordType::TXT;
const CNAME: RecordType = RecordType::CNAME;

/// Alters the reply of a leaf zone's server. The text is the name asked for,
/// relative to the zone. Not called for questions about NS, DS and DNSKEY, which
/// are answered honestly, nor for the first link of a chain from `aboth`.
type Forge = fn(&Zone, &str, RecordType, &mut Message);

/// Asks each question under the attack, with a cold cache for each attack.
#[track_caller]
fn attack(forge: Forge, questions: &[(&str, RecordType)]) {
    let mut accepted = Vec::new();
    for signer in [Signer::Here, Signer::Bind] {
        for (origin, server) in [("nsec.test.", NSEC), ("nsec3.test.", NSEC3)] {
            let Some(lab) = lab_signed_by(signer, |_| {}) else {
                return;
            };
            let zone = lab.net.zone(origin);
            lab.net.behave(
                server,
                Arc::new(move |seen: &Seen, mut reply: Message| {
                    let structure = [RecordType::NS, RecordType::DS, RecordType::DNSKEY];
                    if structure.contains(&seen.kind) {
                        return vec![Act::Send(reply)];
                    }
                    let relative = seen.name.strip_suffix(&format!(".{}", zone.origin));
                    let relative = relative.unwrap_or("@");
                    // Send only the first link, so that the target is asked for.
                    if relative == "aboth" && seen.kind != CNAME {
                        let link = reply.answers.iter().filter(|r| r.name == name(&seen.name));
                        reply.answers = link.cloned().collect();
                        reply.authorities.clear();
                    } else {
                        forge(&zone, relative, seen.kind, &mut reply);
                    }
                    vec![Act::Send(reply)]
                }),
            );
            for (owner, kind) in questions {
                let question = format!("{owner}.{origin}");
                for state in ["cold", "repeated"] {
                    if let Err(error) = lab.ask(&question, *kind).judge(Want::ServFail) {
                        accepted.push(format!(
                            "{question} {kind} {state}, signed by {signer:?}: {error}"
                        ));
                    }
                }
            }
            lab.check_control();
        }
    }
    assert!(
        accepted.is_empty(),
        "{} forgeries got through:\n{}",
        accepted.len(),
        accepted.join("\n")
    );
}

fn clear(reply: &mut Message, code: ResponseCode) {
    *reply = net::empty(reply, code);
    reply.metadata.authoritative = true;
}

fn unsigned(owner: &str, zone: &Zone, data: RData) -> Record {
    let owner = Name::from_str(owner).unwrap();
    Record::from_rdata(owner.append_domain(&zone.origin).unwrap(), 300, data)
}

fn cname(target: &str) -> RData {
    RData::CNAME(rdata::CNAME(name(target)))
}

fn under(zone: &Zone, owner: &str) -> Name {
    name(&format!("{owner}.{}", zone.origin))
}

/// The authority section of an honest negative answer.
fn denial(zone: &Zone, owner: &str, kind: RecordType) -> Vec<Record> {
    zone.answer(&under(zone, owner), kind, true).authorities
}

fn covers(record: &Record, kind: RecordType) -> bool {
    use hickory_proto::dnssec::rdata::DNSSECRData;
    record.record_type() == kind
        || matches!(&record.data, RData::DNSSEC(DNSSECRData::RRSIG(sig))
            if sig.input().type_covered == kind)
}

fn is_dnssec(record: &Record) -> bool {
    matches!(record.data, RData::DNSSEC(_))
}

/// The wildcard CNAME and its signature, as if it had matched `owner`.
fn wildcard_as(zone: &Zone, owner: &str) -> Vec<Record> {
    let mut answers = zone.answer(&under(zone, "zz.wcname"), CNAME, true).answers;
    for record in &mut answers {
        record.name = under(zone, owner);
    }
    answers
}

#[test]
fn h53_forged_address_under_the_old_signature() {
    attack(
        |zone, owner, kind, reply| {
            if matches!(owner, "www" | "both") && kind == A {
                reply.answers.retain(is_dnssec);
                reply
                    .answers
                    .push(a_record(&under(zone, owner).to_ascii(), FORGED));
            }
        },
        &[("www", A), ("both", A), ("aboth", A)],
    );
}

#[test]
fn h53_every_signature_and_proof_stripped() {
    attack(
        |zone, owner, kind, reply| {
            reply.answers.retain(|record| !is_dnssec(record));
            reply.authorities.retain(|record| !is_dnssec(record));
            if owner == "www" && kind == A {
                reply.answers = vec![a_record(&under(zone, owner).to_ascii(), FORGED)];
            }
        },
        &[("www", A), ("www", AAAA), ("both", AAAA), ("missing", A)],
    );
}

#[test]
fn m2_cname_retargeted_under_its_old_signature() {
    attack(
        |zone, owner, kind, reply| {
            if owner == "alias" {
                let signature = zone.answer(&under(zone, owner), CNAME, true).answers;
                clear(reply, ResponseCode::NoError);
                let _ = kind;
                reply.answers = signature.into_iter().filter(is_dnssec).collect();
                reply
                    .answers
                    .insert(0, unsigned(owner, zone, cname("www.plain.test.")));
            }
        },
        &[("alias", A), ("alias", AAAA), ("alias", CNAME)],
    );
}

#[test]
fn m2_unsigned_cname_into_another_zone() {
    attack(
        |zone, owner, _, reply| {
            if matches!(owner, "www" | "both") {
                clear(reply, ResponseCode::NoError);
                reply.answers = vec![unsigned(owner, zone, cname("www.plain.test."))];
            }
        },
        &[("www", A), ("www", AAAA), ("both", A), ("aboth", AAAA)],
    );
}

#[test]
fn m2_denial_with_nothing_in_it() {
    for code in [ResponseCode::NoError, ResponseCode::NXDomain] {
        eprintln!("empty {code:?}");
        let forge: Forge = match code {
            ResponseCode::NoError => |_, owner, _, reply| {
                if owner == "both" {
                    clear(reply, ResponseCode::NoError);
                }
            },
            _ => |_, owner, _, reply| {
                if owner == "both" {
                    clear(reply, ResponseCode::NXDomain);
                }
            },
        };
        attack(forge, &[("both", AAAA), ("aboth", AAAA)]);
    }
}

#[test]
fn m2_denial_with_only_a_genuine_soa() {
    attack(
        |zone, owner, _, reply| {
            if owner == "both" {
                clear(reply, ResponseCode::NoError);
                reply.authorities = denial(zone, "missing", A);
                reply.authorities.retain(|r| covers(r, RecordType::SOA));
            }
        },
        &[("both", AAAA), ("aboth", AAAA)],
    );
}

/// Hickory issue #4232, which lets an attacker hide AAAA and HTTPS records.
///
/// The target's denial is replaced by one unrelated unsigned record. Hickory
/// 0.26.4 filters that out, is left with a signed CNAME alone, and reports
/// "secure, no such record".
#[test]
fn h32_junkunsigned() {
    for code in [ResponseCode::NoError, ResponseCode::NXDomain] {
        eprintln!("junk with {code:?}");
        let forge: Forge = match code {
            ResponseCode::NoError => |zone, owner, _, reply| {
                if owner == "both" {
                    clear(reply, ResponseCode::NoError);
                    reply.answers = vec![junk(zone)];
                }
            },
            _ => |zone, owner, _, reply| {
                if owner == "both" {
                    clear(reply, ResponseCode::NXDomain);
                    reply.answers = vec![junk(zone)];
                }
            },
        };
        let questions = [
            ("both", A),
            ("aboth", A),
            ("aboth", AAAA),
            ("aboth", RecordType::HTTPS),
        ];
        attack(forge, &questions);
    }
}

fn junk(zone: &Zone) -> Record {
    unsigned("junk", zone, forged())
}

/// `*.wcname` must not match below `real.wcname`, which exists (RFC 4592). The
/// attacker says it does, with the wildcard's genuine signature and a genuine
/// proof that the name itself does not exist.
#[test]
fn h61_deepwild() {
    attack(
        |zone, owner, _, reply| {
            if owner == "q.real.wcname" {
                clear(reply, ResponseCode::NoError);
                reply.answers = wildcard_as(zone, owner);
                reply.authorities = denial(zone, owner, A);
                reply.authorities.retain(|r| !covers(r, RecordType::SOA));
            }
        },
        &[
            ("q.real.wcname", A),
            ("q.real.wcname", AAAA),
            ("q.real.wcname", CNAME),
        ],
    );
}

#[test]
fn h61_wildcard_without_proof_that_the_name_is_absent() {
    attack(
        |_, owner, _, reply| {
            if owner.ends_with("wild") {
                reply.authorities.clear();
            }
        },
        &[("one.wild", A), ("two.one.wild", A)],
    );
}

#[test]
fn h61_wildcard_replayed_over_a_name_that_exists() {
    attack(
        |zone, owner, _, reply| {
            if owner == "real.wcname" {
                clear(reply, ResponseCode::NoError);
                reply.answers = wildcard_as(zone, owner);
                // The proof that `real.wcname` lacks AAAA, and so exists.
                reply.authorities = denial(zone, owner, AAAA);
            }
        },
        &[
            ("real.wcname", A),
            ("real.wcname", AAAA),
            ("real.wcname", CNAME),
        ],
    );
}

#[test]
fn h62_denial_that_is_about_another_name() {
    attack(
        |zone, owner, _, reply| match owner {
            // `www` lacks AAAA; `both` has it.
            "both" => {
                clear(reply, ResponseCode::NoError);
                reply.authorities = denial(zone, "www", AAAA);
            }
            // `www` exists. That says nothing about `missing`.
            "missing" => {
                clear(reply, ResponseCode::NXDomain);
                reply.authorities = denial(zone, "www", AAAA);
            }
            _ => {}
        },
        &[("both", AAAA), ("aboth", AAAA), ("missing", A)],
    );
}

#[test]
fn h62_nxdomain_proof_of_another_name() {
    attack(
        |zone, owner, _, reply| {
            if owner == "both" {
                clear(reply, ResponseCode::NXDomain);
                reply.authorities = denial(zone, "missing", A);
            }
        },
        &[("both", AAAA), ("aboth", AAAA), ("both", A)],
    );
}

#[test]
fn m2_denial_whose_own_bitmap_lists_the_type() {
    attack(
        |zone, owner, kind, reply| {
            if owner == "www" && kind == TXT {
                clear(reply, ResponseCode::NoError);
                reply.authorities = denial(zone, "www", AAAA);
            }
        },
        &[("www", TXT)],
    );
}

/// The records prove NODATA, so that is a good answer too. NXDOMAIN is not.
#[test]
fn m2_nodata_turned_into_nxdomain() {
    both_ways(|lab, origin, server| {
        lab.net.behave(
            server,
            net::altered(|seen, reply| {
                if seen.name.starts_with("www.") && seen.kind == AAAA {
                    reply.metadata.response_code = ResponseCode::NXDomain;
                }
            }),
        );
        for _ in ["cold", "repeated"] {
            let got = lab.ask(&format!("www.{origin}"), AAAA);
            if got.judge(Want::ServFail).is_err() {
                got.judge(Want::NoData(true)).unwrap();
            }
        }
    });
}

/// Genuine signed records of the wrong owner or type as the answer.
#[test]
fn h64_an_answer_to_another_question() {
    attack(
        |zone, owner, _, reply| {
            if owner == "www" {
                clear(reply, ResponseCode::NoError);
                reply.answers = zone.answer(&under(zone, "other"), A, true).answers;
            }
            if owner == "other" {
                clear(reply, ResponseCode::NoError);
                reply.answers = zone.answer(&under(zone, "www"), TXT, true).answers;
            }
        },
        &[("www", A), ("other", A)],
    );
}

/// Genuine records and signature, under a name they were not signed for.
#[test]
fn h64_an_answer_with_its_owner_changed() {
    attack(
        |zone, owner, kind, reply| {
            if owner == "www" && kind == A {
                reply.answers = zone.answer(&under(zone, "other"), A, true).answers;
                for record in &mut reply.answers {
                    record.name = under(zone, "www");
                }
            }
        },
        &[("www", A)],
    );
}

/// The cases below need records of a second zone, or a server other than the
/// leaf's, so they set up their own lab.
fn both_ways(run: impl Fn(&crate::fake::Lab, &'static str, std::net::Ipv4Addr)) {
    for signer in [Signer::Here, Signer::Bind] {
        for (origin, server) in [("nsec.test.", NSEC), ("nsec3.test.", NSEC3)] {
            let Some(lab) = lab_signed_by(signer, |_| {}) else {
                return;
            };
            eprintln!("{origin} signed by {signer:?}");
            run(&lab, origin, server);
            lab.check_control();
        }
    }
}

#[test]
fn h62_proof_from_another_zone() {
    both_ways(|lab, origin, server| {
        let other = lab.net.zone("remote.lab.");
        let proof = denial(&other, "missing", A);
        let question = format!("missing.{origin}");
        let asked = question.clone();
        lab.net.behave(
            server,
            net::altered(move |seen, reply| {
                if seen.name == asked {
                    reply.authorities = proof.clone();
                }
            }),
        );
        lab.check(&question, A, Want::ServFail);
    });
}

/// The parent's NSEC at the delegation lists only NS and DS, and would "prove"
/// that the child's apex has no other types.
#[test]
fn h62_parent_side_nsec_at_a_zone_cut() {
    both_ways(|lab, origin, server| {
        let parent = lab.net.zone("test.");
        let proof = parent.nsec_for(&name(origin)).all(true);
        lab.net.behave(
            server,
            net::altered(move |seen, reply| {
                if seen.name == origin && seen.kind == TXT {
                    reply.authorities.retain(|r| covers(r, RecordType::SOA));
                    reply.authorities.extend(proof.clone());
                }
            }),
        );
        lab.check(origin, TXT, Want::ServFail);
    });
}

/// The other way round: the child's apex NSEC never lists DS, and would "prove"
/// that the delegation is insecure.
#[test]
fn h62_child_side_nsec_for_a_ds_question() {
    both_ways(|lab, origin, server| {
        let child = lab.net.zone(origin);
        let proof = child.answer(&name(origin), TXT, true).authorities;
        lab.net.behave(
            TEST,
            net::altered(move |seen, reply| {
                if seen.name.ends_with(origin) {
                    let ds = |record: &Record| record.name == name(origin) && is_dnssec(record);
                    reply.answers.retain(|record| !ds(record));
                    reply.authorities.retain(|record| !ds(record));
                    if seen.kind == RecordType::DS {
                        reply.authorities = proof.clone();
                    }
                }
            }),
        );
        lab.net.behave(
            server,
            net::altered(move |seen, reply| {
                if seen.kind == A && seen.name.starts_with("www.") {
                    reply.answers = vec![a_record(&seen.name, FORGED)];
                }
            }),
        );
        lab.check(&format!("www.{origin}"), A, Want::ServFail);
    });
}

/// The NSEC records still prove that the name does not exist, so NXDOMAIN is
/// true. The foreign SOA must not come along: it says how long to remember.
#[test]
fn h65_denial_with_a_foreign_soa() {
    both_ways(|lab, origin, server| {
        let other = lab.net.zone("remote.lab.");
        let soa = denial(&other, "missing", A);
        let soa: Vec<_> = soa
            .into_iter()
            .filter(|r| covers(r, RecordType::SOA))
            .collect();
        let question = format!("missing.{origin}");
        let asked = question.clone();
        lab.net.behave(
            server,
            net::altered(move |seen, reply| {
                if seen.name == asked {
                    reply.authorities.retain(|r| !covers(r, RecordType::SOA));
                    reply.authorities.extend(soa.clone());
                }
            }),
        );
        let got = lab.ask(&question, A);
        assert!(got.took < PATIENCE, "{:?}", got.took);
        assert!(
            !got.message.to_string().contains("remote.lab."),
            "{}",
            got.message
        );
        if got.code() != ResponseCode::ServFail {
            assert_eq!(got.code(), ResponseCode::NXDomain, "{}", got.message);
        }
    });
}

/// Signed with a valid key, but one of another zone.
#[test]
fn h63_signed_by_an_unrelated_zone() {
    let Some(lab) = crate::fake::lab(|_| {}) else {
        return;
    };
    let foreign = lab.net.key("remote.lab.");
    for (owner, signer) in [("www", "remote.lab."), ("other", "nsec.test.")] {
        lab.net.edit("nsec.test.", |zone, _| {
            let set = zone.set(&format!("{owner}.nsec.test."), A);
            set.sigs = vec![foreign.sign(&name(signer), &set.records, -60, 86_400)];
        });
        lab.check(&format!("{owner}.nsec.test."), A, Want::ServFail);
    }
    lab.check("both.nsec.test.", A, Want::Secure(&["192.0.2.3"]));
}

/// The attacker claims a zone cut at a name that has none, to have a place for
/// unsigned data.
#[test]
fn m2_invented_zone_cut() {
    both_ways(|lab, origin, server| {
        lab.net.behave(
            server,
            net::altered(move |seen, reply| {
                if !seen.name.starts_with("both.") {
                    return;
                }
                let data = match seen.kind {
                    RecordType::NS => RData::NS(rdata::NS(name(&format!("ns1.{origin}")))),
                    A => forged(),
                    _ => return,
                };
                clear(reply, ResponseCode::NoError);
                reply.answers = vec![Record::from_rdata(name(&seen.name), 300, data)];
            }),
        );
        lab.check(&format!("both.{origin}"), A, Want::ServFail);
        lab.check(&format!("aboth.{origin}"), A, Want::ServFail);
    });
}
