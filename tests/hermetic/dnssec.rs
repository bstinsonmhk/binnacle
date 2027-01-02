//! Secure, insecure or bogus: the verdict on data as real servers send it, and
//! on zones that are broken. Forged responses are in the `attacks` module.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use hickory_proto::{
    dnssec::{
        PublicKey, PublicKeyBuf,
        rdata::{DNSKEY, DNSSECRData},
    },
    op::{Message, ResponseCode},
    rr::{RData, Record, RecordType},
};

use crate::{
    ask::{PATIENCE, Want},
    common,
    fake::{Act, Denial, NSEC, Plan, Seen, Signer, ip, lab, lab_signed_by, name, net, zone::Key},
    recursion::{a_record, forged},
};

const A: RecordType = RecordType::A;
const AAAA: RecordType = RecordType::AAAA;
const TXT: RecordType = RecordType::TXT;
const DAY: i64 = 86_400;
const BOTH_SIGNERS: [Signer; 2] = [Signer::Here, Signer::Bind];

/// Checks the same questions below `nsec.test.` and `nsec3.test.`, with zones
/// signed by either signer.
#[track_caller]
fn in_every_signed_zone(cases: &[(&str, RecordType, Want)]) {
    for signer in BOTH_SIGNERS {
        let Some(lab) = lab_signed_by(signer, |_| {}) else {
            return;
        };
        eprintln!("signed by {signer:?}");
        let names: Vec<_> = ["nsec", "nsec3"]
            .iter()
            .flat_map(|zone| {
                let absolute = move |owner| format!("{owner}.{zone}.test.");
                cases
                    .iter()
                    .map(move |(o, kind, want)| (absolute(o), *kind, *want))
            })
            .collect();
        let cases: Vec<_> = names.iter().map(|(n, k, w)| (n.as_str(), *k, *w)).collect();
        lab.check_all(&cases);
    }
}

#[test]
fn h50_h51_secure_answers() {
    in_every_signed_zone(&[
        ("www", A, Want::Secure(&["192.0.2.1"])),
        ("www", TXT, Want::Secure(&["hello"])),
        ("both", AAAA, Want::Secure(&["2001:db8::3"])),
        ("a.b.ent", A, Want::Secure(&["192.0.2.5"])),
    ]);
}

/// Also plan id L-08.
#[test]
fn h50_dnssec_records_only_for_clients_that_want_them() {
    let Some(lab) = lab(|_| {}) else { return };
    for question in ["www", "missing", "one.wild"] {
        let question = format!("{question}.nsec.test.");
        for _ in ["cold", "cached"] {
            let got = lab.ask_plainly(&question, A);
            for kind in [RecordType::RRSIG, RecordType::NSEC, RecordType::NSEC3] {
                assert_eq!(got.count(kind), 0, "{}", got.message);
            }
            assert!(got.message.edns.is_none(), "{}", got.message);
            let got = lab.ask(&question, A);
            assert!(got.count(RecordType::RRSIG) > 0, "{}", got.message);
        }
    }
    // Asked for by type, they are the answer.
    let got = lab.ask_plainly("nsec.test.", RecordType::DNSKEY);
    assert_eq!(got.data(RecordType::DNSKEY).len(), 1, "{}", got.message);
}

#[test]
fn h52_proven_insecure_delegations() {
    for signer in BOTH_SIGNERS {
        let Some(lab) = lab_signed_by(signer, |_| {}) else {
            return;
        };
        lab.check_all(&[
            ("www.plain.test.", A, Want::Insecure(&["192.0.2.6"])),
            ("www.plain.lab.", A, Want::Insecure(&["192.0.2.8"])),
        ]);
    }
}

#[test]
fn h52_insecure_delegation_in_an_opt_out_zone() {
    let Some(lab) = lab(|plan| {
        let opt_out = Denial::Nsec3 {
            iterations: 0,
            opt_out: true,
        };
        plan.zone("skip.", &[ip(20)], opt_out, "");
        plan.zone(
            "plain.skip.",
            &[ip(21)],
            Denial::Unsigned,
            "www A 192.0.2.21",
        );
        plan.zone("signed.skip.", &[ip(22)], Denial::Nsec, "www A 192.0.2.22");
    }) else {
        return;
    };
    lab.check_all(&[
        ("www.plain.skip.", A, Want::Insecure(&["192.0.2.21"])),
        ("www.signed.skip.", A, Want::Secure(&["192.0.2.22"])),
    ]);
}

/// One signed zone with one flaw per name, and `fine` as the control.
fn flawed_zone(plan: &mut Plan) {
    let names = ["fine", "rdata", "sig", "nosig", "expired", "future"];
    let text: String = names.map(|n| format!("{n} A 192.0.2.30\n")).concat();
    plan.zone("flawed.test.", &[ip(30)], Denial::Nsec, &text);
}

fn flawed_lab() -> Option<crate::fake::Lab> {
    let lab = lab(flawed_zone)?;
    lab.net.edit("flawed.test.", |zone, key| {
        let set = zone.set("rdata.flawed.test.", A);
        set.records[0].data = forged();

        // The signature over another name's data.
        let other = zone.set("fine.flawed.test.", A).sigs[0].data.clone();
        zone.set("sig.flawed.test.", A).sigs[0].data = other;

        zone.set("nosig.flawed.test.", A).sigs.clear();

        // Beyond any allowance for clocks that differ; Unbound's is a day.
        let origin = name("flawed.test.");
        for (owner, from, to) in [
            ("expired", -30 * DAY, -3 * DAY),
            ("future", 3 * DAY, 30 * DAY),
        ] {
            let set = zone.set(&format!("{owner}.flawed.test."), A);
            set.sigs = vec![key.sign(&origin, &set.records, from, to)];
        }
    });
    Some(lab)
}

/// A bogus name is refused, shown to a client that validates for itself, and
/// then still refused to everyone else. The other order must work as well.
#[track_caller]
fn check_bogus(lab: &crate::fake::Lab, question: &str, data: &str) {
    let unchecked = |when: &str| {
        let got = lab.ask_unchecked(question, A);
        assert_eq!(got.code(), ResponseCode::NoError, "{question}, CD=1 {when}");
        assert_eq!(got.data(A), [data], "{question}, CD=1 {when}");
        assert!(!got.authentic(), "{question} has AD with CD=1 {when}");
    };
    lab.check(question, A, Want::ServFail);
    unchecked("after CD=0");
    lab.check(question, A, Want::ServFail);
    let plain = lab.ask_plainly(question, A);
    assert_eq!(
        plain.code(),
        ResponseCode::ServFail,
        "{question} without EDNS"
    );
    lab.check_control();
}

#[track_caller]
fn check_bogus_unchecked_first(lab: &crate::fake::Lab, question: &str, data: &str) {
    let got = lab.ask_unchecked(question, A);
    assert_eq!(got.data(A), [data], "{question}: {}", got.message);
    lab.check(question, A, Want::ServFail);
}

#[test]
fn h53_altered_data_altered_signature_and_no_signature() {
    let Some(lab) = flawed_lab() else { return };
    lab.check("fine.flawed.test.", A, Want::Secure(&["192.0.2.30"]));
    check_bogus(&lab, "rdata.flawed.test.", "192.0.2.66");
    check_bogus(&lab, "sig.flawed.test.", "192.0.2.30");
    check_bogus(&lab, "nosig.flawed.test.", "192.0.2.30");
}

#[test]
fn h53_bogus_data_fetched_with_cd_does_not_leak() {
    let Some(lab) = flawed_lab() else { return };
    for (owner, data) in [
        ("rdata", "192.0.2.66"),
        ("sig", "192.0.2.30"),
        ("nosig", "192.0.2.30"),
        ("expired", "192.0.2.30"),
    ] {
        check_bogus_unchecked_first(&lab, &format!("{owner}.flawed.test."), data);
    }
}

#[test]
fn h54_expired_and_not_yet_valid_signatures() {
    let Some(lab) = flawed_lab() else { return };
    lab.check("fine.flawed.test.", A, Want::Secure(&["192.0.2.30"]));
    check_bogus(&lab, "expired.flawed.test.", "192.0.2.30");
    check_bogus(&lab, "future.flawed.test.", "192.0.2.30");
}

#[test]
fn h55_ds_without_a_matching_key() {
    let Some(lab) = lab(|plan| {
        let text = "www A 192.0.2.20";
        plan.zone("mismatch.test.", &[ip(20)], Denial::Nsec, text);
        plan.zone("nokey.test.", &[ip(21)], Denial::Nsec, text);
        let owner = name("mismatch.test.");
        let ds = Key::generate().ds(&owner);
        plan.records("test.")
            .insert(Record::from_rdata(owner, 300, ds));
    }) else {
        return;
    };
    lab.net.edit("nokey.test.", |zone, _| {
        zone.sets.remove(&(name("nokey.test."), RecordType::DNSKEY));
    });
    check_bogus(&lab, "www.mismatch.test.", "192.0.2.20");
    check_bogus(&lab, "www.nokey.test.", "192.0.2.20");
}

/// An attacker between us and `test.` hides that `nsec.test.` is signed.
#[test]
fn h56_missing_ds_without_proof_is_not_insecure() {
    let Some(lab) = lab(|_| {}) else { return };
    let strip = |reply: &mut Message| {
        for section in [&mut reply.answers, &mut reply.authorities] {
            section.retain(|record| !matches!(record.data, RData::DNSSEC(_)));
        }
    };
    lab.net.behave(
        crate::fake::TEST,
        net::altered(move |_, reply| strip(reply)),
    );
    lab.net.behave(
        NSEC,
        net::altered(move |seen, reply| {
            strip(reply);
            if seen.kind == A {
                reply.answers = vec![a_record(&seen.name, "192.0.2.66")];
            }
        }),
    );
    check_bogus(&lab, "www.nsec.test.", "192.0.2.66");
}

#[test]
fn h57_unreachable_keys_fail_and_then_recover() {
    let Some(lab) = lab(|_| {}) else { return };
    lab.net.behave(
        NSEC,
        Arc::new(|seen: &Seen, reply: Message| match seen.kind {
            RecordType::DNSKEY => Vec::new(),
            _ => vec![Act::Send(reply)],
        }),
    );
    lab.check("www.nsec.test.", A, Want::ServFail);
    lab.net.recover(NSEC);
    // Failures may be remembered for 5 s and bogus answers for 10 s.
    let limit = Duration::from_secs(15);
    lab.check_within(limit, "www.nsec.test.", A, Want::Secure(&["192.0.2.1"]));
}

#[test]
fn h58_only_unknown_algorithms_or_digests() {
    let Some(lab) = lab(|plan| {
        let digest = "00".repeat(32);
        let text = "www A 192.0.2.20";
        plan.zone("oddalg.test.", &[ip(20)], Denial::Unsigned, text);
        plan.zone("odddigest.test.", &[ip(21)], Denial::Unsigned, text);
        let test = plan.records("test.");
        test.add(&format!("oddalg DS 12345 253 2 {digest}"));
        test.add(&format!("odddigest DS 12345 13 200 {digest}"));
    }) else {
        return;
    };
    lab.check_all(&[
        ("www.oddalg.test.", A, Want::Insecure(&["192.0.2.20"])),
        ("www.odddigest.test.", A, Want::Insecure(&["192.0.2.20"])),
    ]);
}

/// The chain is as good as its weakest link, in either order.
#[test]
fn h59_cnames_between_signed_and_unsigned_zones() {
    in_every_signed_zone(&[
        ("alias", A, Want::Secure(&["192.0.2.1"])),
        ("ext", A, Want::Secure(&["192.0.2.9"])),
        ("insecure", A, Want::Insecure(&["192.0.2.6"])),
    ]);
    let Some(lab) = lab(|_| {}) else { return };
    let want = Want::Insecure(&["192.0.2.1"]);
    lab.check("signed.plain.test.", A, want);
    lab.check("signed.plain.test.", AAAA, Want::NoData(false));
}

#[test]
fn h60_denials() {
    in_every_signed_zone(&[
        ("missing", A, Want::NxDomain(true)),
        ("x.y.missing", A, Want::NxDomain(true)),
        ("below.www", A, Want::NxDomain(true)),
        ("www", AAAA, Want::NoData(true)),
        ("www", RecordType::HTTPS, Want::NoData(true)),
        ("b.ent", A, Want::NoData(true)),
        ("ent", A, Want::NoData(true)),
    ]);
}

/// The first Hickory validator bug: these are valid, and 0.26.4 calls them
/// bogus. Clients ask for AAAA and HTTPS all the time.
#[test]
fn h32_cname_to_nothing_in_a_signed_zone() {
    in_every_signed_zone(&[
        ("alias", AAAA, Want::NoData(true)),
        ("alias", RecordType::HTTPS, Want::NoData(true)),
        ("ext", AAAA, Want::NoData(true)),
        ("insecure", AAAA, Want::NoData(false)),
        ("tonx", A, Want::NxDomain(true)),
        ("extnx", A, Want::NxDomain(true)),
    ]);
}

#[test]
fn h32_the_chain_is_kept_in_a_negative_answer() {
    let Some(lab) = lab_signed_by(Signer::Bind, |_| {}) else {
        return;
    };
    for (question, target) in [("alias", "www.nsec.test."), ("tonx", "missing.nsec.test.")] {
        let got = lab.ask(&format!("{question}.nsec.test."), AAAA);
        assert_eq!(got.chain().unwrap(), [target], "{}", got.message);
        assert!(got.count(RecordType::RRSIG) > 0, "{}", got.message);
        assert!(got.count(RecordType::NSEC) > 0, "{}", got.message);
    }
}

/// The second Hickory validator bug: one label under an NSEC wildcard.
#[test]
fn h61_wildcards() {
    in_every_signed_zone(&[
        ("one.wild", A, Want::Secure(&["192.0.2.4"])),
        ("two.one.wild", A, Want::Secure(&["192.0.2.4"])),
        ("one.wild", AAAA, Want::NoData(true)),
        ("two.one.wild", AAAA, Want::NoData(true)),
        ("towild", A, Want::Secure(&["192.0.2.4"])),
    ]);
}

/// `*.apps CNAME ingress` is how many a homelab is set up.
#[test]
fn h61_wildcard_cnames() {
    in_every_signed_zone(&[
        ("grafana.wcname", A, Want::Secure(&["192.0.2.1"])),
        ("two.one.wcname", A, Want::Secure(&["192.0.2.1"])),
        ("grafana.wcname", AAAA, Want::NoData(true)),
        ("real.wcname", A, Want::Secure(&["192.0.2.10"])),
        // The wildcard does not reach below a name that exists.
        ("q.real.wcname", A, Want::NxDomain(true)),
    ]);
}

#[test]
fn h66_a_wrong_trust_anchor_fails_everything() {
    let Some(lab) = lab(Plan::wrong_anchor) else {
        return;
    };
    lab.check_all(&[
        ("www.nsec.test.", A, Want::ServFail),
        ("www.plain.test.", A, Want::ServFail),
        ("missing.nsec3.test.", A, Want::ServFail),
        (".", RecordType::NS, Want::ServFail),
    ]);
}

/// What to do between 101 and 500 iterations is still open, so this only pins
/// the ends: RFC 9276 zones are secure, absurd ones are never.
#[test]
fn h67_nsec3_iterations() {
    let Some(lab) = lab(|plan| {
        for (n, iterations) in [(20, 100), (21, 501), (22, 2500)] {
            let denial = Denial::Nsec3 {
                iterations,
                opt_out: false,
            };
            let origin = format!("it{iterations}.test.");
            plan.zone(&origin, &[ip(n)], denial, "www A 192.0.2.20");
        }
    }) else {
        return;
    };
    lab.check("missing.it100.test.", A, Want::NxDomain(true));
    for zone in ["it501.test.", "it2500.test."] {
        let got = lab.ask(&format!("missing.{zone}"), A);
        assert!(!got.authentic(), "{}", got.message);
        assert_ne!(got.code(), ResponseCode::NoError, "{}", got.message);
        assert!(got.took < PATIENCE, "{:?}", got.took);
    }
}

/// CVE-2023-50387: keys that share a tag, times signatures that match none.
#[test]
fn h68_many_keys_with_one_tag() {
    let Some(lab) = lab(|plan| {
        plan.zone("trap.test.", &[ip(20)], Denial::Nsec, "www A 192.0.2.20");
    }) else {
        return;
    };
    lab.net.edit("trap.test.", |zone, key| {
        let keys = zone.set("trap.test.", RecordType::DNSKEY);
        let RData::DNSSEC(DNSSECRData::DNSKEY(real)) = keys.records[0].data.clone() else {
            panic!("not that type")
        };
        let algorithm = real.public_key().algorithm();
        // The tag is a 16-bit sum, so moving 1 between bytes of equal weight
        // keeps it, as long as nothing carries.
        let bytes = real.public_key().public_bytes().to_vec();
        for (from, to) in (0..bytes.len()).flat_map(|f| (0..bytes.len()).map(move |t| (f, t))) {
            let mut twin = bytes.clone();
            if from == to || from % 2 != to % 2 || twin[from] == 0 || twin[to] == 255 {
                continue;
            }
            twin[from] -= 1;
            twin[to] += 1;
            let twin = DNSKEY::with_flags(257, PublicKeyBuf::new(twin, algorithm));
            assert_eq!(
                twin.calculate_key_tag().unwrap(),
                real.calculate_key_tag().unwrap()
            );
            let data = RData::DNSSEC(DNSSECRData::DNSKEY(twin));
            keys.records
                .push(Record::from_rdata(name("trap.test."), 300, data));
            if keys.records.len() > 200 {
                break;
            }
        }
        let origin = name("trap.test.");
        keys.sigs = vec![key.sign(&origin, &keys.records, -60, 86_400)];
        let set = zone.set("www.trap.test.", A);
        // Different validity, so that each is a different signature, over data
        // that has since changed.
        set.sigs = (0..200)
            .map(|n| key.sign(&origin, &set.records, -60 - n, 86_400))
            .collect();
        set.records[0].data = forged();
    });
    std::thread::scope(|scope| {
        let trapped = scope.spawn(|| lab.ask("www.trap.test.", A));
        lab.check("www.nsec.test.", A, Want::Secure(&["192.0.2.1"]));
        trapped.join().unwrap().judge(Want::ServFail).unwrap();
    });
    // Processor time, because elapsed time depends on the other tests. An
    // unoptimised build used 0.9 seconds.
    let used = lab.server.processor_time();
    assert!(used < Duration::from_secs(3), "{used:?}");
}

/// Plan id L-09: AD is set for secure data, and only if the client set DO or AD.
#[test]
fn l09_who_sees_the_ad_bit() {
    let Some(lab) = lab(|_| {}) else { return };
    for (question, secure) in [("www.nsec.test.", true), ("www.plain.test.", false)] {
        for (dnssec_ok, ad) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut request = if dnssec_ok {
                common::dnssec_question(question, A)
            } else {
                common::question(question, A)
            };
            request.metadata.authentic_data = ad;
            let got = lab.send(&request);
            assert_eq!(got.code(), ResponseCode::NoError, "{}", got.message);
            assert_eq!(
                got.authentic(),
                secure && (dnssec_ok || ad),
                "{question} DO={dnssec_ok} AD={ad}"
            );
        }
    }
}

/// Ledger id R1. Signatures are not signed themselves, so no AD.
#[test]
fn signatures_can_be_asked_for() {
    for signer in BOTH_SIGNERS {
        let Some(lab) = lab_signed_by(signer, |_| {}) else {
            return;
        };
        let mut failures = Vec::new();
        for question in [
            "www.nsec.test.",
            "www.nsec3.test.",
            "nsec.test.",
            "test.",
            ".",
        ] {
            for state in ["cold", "repeated"] {
                let got = lab.ask(question, RecordType::RRSIG);
                let found = got.data(RecordType::RRSIG).len();
                if got.code() != ResponseCode::NoError || got.authentic() || found == 0 {
                    failures.push(format!(
                        "{question} {state}: {:?} ad={} with {found} signatures",
                        got.code(),
                        got.authentic()
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{signer:?}: {}", failures.join("\n"));
    }
}

/// Ledger id R2. The root has no parent that could hold a DS record.
#[test]
fn the_root_has_no_ds() {
    for signer in BOTH_SIGNERS {
        let Some(lab) = lab_signed_by(signer, |_| {}) else {
            return;
        };
        lab.check_all(&[(".", RecordType::DS, Want::NoData(true))]);
        let got = lab.ask_unchecked(".", RecordType::DS);
        assert_eq!(got.code(), ResponseCode::NoError, "{}", got.message);
    }
}

/// Ledger id R4. A client that validates for itself gets to see a denial that
/// does not validate, and nobody else does.
#[test]
fn h53_bogus_denials_only_for_clients_that_validate() {
    for unchecked_first in [true, false] {
        let Some(lab) = lab(|_| {}) else { return };
        lab.net.behave(
            NSEC,
            net::altered(|_, reply| {
                if reply.answers.is_empty() {
                    let signature = |r: &Record| r.record_type() == RecordType::RRSIG;
                    reply.authorities.retain(|record| !signature(record));
                }
            }),
        );
        for (question, kind, code) in [
            ("missing.nsec.test.", A, ResponseCode::NXDomain),
            ("www.nsec.test.", AAAA, ResponseCode::NoError),
        ] {
            for unchecked in [unchecked_first, !unchecked_first, unchecked_first] {
                if !unchecked {
                    lab.check(question, kind, Want::ServFail);
                    continue;
                }
                let got = lab.ask_unchecked(question, kind);
                assert_eq!(
                    (got.code(), got.authentic(), got.message.answers.len()),
                    (code, false, 0),
                    "{question} {kind}, CD=1 first: {unchecked_first}\n{}",
                    got.message
                );
            }
        }
        lab.check_control();
    }
}

#[test]
fn h54_a_zone_recovers_when_its_signatures_are_repaired() {
    recovers("mended.test.", "www.mended.test.", A);
}

/// The parent's signature over the DS record counts for the whole zone, and what
/// follows from it is remembered in several places.
#[test]
fn h54_a_zone_recovers_when_its_parent_signs_again() {
    recovers("test.", "mended.test.", RecordType::DS);
}

/// While a signature by `signer` is outdated, names fail, and that costs the servers
/// little. Once it is renewed, they are back soon.
fn recovers(signer: &str, owner: &str, kind: RecordType) {
    const ZONE: &str = "mended.test.";
    const WWW: &str = "www.mended.test.";
    /// A reply with outdated signatures is kept for 30 seconds. What it led to is
    /// remembered for 60, and our own cache waits up to 30 before it tries again.
    const LIMIT: Duration = Duration::from_secs(30 + 60 + 30);
    let Some(lab) = lab(|plan| {
        plan.zone(ZONE, &[ip(20)], Denial::Nsec, "www A 192.0.2.20");
    }) else {
        return;
    };
    let sign = |from, to| {
        lab.net.edit(signer, |zone, key| {
            let set = zone.set(owner, kind);
            set.sigs = vec![key.sign(&name(signer), &set.records, from, to)];
        });
    };
    sign(-30 * DAY, -3 * DAY);
    lab.check(WWW, A, Want::ServFail);

    // The failure is remembered, so asking again is no way to flood the servers.
    let before = lab.net.total();
    let start = Instant::now();
    let mut asked = 0;
    while start.elapsed() < Duration::from_secs(3) {
        lab.check(WWW, A, Want::ServFail);
        asked += 1;
    }
    let more = lab.net.total() - before;
    assert!(asked > 20 && more <= 20, "{more} queries for {asked}");

    sign(-DAY, 30 * DAY);
    let repaired = Instant::now();
    lab.check_within(LIMIT, WWW, A, Want::Secure(&["192.0.2.20"]));
    eprintln!(
        "{owner} {kind}: {more} queries for {asked} questions, back after {:?}",
        repaired.elapsed()
    );
}
