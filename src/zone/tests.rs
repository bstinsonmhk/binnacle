use std::path::Path;

use hickory_proto::rr::rdata::A;
use proptest::prelude::*;

use super::*;

const SEED: &str = r#"
version: 1
zones:
  - name: home.arpa
    lockdown: true
    records:
      - {name: Nas.home.arpa, type: A, value: 192.168.1.10}
      - {name: nas.home.arpa, type: AAAA, value: ["fd00::10", "2001:db8::10"], ttl: 30}
      - {name: media.home.arpa, type: A, value: 192.168.1.10}
      - {name: hidden.home.arpa, type: A, value: [192.168.1.10, 192.168.1.1], ptr: false}
      - {name: public.home.arpa, type: A, value: 198.51.100.1}
      - {name: files.home.arpa, type: CNAME, value: nas.home.arpa}
      - {name: away.home.arpa, type: CNAME, value: www.example.net}
      - {name: gone.home.arpa, type: CNAME, value: nothing.home.arpa}
      - {name: "*.apps.home.arpa", type: A, value: 192.168.1.20}
      - {name: x.db.apps.home.arpa, type: A, value: 192.168.1.21}
      - {name: a.deep.home.arpa, type: TXT, value: hello}
      - {name: _smb._tcp.home.arpa, type: SRV, value: {target: nas.home.arpa, port: 445}}
  - name: example.com
    ttl: 90
    records:
      - {name: www.example.com, type: A, value: 192.168.1.30}
      - {name: "*.example.com", type: A, value: 192.168.1.31}
      - {name: x.sub.example.com, type: A, value: 192.168.1.32}
      - {name: example.com, type: TXT, value: local}
  - name: whole.example
    whole_names: true
    records:
      - {name: www.whole.example, type: A, value: 192.168.1.40}
      - {name: a.b.whole.example, type: A, value: 192.168.1.41}
      - {name: whole.example, type: A, value: 192.168.1.42}
  - name: in.whole.example
    lockdown: true
  - name: 1.168.192.in-addr.arpa
    records:
      - {name: 1.1.168.192.in-addr.arpa, type: PTR, value: router.home.arpa}
reverse:
  - {network: "2001:db8::/32"}
"#;

fn zones() -> Zones {
    Zones::new(&Seed::parse(SEED.as_bytes(), Path::new("x")).unwrap())
}

fn ask(name: &str, record_type: RecordType) -> Answer {
    zones().answer(&Question {
        name: name.parse().unwrap(),
        record_type,
        class: DNSClass::IN,
    })
}

/// The answer in one line: the code, the records, and the zone of the SOA record.
fn summary(answer: Answer) -> String {
    let (label, reply) = match answer {
        Answer::Pass => return "pass".to_owned(),
        Answer::Partly(part) => {
            let soa = part.exists.map(|soa| soa.name.to_string());
            let names = part.aliases.iter().map(|it| it.name.to_string());
            let names: Vec<_> = names.collect();
            return format!("{names:?} then {}, exists in {soa:?}", part.target);
        }
        Answer::Reply(reply) => (reply.response_code.to_str(), reply),
    };
    assert!(reply.authoritative);
    assert_eq!(reply.dnssec, DnssecStatus::Unchecked);
    let answers = reply.answers.iter();
    let answers = answers.map(|it| format!(" {} {} {}", it.name, it.ttl, it.data));
    let soa = reply.authorities.iter().map(|it| {
        assert_eq!(it.record_type(), RecordType::SOA);
        format!(" SOA {} {}", it.name, it.ttl)
    });
    label.to_owned() + &answers.chain(soa).collect::<String>()
}

fn check(cases: &[(&str, RecordType, &str)]) {
    for (name, record_type, expected) in cases {
        let found = summary(ask(name, *record_type));
        assert_eq!(found, *expected, "{name} {record_type}");
    }
}

use RecordType as T;

#[test]
fn records_are_found_and_keep_their_case() {
    check(&[
        (
            "nas.home.arpa.",
            T::A,
            "No Error Nas.home.arpa. 60 192.168.1.10",
        ),
        (
            "NAS.Home.ARPA.",
            T::A,
            "No Error Nas.home.arpa. 60 192.168.1.10",
        ),
        (
            "nas.home.arpa.",
            T::AAAA,
            "No Error nas.home.arpa. 30 2001:db8::10 nas.home.arpa. 30 fd00::10",
        ),
        (
            "a.deep.home.arpa.",
            T::TXT,
            "No Error a.deep.home.arpa. 60 hello",
        ),
        (
            "_smb._tcp.home.arpa.",
            T::SRV,
            "No Error _smb._tcp.home.arpa. 60 0 0 445 nas.home.arpa.",
        ),
    ]);
}

#[test]
fn lockdown_tells_missing_names_from_missing_types() {
    check(&[
        ("nas.home.arpa.", T::MX, "No Error SOA home.arpa. 60"),
        ("home.arpa.", T::A, "No Error SOA home.arpa. 60"),
        // It has no records, but a name below it does.
        ("deep.home.arpa.", T::A, "No Error SOA home.arpa. 60"),
        (
            "nothing.home.arpa.",
            T::A,
            "Non-Existent Domain SOA home.arpa. 60",
        ),
        (
            "b.deep.home.arpa.",
            T::A,
            "Non-Existent Domain SOA home.arpa. 60",
        ),
        (
            "nothing.home.arpa.",
            T::DNSKEY,
            "Non-Existent Domain SOA home.arpa. 60",
        ),
        ("nas.home.arpa.", T::DS, "No Error SOA home.arpa. 60"),
        ("home.arpa.", T::DNSKEY, "No Error SOA home.arpa. 60"),
        ("nothome.arpa.", T::A, "pass"),
        ("arpa.", T::A, "pass"),
        (".", T::NS, "pass"),
    ]);
    let Answer::Reply(reply) = ask("home.arpa.", T::SOA) else {
        panic!("a reply")
    };
    let [soa] = &reply.answers[..] else {
        panic!("one record")
    };
    let RData::SOA(soa) = &soa.data else {
        panic!("SOA")
    };
    assert_eq!(soa.mname.to_string(), "home.arpa.");
    assert_eq!(soa.rname.to_string(), "hostmaster.home.arpa.");
    assert_eq!(soa.minimum, 60);
}

#[test]
fn the_parent_is_asked_for_the_keys_of_a_zone() {
    check(&[
        ("home.arpa.", T::DS, "pass"),
        ("example.com.", T::DS, "pass"),
        // The zone above is in this file, but not in lockdown.
        ("in.whole.example.", T::DS, "pass"),
        ("www.example.com.", T::DS, "pass"),
        ("example.com.", T::DNSKEY, "pass"),
        ("www.whole.example.", T::DS, "pass"),
        // Below a private network, everything is known here.
        (
            "1.168.192.in-addr.arpa.",
            T::DS,
            "No Error SOA 168.192.in-addr.arpa. 60",
        ),
        ("168.192.in-addr.arpa.", T::DS, "pass"),
    ]);
}

#[test]
fn without_lockdown_only_the_types_in_the_file_are_local() {
    let exists = "[] then www.example.com., exists in Some(\"example.com.\")";
    check(&[
        (
            "www.example.com.",
            T::A,
            "No Error www.example.com. 90 192.168.1.30",
        ),
        ("www.example.com.", T::AAAA, exists),
        ("www.example.com.", T::MX, exists),
        (
            "example.com.",
            T::SOA,
            "[] then example.com., exists in Some(\"example.com.\")",
        ),
        (
            "sub.example.com.",
            T::A,
            "[] then sub.example.com., exists in Some(\"example.com.\")",
        ),
        // The wildcard stops at a name that exists.
        ("y.sub.example.com.", T::A, "pass"),
    ]);
}

#[test]
fn whole_names_are_local_for_every_type() {
    check(&[
        (
            "www.whole.example.",
            T::AAAA,
            "No Error SOA whole.example. 60",
        ),
        ("whole.example.", T::MX, "No Error SOA whole.example. 60"),
        ("other.whole.example.", T::A, "pass"),
        // It has no records of its own.
        (
            "b.whole.example.",
            T::A,
            "[] then b.whole.example., exists in Some(\"whole.example.\")",
        ),
        (
            "x.in.whole.example.",
            T::A,
            "Non-Existent Domain SOA in.whole.example. 60",
        ),
    ]);
    assert!(summary(ask("whole.example.", T::SOA)).starts_with("No Error whole.example. 60 "));
}

#[test]
fn a_wildcard_stands_for_names_that_do_not_exist() {
    check(&[
        (
            "a.Apps.home.arpa.",
            T::A,
            "No Error a.apps.home.arpa. 60 192.168.1.20",
        ),
        (
            "a.b.apps.home.arpa.",
            T::A,
            "No Error a.b.apps.home.arpa. 60 192.168.1.20",
        ),
        ("a.apps.home.arpa.", T::AAAA, "No Error SOA home.arpa. 60"),
        // Not the name itself, nor one that exists.
        ("apps.home.arpa.", T::A, "No Error SOA home.arpa. 60"),
        ("db.apps.home.arpa.", T::A, "No Error SOA home.arpa. 60"),
        (
            "y.db.apps.home.arpa.",
            T::A,
            "Non-Existent Domain SOA home.arpa. 60",
        ),
        (
            "new.example.com.",
            T::A,
            "No Error new.example.com. 90 192.168.1.31",
        ),
        // Certificates need this one to be public.
        (
            "_acme-challenge.example.com.",
            T::TXT,
            "[] then _acme-challenge.example.com., exists in Some(\"example.com.\")",
        ),
    ]);
}

#[test]
fn aliases_are_followed() {
    check(&[
        (
            "files.home.arpa.",
            T::A,
            "No Error files.home.arpa. 60 nas.home.arpa. Nas.home.arpa. 60 192.168.1.10",
        ),
        (
            "files.home.arpa.",
            T::CNAME,
            "No Error files.home.arpa. 60 nas.home.arpa.",
        ),
        (
            "files.home.arpa.",
            T::MX,
            "No Error files.home.arpa. 60 nas.home.arpa. SOA home.arpa. 60",
        ),
        // The code is about the last name (RFC 6604).
        (
            "gone.home.arpa.",
            T::A,
            "Non-Existent Domain gone.home.arpa. 60 nothing.home.arpa. SOA home.arpa. 60",
        ),
        (
            "away.home.arpa.",
            T::A,
            "[\"away.home.arpa.\"] then www.example.net., exists in None",
        ),
    ]);
}

#[test]
fn addresses_in_private_networks_have_names() {
    check(&[
        (
            "10.1.168.192.in-addr.arpa.",
            T::PTR,
            "No Error 10.1.168.192.in-addr.arpa. 60 media.home.arpa. \
             10.1.168.192.in-addr.arpa. 60 Nas.home.arpa.",
        ),
        // Written by hand.
        (
            "1.1.168.192.in-addr.arpa.",
            T::PTR,
            "No Error 1.1.168.192.in-addr.arpa. 60 router.home.arpa.",
        ),
        (
            "20.1.168.192.in-addr.arpa.",
            T::PTR,
            "Non-Existent Domain SOA 1.168.192.in-addr.arpa. 60",
        ),
        (
            "9.9.9.10.in-addr.arpa.",
            T::PTR,
            "Non-Existent Domain SOA 10.in-addr.arpa. 60",
        ),
        ("1.100.51.198.in-addr.arpa.", T::PTR, "pass"),
    ]);
    for (address, name) in [("2001:db8::10", "nas"), ("fd00::10", "nas")] {
        let name_of = Name::from(address.parse::<IpAddr>().unwrap()).to_string();
        let found = summary(ask(&name_of, T::PTR));
        assert!(
            found.ends_with(&format!(" 30 {name}.home.arpa.")),
            "{found}"
        );
    }
}

/// The generated record alone, and then with one written by hand for the same address.
#[test]
fn a_handwritten_ptr_record_wins_over_a_generated_one() {
    let home = "version: 1\nzones:\n- name: home.arpa\n  records:\n  - {name: nas.home.arpa, \
                type: A, value: 192.168.1.1}\n";
    let by_hand = "- name: 1.168.192.in-addr.arpa\n  records:\n  - \
                   {name: 1.1.168.192.in-addr.arpa, type: PTR, value: router.home.arpa}\n";
    for (text, expected) in [
        (home.to_owned(), "nas.home.arpa."),
        (format!("{home}{by_hand}"), "router.home.arpa."),
    ] {
        let zones = Zones::new(&Seed::parse(text.as_bytes(), Path::new("x")).unwrap());
        let found = summary(zones.answer(&Question {
            name: "1.1.168.192.in-addr.arpa.".parse().unwrap(),
            record_type: T::PTR,
            class: DNSClass::IN,
        }));
        let expected = format!("No Error 1.1.168.192.in-addr.arpa. 60 {expected}");
        assert_eq!(found, expected);
    }
}

/// Answers with this seed, or without one.
fn answers(seed: Option<&str>, questions: &[(&str, RecordType, &str)]) {
    let zones = seed.map_or_else(Zones::without_seed, |text| {
        Zones::new(&Seed::parse(text.as_bytes(), Path::new("x")).unwrap())
    });
    for (name, record_type, expected) in questions {
        let found = summary(zones.answer(&Question {
            name: name.parse().unwrap(),
            record_type: *record_type,
            class: DNSClass::IN,
        }));
        assert_eq!(found, *expected, "{name} {record_type}");
    }
}

#[test]
fn reserved_names_are_answered_without_a_seed() {
    let none = |zone: &str| format!("Non-Existent Domain SOA {zone} 60");
    answers(
        None,
        &[
            ("localhost.", T::A, "No Error localhost. 60 127.0.0.1"),
            ("localhost.", T::AAAA, "No Error localhost. 60 ::1"),
            (
                "a.b.LocalHost.",
                T::A,
                "No Error a.b.localhost. 60 127.0.0.1",
            ),
            ("localhost.", T::MX, "No Error SOA localhost. 60"),
            (
                "1.0.0.127.in-addr.arpa.",
                T::PTR,
                "No Error 1.0.0.127.in-addr.arpa. 60 localhost.",
            ),
            ("nas.home.arpa.", T::A, &none("home.arpa.")),
            ("home.arpa.", T::A, "No Error SOA home.arpa. 60"),
            ("x.internal.", T::AAAA, &none("internal.")),
            ("printer.local.", T::A, &none("local.")),
            ("abc.onion.", T::A, &none("onion.")),
            (
                "2.1.168.192.in-addr.arpa.",
                T::PTR,
                &none("168.192.in-addr.arpa."),
            ),
            (
                "1.0.64.100.in-addr.arpa.",
                T::PTR,
                &none("64.100.in-addr.arpa."),
            ),
            // The zone above can say that it is not signed.
            ("home.arpa.", T::DS, "pass"),
            ("x.home.arpa.", T::DS, &none("home.arpa.")),
            ("nas.lan.", T::A, &none("lan.")),
            ("a.b.home.", T::AAAA, &none("home.")),
            ("x.corp.", T::A, &none("corp.")),
            ("x.intranet.", T::A, &none("intranet.")),
            ("x.private.", T::A, &none("private.")),
            ("x.localdomain.", T::A, &none("localdomain.")),
            ("x.test.", T::A, "pass"),
            ("x.invalid.", T::A, "pass"),
            ("x.example.", T::A, "pass"),
            ("www.example.com.", T::A, "pass"),
            ("arpa.", T::A, "pass"),
        ],
    );
}

/// Such a zone is in lockdown whatever it says, but what it lists counts.
#[test]
fn a_zone_in_the_seed_wins_over_a_reserved_one() {
    let seed = "version: 1\nzones:\n\
                - {name: home.arpa, whole_names: false, ttl: 9, records: [\
                  {name: nas.home.arpa, type: A, value: 10.0.0.1}]}\n\
                - {name: a.b.internal, records: [\
                  {name: x.a.b.internal, type: A, value: 10.0.0.2}]}\n\
                - {name: my.localhost, records: [\
                  {name: my.localhost, type: A, value: 10.0.0.3}]}\n\
                - {name: example.com, records: [\
                  {name: www.example.com, type: CNAME, value: x.local}]}\n";
    answers(
        Some(seed),
        &[
            ("nas.home.arpa.", T::A, "No Error nas.home.arpa. 9 10.0.0.1"),
            ("nas.home.arpa.", T::AAAA, "No Error SOA home.arpa. 9"),
            ("x.home.arpa.", T::A, "Non-Existent Domain SOA home.arpa. 9"),
            (
                "x.a.b.internal.",
                T::A,
                "No Error x.a.b.internal. 60 10.0.0.2",
            ),
            (
                "y.a.b.internal.",
                T::A,
                "Non-Existent Domain SOA a.b.internal. 60",
            ),
            // It exists, because something below it does (RFC 8020).
            ("b.internal.", T::A, "No Error SOA internal. 60"),
            ("c.internal.", T::A, "Non-Existent Domain SOA internal. 60"),
            ("my.localhost.", T::A, "No Error my.localhost. 60 10.0.0.3"),
            ("my.localhost.", T::AAAA, "No Error SOA my.localhost. 60"),
            (
                "your.localhost.",
                T::AAAA,
                "No Error your.localhost. 60 ::1",
            ),
            (
                "www.example.com.",
                T::A,
                "Non-Existent Domain www.example.com. 60 x.local. SOA local. 60",
            ),
        ],
    );
}

#[test]
fn an_empty_configuration_passes_everything() {
    let question = |name: &str| Question {
        name: name.parse().unwrap(),
        record_type: T::PTR,
        class: DNSClass::IN,
    };
    let zones = Zones::default();
    let private = question("1.0.0.10.in-addr.arpa.");
    assert!(matches!(zones.answer(&private), Answer::Pass));
}

/// What public DNS says, joined with the local part.
mod joined {
    use super::*;

    fn part(name: &str, record_type: RecordType) -> Part {
        match ask(name, record_type) {
            Answer::Partly(part) => *part,
            other => panic!("expected a part, got {other:?}"),
        }
    }

    fn public(code: ResponseCode, dnssec: DnssecStatus) -> Reply {
        let mut reply = Reply {
            dnssec,
            ..Reply::empty(code)
        };
        if code == ResponseCode::NoError {
            let data = RData::A(A::new(192, 0, 2, 1));
            let name = "www.example.net.".parse().unwrap();
            reply.answers.push(Record::from_rdata(name, 5, data));
        }
        reply
    }

    #[test]
    fn an_alias_comes_first_and_is_never_validated() {
        let away = || part("away.home.arpa.", T::A);
        let reply = away().complete(public(ResponseCode::NoError, DnssecStatus::Secure));
        let names: Vec<_> = reply.answers.iter().map(|it| it.name.to_string()).collect();
        assert_eq!(names, ["away.home.arpa.", "www.example.net."]);
        assert_eq!(reply.dnssec, DnssecStatus::Unchecked);
        assert!(reply.authoritative);

        let reply = away().complete(public(ResponseCode::NXDomain, DnssecStatus::Secure));
        assert_eq!(reply.response_code, ResponseCode::NXDomain);
        assert_eq!(
            (reply.answers.len(), reply.dnssec),
            (1, DnssecStatus::Unchecked)
        );
        let reply = away().complete(public(ResponseCode::NoError, DnssecStatus::Bogus));
        assert_eq!(reply.dnssec, DnssecStatus::Bogus);
        let reply = away().complete(public(ResponseCode::ServFail, DnssecStatus::Unchecked));
        assert!(reply.answers.is_empty() && !reply.authoritative);
        assert_eq!(away().without_public().unwrap().answers.len(), 1);
    }

    #[test]
    fn a_name_that_exists_here_exists() {
        let www = || part("www.example.com.", T::AAAA);
        let reply = www().complete(public(ResponseCode::NXDomain, DnssecStatus::Secure));
        assert_eq!(reply.response_code, ResponseCode::NoError);
        assert_eq!(reply.dnssec, DnssecStatus::Unchecked);
        assert!(reply.authoritative && reply.answers.is_empty());
        assert_eq!(reply.authorities[0].name.to_string(), "example.com.");

        // Public data is passed on as it is.
        let reply = www().complete(public(ResponseCode::NoError, DnssecStatus::Secure));
        assert!(!reply.authoritative && reply.authorities.is_empty());
        assert_eq!(reply.dnssec, DnssecStatus::Secure);
        let reply = www().complete(public(ResponseCode::NXDomain, DnssecStatus::Bogus));
        assert_eq!(reply.dnssec, DnssecStatus::Bogus);
        assert!(www().without_public().is_none());
    }
}

proptest! {
    /// Compared with a search that is slow and obviously right.
    #[test]
    fn names_are_matched_as_in_a_plain_list(
        listed in prop::collection::btree_set("([ab]\\.){1,3}", 0..6),
        wildcards in prop::collection::btree_set("([ab]\\.){0,2}", 0..3),
        asked in "([abAB]\\.){1,4}",
    ) {
        let address = |last: usize| format!("10.0.0.{last}");
        let names: Vec<_> = listed
            .iter()
            .cloned()
            .chain(wildcards.iter().map(|name| format!("*.{name}")))
            .collect();
        let records: String = (1..)
            .zip(&names)
            .map(|(last, name)| {
                let value = address(last);
                format!("  - {{name: '{name}lan', type: A, value: {value}}}\n")
            })
            .collect();
        let records = if records.is_empty() { " []\n".to_owned() } else { format!("\n{records}") };
        let text = format!("version: 1\nzones:\n- name: lan\n  lockdown: true\n  records:{records}");
        let zones = Zones::new(&Seed::parse(text.as_bytes(), Path::new("x")).unwrap());
        let found = zones.answer(&Question {
            name: format!("{asked}lan.").parse().unwrap(),
            record_type: T::A,
            class: DNSClass::IN,
        });
        let Answer::Reply(found) = found else {
            return Err(TestCaseError::fail("lockdown answers everything"));
        };

        let asked = asked.to_lowercase();
        let exists = |name: &str| {
            name.is_empty()
                || names.iter().any(|it| it == name || it.ends_with(&format!(".{name}")))
        };
        let expected = if exists(&asked) {
            names.iter().position(|it| *it == asked).ok_or(ResponseCode::NoError)
        } else {
            let mut parent = asked.as_str();
            while !exists(parent) {
                parent = parent.split_once('.').map_or("", |(_, rest)| rest);
            }
            let wildcard = format!("*.{parent}");
            names.iter().position(|it| *it == wildcard).ok_or(ResponseCode::NXDomain)
        };
        match expected {
            Ok(index) => {
                let data = found.answers.iter().map(|it| it.data.to_string());
                prop_assert_eq!(data.collect::<Vec<_>>(), [address(index + 1)]);
            }
            Err(code) => {
                prop_assert_eq!(found.response_code, code);
                prop_assert!(found.answers.is_empty() && found.authorities.len() == 1);
            }
        }
    }
}
