//! Which names are blocked, and what clients get for them.

use std::{thread::sleep, time::Duration};

use hickory_proto::rr::RecordType;

use crate::{
    common::{self, Server},
    fake::{
        Files,
        lists::{ListServer, Page, domains, hosts},
    },
    filtering::{
        DEFAULT, Shape, check_blocked, check_not_blocked, check_resolves, eventually, is_blocked,
        judge, start, wait_blocked,
    },
    interface::{Match, Settings, metric, outcome, read_log, read_metric},
};

const A: RecordType = RecordType::A;
const AAAA: RecordType = RecordType::AAAA;

/// On every list, to see when it is in use.
const CANARY: &str = "canary.invalid.";

/// Names in the fake world that resolve, for lists that hold them.
const WWW: (&str, &str) = ("www.plain.test.", "192.0.2.6");
const OTHER: (&str, &str) = ("www.plain.lab.", "192.0.2.8");

/// The milestone's own words: "a listed domain is blocked, an allowlisted one is
/// not, and both appear in the log".
#[test]
fn b01_done_condition() {
    let files = Files::new();
    let state = files.directory("state");
    let page = hosts(&["canary.invalid", "www.plain.lab", "www.plain.test"]);
    let web = ListServer::with("/ads.txt", page);
    let settings = Settings::new()
        .list(&web.url("/ads.txt"))
        .allow("www.plain.test")
        .state(&state);
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    check_blocked(&lab.server, OTHER.0, A);
    check_resolves(&lab.server, WWW.0, WWW.1);
    eventually("both are in the log", || {
        let rows = read_log(&state)?;
        let find = |name| {
            let row = rows.iter().find(|row| row.name == name);
            row.ok_or(format!("no {name} in {rows:#?}"))
        };
        let blocked = find("www.plain.lab")?;
        let allowed = find("www.plain.test")?;
        if blocked.outcome != outcome::BLOCKED || allowed.outcome != outcome::ALLOWED {
            return Err(format!("wrong outcomes: {blocked:?} {allowed:?}"));
        }
        Ok(())
    });
}

/// Every type but DS and DNSKEY, over both transports, with and without EDNS.
#[track_caller]
fn check_shape(server: &Server, shape: Shape) {
    use RecordType::{CNAME, HTTPS, MX, NS, PTR, SOA, SRV, SVCB, TXT};
    for kind in [A, AAAA, TXT, HTTPS, SVCB, MX, NS, SOA, SRV, PTR, CNAME] {
        for request in [
            common::question(WWW.0, kind),
            common::dnssec_question(WWW.0, kind),
        ] {
            for reply in [server.send_udp(&request), server.send_tcp(&request)] {
                judge(&request, &reply, shape)
                    .unwrap_or_else(|error| panic!("{kind} with {shape:?}: {error}"));
            }
        }
    }
}

#[test]
fn b02_the_exact_answer() {
    let web = ListServer::with("/ads", hosts(&["canary.invalid", "www.plain.test"]));
    let Some(lab) = start(Settings::new().list(&web.url("/ads")).launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    check_shape(&lab.server, DEFAULT);
}

#[test]
fn b03_nxdomain_instead() {
    let web = ListServer::with("/ads", hosts(&["canary.invalid", "www.plain.test"]));
    let settings = Settings::new().list(&web.url("/ads")).block_with_nxdomain();
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    let shape = Shape {
        nxdomain: true,
        ..DEFAULT
    };
    check_shape(&lab.server, shape);
    check_resolves(&lab.server, OTHER.0, OTHER.1);
}

#[test]
fn b04_another_ttl() {
    let web = ListServer::with("/ads", hosts(&["canary.invalid", "www.plain.test"]));
    let settings = Settings::new().list(&web.url("/ads")).block_ttl(30);
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    check_shape(&lab.server, Shape { ttl: 30, ..DEFAULT });
}

/// Decision 20. `ent.plain.test.` has names below it; `went.plain.test.` ends in
/// the same letters but is another name.
#[test]
fn b05_exact_or_subdomains_by_format() {
    let names = ["canary.invalid", "ent.plain.test"];
    let web = ListServer::with("/hosts", hosts(&names));
    web.publish("/domains", domains(&names));
    let (by_host, by_domain) = (web.url("/hosts"), web.url("/domains"));
    for (settings, below) in [
        (Settings::new().list(&by_host), false),
        (Settings::new().list(&by_domain), true),
        (
            Settings::new().list_matching(&by_host, Match::Subdomains),
            true,
        ),
        (
            Settings::new().list_matching(&by_domain, Match::Exact),
            false,
        ),
    ] {
        eprintln!("with {settings:?}");
        let Some(lab) = start(settings.launch()) else {
            return;
        };
        wait_blocked(&lab.server, CANARY);
        check_blocked(&lab.server, "ent.plain.test.", A);
        if below {
            check_blocked(&lab.server, "b.ent.plain.test.", A);
            check_blocked(&lab.server, "a.b.ent.plain.test.", AAAA);
        } else {
            check_not_blocked(&lab.server, "b.ent.plain.test.");
            check_resolves(&lab.server, "a.b.ent.plain.test.", "192.0.2.7");
        }
        for name in ["plain.test.", "went.plain.test.", "ent.plain.lab.", "test."] {
            check_not_blocked(&lab.server, name);
        }
        check_resolves(&lab.server, WWW.0, WWW.1);
    }
}

/// Two lists with different rules do not affect each other.
#[test]
fn b05_each_list_keeps_its_own_rule() {
    let web = ListServer::with("/hosts", hosts(&["canary.invalid", "plain.test"]));
    web.publish("/domains", domains(&["canary2.invalid", "plain.lab"]));
    let settings = Settings::new()
        .list(&web.url("/hosts"))
        .list(&web.url("/domains"));
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    wait_blocked(&lab.server, "canary2.invalid.");
    check_blocked(&lab.server, "plain.test.", A);
    check_resolves(&lab.server, WWW.0, WWW.1);
    check_blocked(&lab.server, "plain.lab.", A);
    check_blocked(&lab.server, OTHER.0, A);
}

/// Decision 24, against a list that blocks all of `plain.test.` and another that
/// names the same hosts.
#[test]
fn b06_an_allow_always_wins() {
    let web = ListServer::with("/domains", domains(&["canary.invalid", "plain.test"]));
    web.publish(
        "/hosts",
        hosts(&["canary2.invalid", "www.plain.test", "a.b.ent.plain.test"]),
    );
    let lists = Settings::new()
        .list(&web.url("/domains"))
        .list(&web.url("/hosts"));
    let deep = ("a.b.ent.plain.test.", "192.0.2.7");
    for (rule, www, deeper) in [
        ("www.plain.test", true, false),
        ("WWW.Plain.TEST.", true, false),
        // Exact: neither the names below nor those above.
        ("plain.test", false, false),
        ("b.ent.plain.test", false, false),
        ("*.ent.plain.test", false, true),
        // The name itself too.
        ("*.www.plain.test", true, false),
        ("*.a.b.ent.plain.test", false, true),
    ] {
        eprintln!("allowing {rule}");
        let Some(lab) = start(lists.clone().allow(rule).launch()) else {
            return;
        };
        wait_blocked(&lab.server, CANARY);
        wait_blocked(&lab.server, "canary2.invalid.");
        for ((name, address), allowed) in [(WWW, www), (deep, deeper)] {
            if allowed {
                check_resolves(&lab.server, name, address);
            } else {
                check_blocked(&lab.server, name, A);
            }
        }
        check_blocked(&lab.server, "other.plain.test.", A);
    }
}

/// `*.plain.test` allows no name that only ends in the same letters.
#[test]
fn b06_a_wildcard_stops_at_a_label() {
    let page = hosts(&["canary.invalid", "notplain.test", "www.plain.test"]);
    let web = ListServer::with("/hosts", page);
    let settings = Settings::new()
        .list(&web.url("/hosts"))
        .allow("*.Plain.Test.");
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    check_blocked(&lab.server, "notplain.test.", A);
    check_resolves(&lab.server, WWW.0, WWW.1);
}

/// In the list, and in the question: clients that randomise the letter case need
/// it back as they sent it.
#[test]
fn b07_letter_case_and_final_dots() {
    let page = hosts(&["canary.invalid", "WWW.Plain.TEST", "www.nsec.test."]);
    let web = ListServer::with("/hosts", page);
    web.publish("/domains", domains(&["canary2.invalid", "PLAIN.lab."]));
    let settings = Settings::new()
        .list(&web.url("/hosts"))
        .list(&web.url("/domains"));
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    wait_blocked(&lab.server, "canary2.invalid.");
    for name in [
        "www.plain.test.",
        "WWW.PLAIN.TEST.",
        "wWw.pLaIn.TeSt.",
        "Www.nSec.tEst.",
        "wwW.PlaiN.laB.",
    ] {
        for kind in [A, AAAA] {
            let request = common::dnssec_question(name, kind);
            let reply = lab.server.send_udp(&request);
            judge(&request, &reply, DEFAULT).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(reply.queries[0].name().to_ascii(), name);
            // The letter case of the records is free, as for resolved names.
            assert_eq!(reply.answers[0].name, reply.queries[0].name().clone());
        }
    }
}

/// Ruling 6. No fake server hears of a blocked name, and the cache is neither
/// asked nor filled.
#[test]
fn b08_blocked_names_go_no_further() {
    let names = ["canary.invalid", "www.plain.test", "www.nsec.test"];
    let web = ListServer::with("/ads", hosts(&names));
    let Some(lab) = start(Settings::new().list(&web.url("/ads")).launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    let numbers = || {
        [
            "binnacle_cache_lookups_total",
            "binnacle_cache_entries",
            "binnacle_upstream_duration_seconds_count",
            "binnacle_upstream_queries_total",
        ]
        .map(|name| read_metric(&lab.server, name, "").unwrap_or(0.0))
    };
    let before = (lab.net.total(), numbers());
    for name in ["www.plain.test.", "www.nsec.test.", "WWW.nsec.TEST."] {
        for kind in [A, AAAA, RecordType::TXT, RecordType::HTTPS] {
            for _ in 0..3 {
                check_blocked(&lab.server, name, kind);
            }
        }
        // Refused before the lists are asked, but it must not leak either.
        lab.server.query(name, RecordType::ANY);
    }
    let after = (lab.net.total(), numbers());
    assert_eq!(after, before, "{}", lab.net.log());
    // The control: the numbers do move for another name.
    check_resolves(&lab.server, OTHER.0, OTHER.1);
    assert!(lab.net.total() > before.0);
    assert!(numbers()[0] > before.1[0]);
}

/// Ruling 13. A client that validates for itself cannot get around the lists,
/// and an invented answer in a signed zone claims nothing.
#[test]
fn b09_dnssec_flags_change_nothing() {
    let web = ListServer::with("/ads", hosts(&["canary.invalid", "www.nsec.test"]));
    let Some(lab) = start(Settings::new().list(&web.url("/ads")).launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    for kind in [A, AAAA, RecordType::TXT] {
        for (cd, ad) in [(true, false), (false, true), (true, true)] {
            let mut request = common::dnssec_question("www.nsec.test.", kind);
            request.metadata.checking_disabled = cd;
            request.metadata.authentic_data = ad;
            let reply = lab.server.send_udp(&request);
            judge(&request, &reply, DEFAULT)
                .unwrap_or_else(|error| panic!("cd={cd} ad={ad} {kind}: {error}"));
        }
    }
}

/// Decision 43: a client that validates for itself needs the keys of a zone even if
/// a list has its name. They are answered, counted and logged as if it had not.
#[test]
fn b16_keys_of_blocked_names_are_answered() {
    let zone = ["canary.invalid", "nsec.test"];
    for (page, below) in [(hosts(&zone), false), (domains(&zone), true)] {
        let files = Files::new();
        let state = files.directory("state");
        let web = ListServer::with("/ads", page);
        let settings = Settings::new().list(&web.url("/ads")).state(&state);
        let Some(lab) = start(settings.launch()) else {
            return;
        };
        let server = &lab.server;
        wait_blocked(server, CANARY);
        let blocked = || read_metric(server, metric::BLOCKED, "").unwrap();
        let before = blocked();
        for (name, kind, exists) in [
            ("nsec.test.", RecordType::DNSKEY, true),
            ("nsec.test.", RecordType::DS, true),
            // Proof that there is none.
            ("www.nsec.test.", RecordType::DS, false),
        ] {
            let reply = server.send_udp(&common::dnssec_question(name, kind));
            assert!(!is_blocked(&reply), "{name} {kind}:\n{reply}");
            assert!(reply.metadata.authentic_data, "{name} {kind}:\n{reply}");
            let found = reply.answers.iter().any(|r| r.record_type() == kind);
            assert_eq!(found, exists, "{name} {kind}:\n{reply}");
        }
        assert_eq!(blocked().to_bits(), before.to_bits());
        check_blocked(server, "nsec.test.", A);
        if below {
            check_blocked(server, "www.nsec.test.", A);
        } else {
            check_resolves(server, "www.nsec.test.", "192.0.2.1");
        }
        eventually("the log has the keys and the blocked query", || {
            let rows = read_log(&state)?;
            for (kind, blocked) in [("dnskey", false), ("ds", false), ("a", true)] {
                let row = rows
                    .iter()
                    .find(|row| row.name == "nsec.test" && row.kind == kind)
                    .ok_or(format!("no {kind} in {rows:#?}"))?;
                let is_blocked = row.outcome == outcome::BLOCKED;
                if (is_blocked, row.list.is_some()) != (blocked, blocked) {
                    return Err(format!("{row:?}"));
                }
            }
            Ok(())
        });
    }
}

/// Decided: only the name in the question counts, not where its alias leads.
#[test]
fn b10_alias_targets_are_not_checked() {
    let web = ListServer::with("/ads", hosts(&["canary.invalid", "www.plain.test"]));
    let Some(lab) = start(Settings::new().list(&web.url("/ads")).launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    check_resolves(&lab.server, "alias.plain.test.", WWW.1);
    check_blocked(&lab.server, WWW.0, A);
}

/// Decision 21.
#[test]
fn b11_settings_from_the_environment() {
    let web = ListServer::with("/hosts", hosts(&["canary.invalid", "www.plain.test"]));
    web.publish("/domains", domains(&["canary2.invalid", "plain.lab"]));
    let settings = Settings::new()
        .lists_from_env(&[web.url("/hosts"), web.url("/domains")])
        .allows_from_env(&["www.plain.test", "*.www.plain.lab"]);
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    wait_blocked(&lab.server, "canary2.invalid.");
    check_resolves(&lab.server, WWW.0, WWW.1);
    check_resolves(&lab.server, OTHER.0, OTHER.1);
    check_blocked(&lab.server, "other.plain.lab.", A);
}

/// What real lists look like. Each line of a hosts file blocks its names, and
/// nothing that only looks like a name does.
#[test]
fn b12_hosts_files_as_people_write_them() {
    let text = "\u{feff}# Title: a list \u{2014} with a dash\r\n\
        \r\n\
        127.0.0.1 localhost\r\n\
        127.0.0.1 localhost.localdomain\r\n\
        255.255.255.255 broadcasthost\r\n\
        ::1 ip6-localhost ip6-loopback\r\n\
        fe80::1%lo0 localhost\r\n\
        0.0.0.0 0.0.0.0\r\n\
        0.0.0.0 canary.invalid\r\n\
        127.0.0.1\tone.plain.test\r\n\
        \x20 0.0.0.0 \t two.plain.test  # a comment\r\n\
        :: three.plain.test\r\n\
        ::1 four.plain.test\r\n\
        0.0.0.0 five.plain.test six.plain.test\r\n\
        0.0.0.0 _under_score.plain.test\r\n\
        0.0.0.0 xn--bcher-kva.plain.test\r\n\
        #0.0.0.0 commented.plain.test\r\n\
        0.0.0.0 last.plain.test";
    let web = ListServer::with("/hosts", Page::text(text));
    let Some(lab) = start(Settings::new().list(&web.url("/hosts")).launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    for name in [
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "_under_score",
        "xn--bcher-kva",
        "last",
    ] {
        check_blocked(&lab.server, &format!("{name}.plain.test."), A);
    }
    for name in ["commented.plain.test.", "a.plain.test.", "localhost."] {
        check_not_blocked(&lab.server, name);
    }
}

/// A root dot or an address in a list of domains must not block everything.
#[test]
fn b13_domain_lists_as_people_write_them() {
    let text = "! Title: a comment of another kind\n\
        # and the usual one\n\
        \n\
        canary.invalid\n\
        .\n\
        ..\n\
        0.0.0.0\n\
        *\n\
        one.plain.test   # a comment\n\
        \ttwo.plain.test\t\r\n\
        <html>\n\
        last.plain.test";
    let web = ListServer::with("/domains", Page::text(text));
    let Some(lab) = start(Settings::new().list(&web.url("/domains")).launch()) else {
        return;
    };
    wait_blocked(&lab.server, CANARY);
    for name in ["one", "two", "last", "below.one"] {
        check_blocked(&lab.server, &format!("{name}.plain.test."), A);
    }
    check_resolves(&lab.server, WWW.0, WWW.1);
    check_resolves(&lab.server, "www.nsec.test.", "192.0.2.1");
    check_not_blocked(&lab.server, "missing.lab.");
}

/// Ruling 5: without the two flags for tests, a list on plain HTTP or on a
/// private address is not even connected to, however the address is written and
/// also if a name leads there. Whether that is a refusal to start or a loud
/// warning is not agreed, so both pass.
#[test]
fn b14_only_https_and_public_addresses_by_default() {
    let web = ListServer::with("/ads", hosts(&["canary.invalid", "www.plain.test"]));
    let port = web.address.port();
    if common::not_for_unbound("it has no such feature") {
        return;
    }
    let Some(lab) = crate::fake::lab_with(Settings::strict().launch(), |plan| {
        plan.records("plain.test.").add("web A 127.0.0.1\n");
    }) else {
        return;
    };
    let mut cases = vec![(Settings::strict().allow_private(), web.url("/ads"))];
    for host in [
        "127.0.0.1",
        "localhost",
        "web.plain.test",
        "0.0.0.0",
        "[::ffff:127.0.0.1]",
        "2130706433",
        "0x7f000001",
        "127.1",
    ] {
        for scheme in ["http", "https"] {
            let url = format!("{scheme}://{host}:{port}/ads");
            cases.push((Settings::strict().allow_http(), url));
        }
    }
    for (settings, url) in cases {
        match lab.try_another(settings.list(&url).launch()) {
            Err((status, log)) => {
                let log = log.join("\n");
                // Not for an unknown flag, which would prove nothing.
                assert!(!log.contains("unknown argument"), "{status}: {log}");
                assert!(!log.contains("panicked"), "{status}: {log}");
            }
            Ok(server) => {
                sleep(Duration::from_millis(500));
                check_resolves(&server, WWW.0, WWW.1);
            }
        }
        assert_eq!(web.connections(), 0, "connected for {url}");
    }
}

/// Blocked queries are counted like all others, and their lists are described.
#[test]
fn b15_metrics() {
    let web = ListServer::with("/ads", hosts(&["canary.invalid", "www.plain.test"]));
    let Some(lab) = start(Settings::new().list(&web.url("/ads")).launch()) else {
        return;
    };
    let server = &lab.server;
    wait_blocked(server, CANARY);
    let count = |with: &str| {
        let count = read_metric(server, metric::QUERIES, with).unwrap_or(0.0);
        #[allow(clippy::cast_possible_truncation)]
        let count = count as i64;
        count
    };
    let blocked = r#"type="AAAA",rcode="NOERROR",outcome="blocked""#;
    let (all, before) = (count(""), count(blocked));
    for _ in 0..3 {
        check_blocked(server, WWW.0, AAAA);
    }
    assert_eq!((count("") - all, count(blocked) - before), (3, 3));

    let by_list =
        read_metric(server, metric::BLOCKED, &web.label("/ads")).expect("no metric for the list");
    assert!((3.0..10.0).contains(&by_list), "{by_list}");
    // The list has two names. Others in it, like localhost, may count or not.
    let entries =
        read_metric(server, metric::ENTRIES, &web.label("/ads")).expect("no entries metric");
    assert!((2.0..=3.0).contains(&entries), "{entries}");
    let age = read_metric(server, metric::AGE, &web.label("/ads")).expect("no age metric");
    assert!((0.0..60.0).contains(&age), "{age}");
    let fetches =
        read_metric(server, metric::FETCHES, &web.label("/ads")).expect("no fetch metric");
    assert!(fetches >= 1.0, "{fetches}");
    // Private, and one series per name would be a way to exhaust memory.
    assert!(!server.metrics().contains("plain.test"));
}
