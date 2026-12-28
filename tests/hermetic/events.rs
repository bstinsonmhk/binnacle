//! JSON events on standard output.

use std::net::{IpAddr, Ipv4Addr};

use hickory_proto::rr::RecordType;

use crate::{
    common::Stdout,
    fake::lists::{ListServer, hosts},
    filtering::{
        ask_from, burst, check_blocked, check_resolves, eventually, raw_question, start,
        wait_blocked,
    },
    interface::{Row, Settings, event, metric, outcome, read_metric},
};

const A: RecordType = RecordType::A;

/// Ruling 9, and the rule of milestone 1: nothing says who asks for what unless
/// somebody wants that.
#[test]
fn j01_off_by_default() {
    let web = ListServer::with("/ads", hosts(&["canary.invalid", "www.plain.lab"]));
    let settings = Settings::new()
        .list(&web.url("/ads"))
        .allow("www.plain.test")
        .env("RUST_LOG", "info");
    let Some(mut lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, "canary.invalid.");
    check_blocked(&lab.server, "www.plain.lab.", A);
    check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
    assert!(lab.server.stop().success());
    assert_eq!(lab.server.stdout(), Vec::<String>::new());
    let log = lab.server.log().join("\n");
    for name in ["plain.lab", "plain.test", "canary"] {
        assert!(!log.contains(name), "{name} is in the log:\n{log}");
    }
}

/// One line per query, each a complete JSON object, also for names that try to
/// break out of it. No state directory is needed.
#[test]
fn j02_one_line_per_query() {
    let web = ListServer::with("/ads", hosts(&["canary.invalid", "www.plain.lab"]));
    let settings = Settings::new()
        .list(&web.url("/ads"))
        .allow("www.plain.test")
        .events();
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    wait_blocked(server, "canary.invalid.");
    check_blocked(server, "www.plain.lab.", RecordType::AAAA);
    check_resolves(server, "www.plain.test.", "192.0.2.6");
    server.query_tcp("www.nsec.test.", A);
    server.query("www.nsec.test.", A);
    let hostile: [&[u8]; 3] = [b"line\nbreak", b"\"}\n{\"", b"\xff\0"];
    for label in hostile {
        server.send_udp(&raw_question(&[label, b"nsec", b"test"], A));
    }

    let events = eventually("an event for every query", || {
        let lines = server.stdout();
        #[allow(clippy::cast_precision_loss)]
        let count = lines.len() as f64;
        let queries = read_metric(server, metric::QUERIES, "").unwrap();
        if (count - queries).abs() > 0.5 {
            return Err(format!("{count} lines for {queries} queries"));
        }
        Ok(lines
            .iter()
            .map(|line| event(line).unwrap_or_else(|error| panic!("{error}")))
            .collect::<Vec<Row>>())
    });
    let find = |name: &str| -> Vec<&Row> { events.iter().filter(|e| e.name == name).collect() };

    let blocked = find("www.plain.lab")[0];
    assert_eq!(blocked.outcome, outcome::BLOCKED);
    assert_eq!((&*blocked.kind, &*blocked.rcode), ("aaaa", "noerror"));
    assert_eq!((&*blocked.client, &*blocked.protocol), ("127.0.0.1", "udp"));
    let list = blocked.list.as_ref();
    assert!(list.is_some_and(|list| list.contains("ads")), "{blocked:?}");
    assert_eq!(blocked.upstream, None);

    let allowed = find("www.plain.test")[0];
    assert_eq!(allowed.outcome, outcome::ALLOWED);
    assert_eq!(allowed.allow.as_deref(), Some("www.plain.test"));

    let twice = find("www.nsec.test");
    assert_eq!(twice.len(), 2, "{twice:?}");
    let (fresh, cached) = (twice[0], twice[1]);
    assert_eq!((&*fresh.outcome, &*fresh.protocol), ("answered", "tcp"));
    assert_eq!((&*cached.outcome, &*cached.protocol), ("cached", "udp"));
    assert_eq!(cached.dnssec.as_deref(), Some("secure"));
    let ids: std::collections::BTreeSet<_> = events.iter().map(|event| &event.id).collect();
    assert_eq!(ids.len(), events.len(), "an id is missing or there twice");
    assert!(!ids.contains(&None), "an event without an id");
    let hostile_events = events.iter().filter(|e| e.name.ends_with(".nsec.test"));
    assert_eq!(hostile_events.count(), hostile.len() + 2);
}

/// Whoever reads the events has stopped doing so, or has gone. The pipe holds
/// 64 KiB, which these queries fill many times over.
#[test]
fn j03_a_reader_that_stops_does_not_stop_dns() {
    for stdout in [Stdout::Stuck, Stdout::Closed] {
        let Some(mut lab) = start(Settings::new().events().stdout(stdout).launch()) else {
            return;
        };
        burst(&lab.server, 20_000, |n| format!("n{}.plain.test.", n % 50));
        check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
        assert!(lab.server.is_running(), "{stdout:?}");
        let dropped = read_metric(&lab.server, metric::EVENTS_DROPPED, "");
        let dropped = dropped.expect("no metric for dropped events");
        assert!(dropped > 0.0, "{stdout:?}: no drop was counted");
        // A blocked writer must not keep the process from stopping either.
        assert!(lab.server.stop().success(), "{stdout:?}");
    }
}

/// The option is about what is kept of a client, wherever it goes.
#[test]
fn j04_anonymous_clients_are_so_in_events_too() {
    let client = IpAddr::V4(Ipv4Addr::new(127, 77, 88, 99));
    for (settings, expected) in [
        (Settings::new().events(), "127.77.88.99"),
        (Settings::new().events().anonymise(), "127.77.88.0"),
    ] {
        let Some(lab) = start(settings.launch()) else {
            return;
        };
        ask_from(&lab.server, client, "www.plain.test.");
        let line = eventually("an event", || {
            let lines = lab.server.stdout();
            lines.first().cloned().ok_or("none".to_owned())
        });
        assert_eq!(event(&line).unwrap().client, expected);
        assert_eq!(line.contains("127.77.88.99"), expected.ends_with("99"));
    }
}
