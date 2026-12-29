//! Protection against DNS rebinding: public names must not lead to devices at home.

use std::fs;

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{RData, RecordType},
};

use crate::{
    common::{self, Server},
    fake::{Files, Lab, lab_with, lists::ListServer, lists::domains},
    filtering::{check_resolves, eventually, is_blocked, wait_blocked},
    interface::{Settings, metric, outcome, read_log, read_metric},
};

const A: RecordType = RecordType::A;

/// Public names, most of them with an address at home.
fn start(settings: Settings) -> Option<Lab> {
    if common::not_for_unbound("it is configured in another way") {
        return None;
    }
    lab_with(settings.launch(), |plan| {
        let zone = plan.records("plain.test.");
        zone.add("nas A 192.168.7.7\n");
        zone.add("nas AAAA fd00::7\n");
        zone.add("mixed A 192.0.2.50\n");
        zone.add("mixed A 127.0.0.1\n");
        zone.add("to-nas CNAME nas.plain.test.\n");
        zone.add("*.home A 192.168.7.20\n");
        plan.records("nsec.test.").add("signed A 10.0.0.7\n");
    })
}

fn ask(server: &Server, name: &str, kind: RecordType) -> Message {
    server.send_udp(&common::dnssec_question(name, kind))
}

#[track_caller]
fn check_refused(server: &Server, name: &str, kind: RecordType) {
    let reply = ask(server, name, kind);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert!(is_blocked(&reply), "{name}:\n{reply}");
    assert!(reply.answers.is_empty(), "{name}:\n{reply}");
    assert!(!reply.metadata.authentic_data, "{name}:\n{reply}");
    assert_eq!(reply.authorities.len(), 1, "{name}:\n{reply}");
}

#[track_caller]
fn check_address(server: &Server, name: &str, address: &str) {
    let reply = ask(server, name, A);
    let last = reply.answers.iter().rev().find_map(|it| match &it.data {
        RData::A(found) => Some(found.to_string()),
        _ => None,
    });
    assert_eq!(last.as_deref(), Some(address), "{name}:\n{reply}");
}

fn refused(server: &Server) -> Option<f64> {
    read_metric(server, "binnacle_private_answers_refused_total", "")
}

#[test]
fn private_addresses_are_refused_and_logged_by_default() {
    let files = Files::new();
    let state = files.directory("state");
    let Some(lab) = start(Settings::new().state(&state).log()) else {
        return;
    };
    let server = &lab.server;
    assert_eq!(refused(server), Some(0.0));
    // The second time from the cache.
    check_refused(server, "nas.plain.test.", A);
    check_refused(server, "nas.plain.test.", A);
    check_refused(server, "nas.plain.test.", RecordType::AAAA);
    check_refused(server, "mixed.plain.test.", A);
    check_refused(server, "to-nas.plain.test.", A);
    check_refused(server, "signed.nsec.test.", A);
    // CD is about validation only.
    let mut request = common::dnssec_question("nas.plain.test.", A);
    request.metadata.checking_disabled = true;
    assert!(is_blocked(&server.send_udp(&request)));
    assert_eq!(refused(server), Some(7.0));
    let blocked = read_metric(server, metric::QUERIES, r#"outcome="blocked""#);
    assert_eq!(blocked, Some(7.0));
    // Other names and types are as always.
    check_resolves(server, "www.plain.test.", "192.0.2.6");
    let reply = ask(server, "nas.plain.test.", RecordType::TXT);
    assert!(!is_blocked(&reply), "{reply}");

    // One warning for all of them, and no name in it. Debug messages, which are on in
    // these tests, may have names.
    let mut log = server.log();
    log.retain(|line| !line.contains(" DEBUG "));
    let log = log.join("\n");
    assert_eq!(log.matches("DNS rebinding").count(), 1, "{log}");
    assert!(
        !log.contains("nas.plain") && !log.contains("mixed"),
        "{log}"
    );
    // The query log has them all.
    let rows = eventually("seven rows", || {
        let mut rows = read_log(&state)?;
        rows.retain(|row| row.outcome == outcome::BLOCKED);
        if rows.len() == 7 {
            return Ok(rows);
        }
        Err(format!("{rows:?}"))
    });
    for row in rows {
        // The cache was asked, unlike for a name on a blocklist.
        assert!(row.list.is_none() && row.cache.is_some(), "{row:?}");
    }
}

#[test]
fn an_exempt_name_resolves_and_only_while_it_is_exempt() {
    let files = Files::new();
    let web = ListServer::with("/ads", domains(&["canary.invalid", "nas.plain.test"]));
    let seed = |more: &str| {
        let alias = "{name: my.home.arpa, type: CNAME, value: nas.plain.test}";
        format!(
            "version: 1\nallow: [{{name: nas.plain.test}}]\n\
             zones: [{{name: home.arpa, records: [{alias}, \
             {{name: own.home.arpa, type: A, value: 10.0.0.1}}]}}]\n{more}"
        )
    };
    let path = files.write("seed.yaml", &seed(""));
    let settings = Settings::new()
        .arg(format!("--seed={path}"))
        .list(&web.url("/ads"));
    let Some(lab) = start(settings) else {
        return;
    };
    let server = &lab.server;
    wait_blocked(server, "canary.invalid.");
    // What the seed file says itself is not public.
    check_address(server, "own.home.arpa.", "10.0.0.1");
    // An alias of our own leads to a public name, which can change.
    let reply = ask(server, "my.home.arpa.", A);
    assert!(is_blocked(&reply) && reply.answers.len() == 1, "{reply}");
    // An allow is about blocklists. No list is to blame here, either.
    check_refused(server, "nas.plain.test.", A);
    let by_list = read_metric(server, metric::BLOCKED, &web.label("/ads")).unwrap();

    let loaded = |count| {
        eventually("the new file is in use", || {
            let label = r#"result="loaded""#;
            let found = read_metric(server, "binnacle_seed_loads_total", label);
            (found == Some(count))
                .then_some(())
                .ok_or(format!("{found:?}"))
        });
    };
    let change = |text: &str| {
        let new = files.write("new", text);
        fs::rename(new, &path).unwrap();
    };
    let asked = lab.net.total();
    change(&seed(
        "private_answers: [{name: nas.plain.test, note: mine}]\n",
    ));
    loaded(2.0);
    check_address(server, "nas.plain.test.", "192.168.7.7");
    check_address(server, "my.home.arpa.", "192.168.7.7");
    // Only the name that was asked for counts, not where a stranger's alias leads.
    check_refused(server, "to-nas.plain.test.", A);
    check_refused(server, "mixed.plain.test.", A);

    // As for an ingress controller at home, with one public record for all services.
    check_refused(server, "grafana.home.plain.test.", A);
    change(&seed("private_answers: [{name: '*.home.plain.test'}]\n"));
    loaded(3.0);
    check_address(server, "grafana.home.plain.test.", "192.168.7.20");
    check_address(server, "wiki.home.plain.test.", "192.168.7.20");
    check_refused(server, "nas.plain.test.", A);

    change(&seed("private_answers: [{name: '*.plain.test'}]\n"));
    loaded(4.0);
    check_address(server, "to-nas.plain.test.", "192.168.7.7");
    check_refused(server, "signed.nsec.test.", A);

    change(&seed(""));
    loaded(5.0);
    check_refused(server, "nas.plain.test.", A);
    // All of it from the cache, except for the names that are new here.
    assert_eq!(lab.net.count("nas.plain.test.", A), 1, "{}", lab.net.log());
    assert!(lab.net.total() > asked);
    let after = read_metric(server, metric::BLOCKED, &web.label("/ads"));
    assert_eq!(after, Some(by_list));
}
