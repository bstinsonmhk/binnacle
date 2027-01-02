//! What has to be the same for every way to ask: answers, rows in the log and events.

use std::{fmt::Write as _, net::Ipv4Addr, path::PathBuf};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RecordType,
};

use crate::{
    common,
    fake::{
        Files, Lab,
        lists::{ListServer, hosts},
    },
    filtering::{check_blocked, eventually, start, wait_blocked},
    interface::{Row, Settings, event, read_log},
};

const A: RecordType = RecordType::A;
const AAAA: RecordType = RecordType::AAAA;

const SEED: &str = "
version: 1
zones:
  - name: home.arpa
    records:
      - {name: nas.home.arpa, type: A, value: 192.168.1.10}
";

/// A name for each way through the pipeline, what it gets, and how the log calls it.
const CASES: [(&str, RecordType, ResponseCode, &str); 7] = [
    ("nas.home.arpa.", A, ResponseCode::NoError, "answered"),
    ("nas.home.arpa.", AAAA, ResponseCode::NoError, "answered"),
    ("none.home.arpa.", A, ResponseCode::NXDomain, "answered"),
    ("www.plain.lab.", A, ResponseCode::NoError, "blocked"),
    ("www.plain.test.", A, ResponseCode::NoError, "allowed"),
    ("www.nsec.test.", A, ResponseCode::NoError, "cached"),
    ("missing.nsec.test.", A, ResponseCode::NXDomain, "cached"),
];

/// A server with a local zone, a blocklist, an allowed name, a query log and events.
pub struct House {
    pub lab: Lab,
    state: PathBuf,
    _files: Files,
    _lists: ListServer,
}

impl House {
    #[track_caller]
    pub fn start(more: impl FnOnce(Settings) -> Settings) -> Option<Self> {
        let files = Files::new();
        let state = files.directory("state");
        let seed = files.write("seed.yaml", SEED);
        let lists = ListServer::with(
            "/ads",
            hosts(&["canary.invalid", "www.plain.lab", "www.plain.test"]),
        );
        let settings = Settings::new()
            .list(&lists.url("/ads"))
            .allow("www.plain.test")
            .arg(format!("--seed={seed}"))
            .state(&state)
            .events();
        let lab = start(more(settings).launch())?;
        wait_blocked(&lab.server, "canary.invalid.");
        check_blocked(&lab.server, "www.plain.lab.", A);
        Some(Self {
            lab,
            state,
            _files: files,
            _lists: lists,
        })
    }

    /// Everything in the query log.
    pub fn log(&self) -> Result<Vec<Row>, String> {
        read_log(&self.state)
    }

    /// Asks for each of the names over plain TCP and with `ask`, which the server has
    /// to take for `client` and call `protocol`, and compares all there is to compare.
    #[track_caller]
    pub fn check(&self, client: &str, protocol: &str, mut ask: impl FnMut(&Message) -> Message) {
        let server = &self.lab.server;
        for (name, kind, code, _) in CASES {
            let request = common::dnssec_question(name, kind);
            // So that both of the others find it in the cache.
            server.send_udp(&request);
            let plain = server.send_tcp(&request);
            let other = ask(&request);
            assert_eq!(other.metadata.response_code, code, "{other}");
            assert_eq!(content(&other), content(&plain));
        }
        eventually("rows", || compare(client, protocol, &self.log()?));
        eventually("events", || {
            let lines = server.stdout();
            let events: Result<Vec<_>, _> = lines.iter().map(|line| event(line)).collect();
            compare(client, protocol, &events?)
        });
    }
}

/// What a client can tell about an answer, apart from how much time it has left.
fn content(reply: &Message) -> String {
    let mut text = format!("{:?} {:?}", reply.metadata, reply.edns);
    for record in reply.answers.iter().chain(&reply.authorities) {
        write!(text, "\n{} {}", record.name, record.data).unwrap();
    }
    text
}

/// Whether each name has one row of this client and protocol, like that of plain TCP.
fn compare(client: &str, protocol: &str, all: &[Row]) -> Result<(), String> {
    for (name, kind, _, outcome) in CASES {
        let of = |client: &str, protocol: &str| {
            let (name, kind) = (name.trim_end_matches('.'), kind.to_string().to_lowercase());
            let found = all.iter().filter(|row| {
                (&*row.client, &*row.name, &*row.kind) == (client, name, &*kind)
                    && row.protocol == protocol
            });
            // All that may differ between two queries from different clients.
            let found: Vec<_> = found
                .map(|row| Row {
                    time: 0.0,
                    total: 0.0,
                    id: None,
                    client: String::new(),
                    protocol: String::new(),
                    ..row.clone()
                })
                .collect();
            match &found[..] {
                [] => Err(format!("{name} {kind} of {client} is missing")),
                [row] => Ok(row.clone()),
                more => panic!("{name} {kind} of {client}: {more:#?}"),
            }
        };
        let (ours, plain) = (
            of(client, protocol)?,
            of(&Ipv4Addr::LOCALHOST.to_string(), "tcp")?,
        );
        assert_eq!(ours.outcome, outcome, "{ours:?}");
        assert_eq!(ours, plain);
    }
    Ok(())
}
