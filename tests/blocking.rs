//! Blocking as a client sees it: the real binary with a list server on loopback.
//!
//! The resolver can reach no name server here, so SERVFAIL means that a name was
//! not blocked and went on to be resolved.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

mod common;

use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use binnacle_dns::block::Source;
use common::{Server, dnssec_question, question};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{RData, RecordType},
};

const HOSTS: &str = "# hosts\n127.0.0.1 localhost\n0.0.0.0 ads.example\n";
const DOMAINS: &str = "# domains\ntracker.example\n";

/// Serves the two lists for as long as the test runs.
fn list_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                if stream.read_exact(&mut byte).is_err() {
                    break;
                }
                head.push(byte[0]);
            }
            if head.starts_with(b"GET /away") {
                let to = "Location: /s3cret/moved?s3cret\r\nContent-Length: 0";
                let _ = write!(stream, "HTTP/1.1 302 Found\r\n{to}\r\n\r\n");
                continue;
            }
            if head.starts_with(b"GET /missing") {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                continue;
            }
            let list = if head.starts_with(b"GET /hosts") {
                HOSTS
            } else {
                DOMAINS
            };
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{list}",
                list.len()
            );
        }
    });
    format!("http://{address}")
}

/// A directory for the test of this name, empty at first.
fn directory(test: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("blocking-{test}"));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

/// Starts the binary with a resolver that cannot reach anything.
fn start(directory: &std::path::Path, args: &[&str]) -> Server {
    start_with(directory, args, &[])
}

fn start_with(directory: &std::path::Path, args: &[&str], env: &[(&str, &str)]) -> Server {
    let hints = directory.join("root.hints");
    let anchor = directory.join("root.key");
    fs::write(
        &hints,
        ". 3600 NS a.rootsrv.\na.rootsrv. 3600 A 127.0.0.1\n",
    )
    .unwrap();
    fs::write(
        &anchor,
        ". 172800 IN DNSKEY 257 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=\n",
    )
    .unwrap();
    let hints = format!("--root-hints={}", hints.display());
    let anchor = format!("--trust-anchor={}", anchor.display());
    let resolver = [
        &hints,
        &anchor,
        "--upstream-port=1",
        "--allow-nameserver-net=127.0.0.0/8",
    ];
    Server::start_with(&[&resolver, args].concat(), env)
}

fn wait_for_lists(server: &Server) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let metrics = server.metrics();
        let empty = metrics
            .lines()
            .any(|line| line.starts_with("binnacle_blocklist_names{") && line.ends_with(" 0"));
        if !empty {
            return;
        }
        assert!(Instant::now() < deadline, "{metrics}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// The code of the Extended DNS Error, if there is one.
fn extended_error(response: &Message) -> Option<u16> {
    use hickory_proto::rr::rdata::opt::EdnsOption;
    let edns = response.edns.as_ref()?;
    edns.options().as_ref().iter().find_map(|(_, option)| {
        let bytes: Vec<u8> = match option {
            EdnsOption::Unknown(15, bytes) => bytes.clone(),
            _ => return None,
        };
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    })
}

#[test]
fn listed_names_are_blocked_and_allowed_ones_are_not() {
    let lists = list_server();
    let server = start(
        &directory("names"),
        &[
            &format!("--blocklist={lists}/hosts"),
            &format!("--blocklist={lists}/domains"),
            "--allow-http-blocklists",
            "--allow-blocklist-net=127.0.0.0/8",
            "--allow=ok.tracker.example",
        ],
    );
    wait_for_lists(&server);
    for (name, blocked) in [
        ("ads.example.", true),
        ("ADS.example.", true),
        ("www.ads.example.", false),
        ("tracker.example.", true),
        ("a.b.tracker.example.", true),
        ("ok.tracker.example.", false),
        ("example.", false),
    ] {
        let response = server.query(name, RecordType::A);
        let expected = if blocked {
            ResponseCode::NoError
        } else {
            ResponseCode::ServFail
        };
        assert_eq!(response.metadata.response_code, expected, "{name}");
        assert_eq!(response.answers.len(), usize::from(blocked), "{name}");
    }
    let metrics = server.metrics();
    let label = |path: &str| format!("{lists}{path}").parse::<Source>().unwrap().label();
    let (hosts, domains) = (label("/hosts"), label("/domains"));
    for line in [
        format!(r#"binnacle_blocked_queries_total{{list="{hosts}"}} 2"#),
        format!(r#"binnacle_blocked_queries_total{{list="{domains}"}} 2"#),
        "binnacle_allowed_queries_total 1".to_owned(),
    ] {
        assert!(metrics.contains(&line), "no {line} in {metrics}");
    }
}

/// The address of a list may contain a token. Everything is logged here, also by
/// the libraries that we use.
#[test]
fn a_secret_in_the_address_of_a_list_stays_secret() {
    let lists = list_server();
    let directory = directory("secret");
    let state = directory.join("state");
    let server = start_with(
        &directory,
        &[
            &format!("--blocklist={lists}/s3cret/list?token=s3cret"),
            &format!("--blocklist={lists}/away?s3cret"),
            &format!("--blocklist={lists}/missing/s3cret"),
            "--blocklist=http://10.0.0.1/s3cret",
            &format!("--state-dir={}", state.display()),
            "--query-log",
            "--query-events",
            "--allow-http-blocklists",
            "--allow-blocklist-net=127.0.0.0/8",
        ],
        &[("RUST_LOG", "trace")],
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    let count = |text: &str| {
        let log = server.log();
        log.iter().filter(|line| line.contains(text)).count()
    };
    while count("a blocklist was updated") < 2 || count("names are NOT blocked") < 2 {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    let response = server.query("tracker.example.", RecordType::A);
    assert_eq!(response.answers.len(), 1);
    while server.stdout().is_empty() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    let metrics = server.metrics();
    let events = server.stdout().join("\n");
    // The metrics and events do name the list.
    let list = format!("{lists}#");
    assert!(
        metrics.contains(&list) && events.contains(&list),
        "{events}"
    );
    let log = server.log().join("\n");
    assert!(log.contains("TRACE") && log.contains(&list));
    for text in [&metrics, &events, &log] {
        assert!(!text.contains("s3cret"), "{text}");
    }
    assert!(server.terminate().success());
    for file in fs::read_dir(&state).unwrap() {
        let path = file.unwrap().path();
        if path.is_file() {
            let content = fs::read(&path).unwrap();
            let found = content.windows(6).any(|bytes| bytes == b"s3cret");
            assert!(!found, "{}", path.display());
        }
    }
}

/// What the header and the EDNS part of a blocked answer say, whatever the client
/// asks for.
#[test]
fn a_blocked_answer_makes_no_false_claims() {
    let lists = list_server();
    let list = format!("--blocklist={lists}/hosts");
    let common = [
        &list,
        "--allow-http-blocklists",
        "--allow-blocklist-net=127.0.0.0/8",
    ];
    let null = start(&directory("null"), &common);
    let nxdomain = start(
        &directory("nxdomain"),
        &[&common[..], &["--block-response=nxdomain", "--block-ttl=7"]].concat(),
    );
    for (server, ttl) in [(&null, 2), (&nxdomain, 7)] {
        wait_for_lists(server);
        for record_type in [RecordType::A, RecordType::AAAA, RecordType::HTTPS] {
            for checking_disabled in [false, true] {
                let mut request = dnssec_question("ads.example.", record_type);
                request.metadata.checking_disabled = checking_disabled;
                request.metadata.authentic_data = true;
                let response = server.send_udp(&request);
                let header = &response.metadata;
                assert!(header.recursion_available);
                assert!(!header.authentic_data && !header.authoritative);
                assert_eq!(extended_error(&response), Some(15));
                let negative = ttl == 7 || record_type == RecordType::HTTPS;
                assert_eq!(response.answers.is_empty(), negative);
                assert_eq!(response.authorities.len(), usize::from(negative));
                for record in response.answers.iter().chain(&response.authorities) {
                    assert_eq!(record.ttl, ttl);
                    let expected = match &record.data {
                        RData::SOA(soa) => soa.minimum == ttl,
                        data => data.ip_addr().is_some_and(|ip| ip.is_unspecified()),
                    };
                    assert!(expected, "{record}");
                }
                let code = if ttl == 7 {
                    ResponseCode::NXDomain
                } else {
                    ResponseCode::NoError
                };
                assert_eq!(header.response_code, code);
            }
        }
        // Without EDNS in the request there is none in the response.
        let plain = server.send_udp(&question("ads.example.", RecordType::A));
        assert!(plain.edns.is_none());
    }
}

#[test]
fn a_restart_without_the_list_server_still_blocks() {
    let lists = list_server();
    let directory = directory("restart");
    let state = format!("--state-dir={}", directory.join("state").display());
    let list = format!("--blocklist={lists}/domains");
    let server = start(
        &directory,
        &[
            &list,
            &state,
            "--allow-http-blocklists",
            "--allow-blocklist-net=127.0.0.0/8",
        ],
    );
    wait_for_lists(&server);
    // The list is in use a moment before it is saved.
    let saved = directory.join("state/blocklists");
    let is_saved = || {
        fs::read_dir(&saved).is_ok_and(|mut files| {
            files.any(|file| {
                file.unwrap()
                    .path()
                    .extension()
                    .is_some_and(|e| e == "list")
            })
        })
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !is_saved() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    assert!(server.terminate().success());

    // Nothing permits a download this time. The first query has to be blocked, as
    // the copy is loaded before the server listens.
    let server = start(&directory, &[&list, &state]);
    let response = server.query("www.tracker.example.", RecordType::A);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !server
        .log()
        .iter()
        .any(|line| line.contains("last good copy") && line.contains("--allow-http-blocklists"))
    {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
}
