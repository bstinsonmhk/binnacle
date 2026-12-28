//! The binary starts, answers, reports metrics and stops.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

mod common;

use hickory_proto::{op::ResponseCode, rr::RecordType};

/// Root servers that cannot be reached, so that the result is the same with and
/// without the internet. Recursion has its own suite.
const ROOT_HINTS: &str = ". 3600 NS a.rootsrv.\na.rootsrv. 3600 A 127.0.0.1\n";

/// Any key will do.
const TRUST_ANCHOR: &str =
    ". 172800 IN DNSKEY 257 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=\n";

#[test]
fn answers_over_udp_and_tcp_and_counts_both() {
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let hints = directory.join("smoke-root.hints");
    let anchor = directory.join("smoke-root.key");
    std::fs::write(&hints, ROOT_HINTS).unwrap();
    std::fs::write(&anchor, TRUST_ANCHOR).unwrap();
    let server = common::Server::start(&[
        &format!("--root-hints={}", hints.display()),
        &format!("--trust-anchor={}", anchor.display()),
        "--upstream-port=1",
        "--allow-nameserver-net=127.0.0.0/8",
    ]);

    let udp = server.query("example.com.", RecordType::A);
    assert_eq!(udp.metadata.response_code, ResponseCode::ServFail);
    assert!(udp.metadata.recursion_available);
    let tcp = server.query_tcp("example.com.", RecordType::A);
    assert_eq!(tcp.metadata.response_code, ResponseCode::ServFail);

    let metrics = server.metrics();
    let expected = r#"binnacle_queries_total{type="A",rcode="SERVFAIL",outcome="failed"} 2"#;
    assert!(metrics.contains(expected), "{metrics}");
}

#[test]
fn stops_cleanly_on_sigterm() {
    let server = common::Server::start(&[]);
    assert!(server.terminate().success());
}
