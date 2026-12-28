//! The binary starts, answers, reports metrics and stops.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

mod common;

use hickory_proto::{op::ResponseCode, rr::RecordType};

/// The only root server is an address where nothing answers, so every query fails,
/// with or without Internet access.
#[test]
fn answers_over_udp_and_tcp_and_counts_both() {
    let hints = std::env::temp_dir().join(format!("binnacle-smoke-{}", std::process::id()));
    std::fs::write(&hints, ". 1 IN NS ns.\nns. 1 IN A 127.255.255.254\n").expect("write hints");
    let server = common::Server::start(&[&format!("--root-hints={}", hints.display())]);
    std::fs::remove_file(&hints).expect("the hints are read at startup");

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
