//! The binary starts, answers, reports metrics and stops.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

mod common;

use hickory_proto::{op::ResponseCode, rr::RecordType};

/// Every query fails until there is a resolver. Replace the expected response
/// code, and keep the rest, when recursion lands.
#[test]
fn answers_over_udp_and_tcp_and_counts_both() {
    let server = common::Server::start(&[]);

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
