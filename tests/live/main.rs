//! Tests that need the real internet. Skipped unless `BINNACLE_LIVE_TESTS=1`.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

#[path = "../common/mod.rs"]
mod common;

use hickory_proto::{op::ResponseCode, rr::RecordType};

/// Fails when enabled until there is a resolver.
#[test]
fn resolves_a_public_name() {
    if !common::live_tests_enabled() {
        return;
    }
    let response = common::Server::start(&[]).query("example.com.", RecordType::A);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(!response.answers.is_empty());
}
