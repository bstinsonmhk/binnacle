//! Recursion against fake name servers in the test process. Needs no network.
//!
//! Neither NS records nor Hickory's root list can carry a port, so fake servers
//! share one unprivileged port, given to the binary as `--upstream-port`, and
//! differ by loopback address (127.0.0.2, 127.0.0.3 and so on). Linux answers on
//! all of 127.0.0.0/8; macOS needs an alias for each address.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

#[path = "../common/mod.rs"]
mod common;

use hickory_proto::rr::RecordType;

#[test]
fn starts_with_recursion_overrides() {
    let server =
        common::Server::start(&["--upstream-port=5300", "--allow-nameserver-net=127.0.0.0/8"]);
    server.query("example.com.", RecordType::A);
}
