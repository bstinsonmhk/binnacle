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

use std::process::Command;

use hickory_proto::rr::RecordType;

#[test]
fn starts_with_recursion_overrides() {
    let overrides = ["--upstream-port=5300", "--allow-nameserver-net=127.0.0.0/8"];

    let refused = Command::new(env!("CARGO_BIN_EXE_binnacle-dns"))
        .args(overrides)
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let message = String::from_utf8(refused.stderr).unwrap();
    assert!(
        message.contains("needs both --root-hints and --trust-anchor"),
        "{message}"
    );

    let file = |name: &str, text: &str| {
        let path = std::env::temp_dir().join(format!("binnacle-{}-{name}", std::process::id()));
        std::fs::write(&path, text).unwrap();
        path
    };
    let hints = file("hints", ". 1 IN NS ns.\nns. 1 IN A 127.255.255.254\n");
    // A well-formed Ed25519 key that signs nothing.
    let key = format!(". 1 IN DNSKEY 257 3 15 {}=\n", "A".repeat(43));
    let anchor = file("anchor", &key);
    let server = common::Server::start(&[
        overrides[0],
        overrides[1],
        &format!("--root-hints={}", hints.display()),
        &format!("--trust-anchor={}", anchor.display()),
    ]);
    std::fs::remove_file(hints).unwrap();
    std::fs::remove_file(anchor).unwrap();
    server.query("example.com.", RecordType::A);
}
