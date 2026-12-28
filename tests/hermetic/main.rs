//! Recursion against a fake internet in the test process. Needs no network.
//!
//! Test names start with their id in the milestone 1 test plan (`h10_...`), or
//! with the security requirement they cover (`m5_...`).
//!
//! Neither NS records nor Hickory's root list can carry a port, so the fake
//! servers share one unprivileged port, given to the binary as `--upstream-port`,
//! and differ by loopback address. Linux answers on all of 127.0.0.0/8; macOS
//! needs an alias for each address, and the tests skip themselves without.
//!
//! To check the suite rather than the server, run it against Unbound. That needs
//! root, or `sysctl net.ipv4.ip_unprivileged_port_start=53`:
//!
//! ```sh
//! BINNACLE_TEST_SUBJECT=unbound cargo test --test hermetic
//! ```
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

#[path = "../common/mod.rs"]
mod common;

mod ask;
mod fake;

mod attack2;
mod attacks;
mod cache;
mod canary;
mod dnssec;
mod limits;
mod listener;
mod metrics;
mod recursion;
