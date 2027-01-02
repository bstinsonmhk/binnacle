//! Binnacle, a small DNS server for homelab k3s clusters.
//!
//! This library exists so that the binary, its tests and its benchmarks share
//! one set of modules. It is not a published API.
//!
//! A query travels through the modules like this:
//!
//! ```text
//! server ──QueryContext──▶ pipeline ──▶ local zone, allowlist, blocklist
//!   ▲                         │
//!   │                         └──▶ cache ──on a miss──▶ resolve
//!   └──Reply + QueryRecord────┘
//!              │
//!              └──▶ metrics, querylog (later: SIEM events)
//! ```
#![forbid(unsafe_code)]

pub mod access;
pub mod app;
pub mod block;
pub mod cache;
pub mod client;
pub mod config;
pub mod dns;
pub mod files;
pub mod metrics;
pub mod pipeline;
pub mod querylog;
pub mod reload;
pub mod resolve;
pub mod runtime;
pub mod seed;
pub mod server;
pub mod zone;

// Only for its "std" feature: see Cargo.toml.
use once_cell as _;

/// The project's name. The name may change, so everything that shows it, plus
/// the environment variable and metric prefixes, derives from this constant.
pub const PROJECT_NAME: &str = "Binnacle";
