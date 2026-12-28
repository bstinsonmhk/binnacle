//! The cache stage: complete answers, shared by all clients.
//!
//! # How this relates to Hickory's own caches
//!
//! This is a starting position for whoever implements the resolver. It comes
//! from reading the 0.26.4 source, and may be revised with evidence.
//!
//! A validating `Recursor` holds five caches: name server pools per zone
//! (`ns_cache_size`), connections per address (also `ns_cache_size`), raw
//! responses (`response_cache_size`), validated responses (also
//! `response_cache_size`), and RRset validation results
//! (`validation_cache_size`). They hold the pieces of a resolution, such as
//! delegations and DNSKEYs. This stage holds finished answers.
//!
//! - **Keep both.** Ours is what makes a repeated query cheap, supplies the
//!   `cached` outcome and the hit rate, and also serves forwarding mode, which
//!   has no recursor.
//! - **Size Hickory's down.** `response_cache_size` defaults to 1,048,576
//!   entries for each of two caches, which is not a Raspberry Pi's number.
//! - **Do not rely on the validated-response cache.** It is consulted only for
//!   messages marked authoritative, and the messages stored in it appear never to
//!   carry that mark, so a repeated query seems to assemble its answer again.
//! - **TTLs already count down.** Records served from a Hickory cache have their
//!   TTL reduced, so storing them here for that TTL never extends their life.

use std::{sync::Arc, time::Instant};

use crate::dns::{Question, Reply};

/// Stores replies until their TTL runs out.
///
/// Methods are synchronous: a lookup must never wait for I/O. Time is passed in
/// so that expiry can be tested without sleeping.
pub trait Cache: Send + Sync + 'static {
    /// Returns the stored reply with every TTL reduced by its age, or `None` if
    /// there is none or it has expired.
    fn get(&self, question: &Question, now: Instant) -> Option<Reply>;

    /// Offers a reply for storage. The cache decides whether and for how long:
    ///
    /// - positive answers live for their smallest answer TTL;
    /// - NXDOMAIN and NODATA live for the smaller of the SOA's TTL and its
    ///   MINIMUM field (RFC 2308), and are not stored without an SOA;
    /// - bogus replies may be stored, but only briefly (RFC 4035 section 4.7).
    ///   The pipeline checks the status of cached replies as it does fresh ones;
    /// - other response codes are not stored.
    fn insert(&self, question: &Question, reply: &Reply, now: Instant);

    /// How many replies are stored, for the size metric. May be approximate.
    fn entries(&self) -> u64;
}

/// Builds the cache. This is the only place that chooses an implementation.
pub fn build() -> Arc<dyn Cache> {
    Arc::new(NoCache)
}

/// Placeholder that stores nothing.
#[derive(Debug)]
pub struct NoCache;

impl Cache for NoCache {
    fn get(&self, _question: &Question, _now: Instant) -> Option<Reply> {
        None
    }

    fn insert(&self, _question: &Question, _reply: &Reply, _now: Instant) {}

    fn entries(&self) -> u64 {
        0
    }
}
