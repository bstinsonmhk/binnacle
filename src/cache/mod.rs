//! The cache stage: complete answers, shared by all clients.
//!
//! [`CachingResolver`] is what the pipeline calls. It answers from memory when it
//! can. When it cannot, it asks the [`Resolver`](crate::resolve::Resolver),
//! and this is where the work that causes is limited: one resolution per
//! question however many clients ask, [`MAX_RESOLUTIONS`] at once, of which
//! [`MAX_RESOLUTIONS_PER_CLIENT`] for one client, each for at most
//! [`RESOLVE_DEADLINE`].
//!
//! Entries are keyed by [`Question`](crate::dns::Question) alone. The DO and CD
//! bits are not part of the key because a [`Reply`](crate::dns::Reply) always
//! holds its DNSSEC records and its validation status. **This module never hides
//! a bogus reply**: it hands the status back with the data, for cached and fresh
//! replies alike, and the pipeline decides who may see it.
//!
//! # How this relates to Hickory's own caches
//!
//! A validating `Recursor` holds five caches: name server pools per zone,
//! connections per address, raw responses, validated responses, and RRset
//! validation results. They hold the pieces of a resolution, such as delegations
//! and DNSKEYs. This stage holds finished answers.
//!
//! - **Keep both.** Ours is what makes a repeated query cheap, supplies the
//!   `cached` outcome and the hit rate, and also serves forwarding mode, which
//!   has no recursor.
//! - **Size Hickory's down.** Its defaults allow a million entries in each of
//!   three caches.
//! - **Its validated-response cache does not answer repeats.** It is consulted
//!   only for messages marked authoritative, and the ones stored never are.
//! - **Positive TTLs already count down.** Records served from a Hickory cache
//!   have their TTL reduced, so storing them here does not extend their life.
//! - **Negative ones can be extended.** If a zone's SOA has a TTL above its
//!   MINIMUM field, against RFC 2308 section 3, Hickory counts down only the TTL.
//!   We then see the full MINIMUM again and start a new period. The negative cap
//!   here, and the one given to Hickory, bound how long that can go on.

#[cfg(test)]
mod properties;
mod resolver;
mod store;
#[cfg(test)]
mod testing;
mod weight;

use std::time::Duration;

pub use self::resolver::{Answer, AnswerError, CacheLookup, CachingResolver};
use crate::resolve::ResolveCounts;

/// Memory for stored replies.
pub const MAX_BYTES: u64 = 32 * 1024 * 1024;
/// Resolutions in progress before new questions are refused. Clients waiting
/// for the same resolution count once; cached answers do not count at all.
pub const MAX_RESOLUTIONS: usize = 256;
/// Resolutions that one client may have in progress. Without this, a device that
/// asks for 52 slow names a second keeps everybody else out. Whoever starts a
/// resolution is charged until it ends, even if they leave; joining is free.
pub const MAX_RESOLUTIONS_PER_CLIENT: usize = 64;
/// Clients waiting for resolutions before new ones are refused. One resolution
/// can have any number of clients, and each costs memory.
pub const MAX_WAITING: usize = 4096;
/// The longest a resolution may run, and the longest a client waits for one.
pub const RESOLVE_DEADLINE: Duration = Duration::from_secs(5);

/// The choices an operator may one day be given. Until then only tests change
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CachePolicy {
    /// Memory budget for stored replies.
    max_bytes: u64,
    /// Raises shorter positive TTLs to this. Zero honours the zone owner.
    min_ttl: Duration,
    /// Lowers longer positive TTLs to this.
    max_ttl: Duration,
    /// Lowers longer negative TTLs to this.
    max_negative_ttl: Duration,
    /// How long after expiry a reply may still be used when resolution fails.
    /// Zero turns stale answers off.
    serve_stale_for: Duration,
    /// Refresh replies that are asked for in the last tenth of their life.
    prefetch: bool,
}

impl Default for CachePolicy {
    fn default() -> Self {
        Self {
            max_bytes: MAX_BYTES,
            min_ttl: Duration::ZERO,
            max_ttl: Duration::from_secs(86_400),
            max_negative_ttl: Duration::from_secs(900),
            serve_stale_for: Duration::ZERO,
            prefetch: false,
        }
    }
}

/// Counters since start, and current sizes. For `/metrics`.
///
/// `hits + stale + misses + remembered_failures` is the number of finished
/// [`answer`](CachingResolver::answer) calls. The names mean what they mean in
/// [`CacheLookup`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Replies stored now.
    pub entries: u64,
    /// Estimated bytes those replies use.
    pub bytes: u64,
    /// Resolutions running now, at most [`MAX_RESOLUTIONS`].
    pub in_flight: u64,
    /// Questions answered with an unexpired reply.
    pub hits: u64,
    /// Questions answered with an expired reply.
    pub stale: u64,
    /// Questions that the cache did not know, including those that were shed.
    pub misses: u64,
    /// Questions failed at once because the same question failed moments ago.
    pub remembered_failures: u64,
    /// Misses that joined a resolution already in progress.
    pub coalesced: u64,
    /// Questions refused because too many were being resolved or waiting.
    pub shed: u64,
    /// The part of `shed` that was refused because of
    /// [`MAX_RESOLUTIONS_PER_CLIENT`]: a sign of one device misbehaving.
    pub shed_over_share: u64,
    /// Resolutions abandoned at [`RESOLVE_DEADLINE`].
    pub deadline_timeouts: u64,
    /// Early refreshes started.
    pub prefetches: u64,
    /// Replies removed, or refused, for lack of space.
    pub evictions: u64,
    /// What the resolver did in all resolutions that have ended.
    pub resolver: ResolveCounts,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// These are deliberate. The other tests mostly use the constants themselves,
    /// so they would follow a slip of the finger instead of catching it.
    #[test]
    fn the_limits_are_the_agreed_ones() {
        assert_eq!(MAX_BYTES, 33_554_432);
        assert_eq!(MAX_RESOLUTIONS, 256);
        assert_eq!(MAX_RESOLUTIONS_PER_CLIENT, 64);
        assert_eq!(MAX_WAITING, 4_096);
        assert_eq!(RESOLVE_DEADLINE.as_millis(), 5_000);
        let policy = CachePolicy::default();
        assert_eq!(policy.max_bytes, MAX_BYTES);
        assert!(policy.serve_stale_for.is_zero() && !policy.prefetch && policy.min_ttl.is_zero());
    }
}
