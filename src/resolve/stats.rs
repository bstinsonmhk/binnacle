//! What resolving costs, for metrics.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Counts what a [`Resolver`](super::Resolver) does for one question, while it
/// does it. So the counts are there however it ends, also if the caller drops it.
#[derive(Debug, Default)]
pub struct ResolveStats {
    pub(super) queries: AtomicU64,
    pub(super) timeouts: AtomicU64,
    pub(super) refusals: AtomicU64,
    pub(super) servers_skipped: AtomicU64,
    pub(super) second_attempts: AtomicU64,
    pub(super) limits_reached: AtomicU64,
}

impl ResolveStats {
    /// The counts so far.
    pub fn counts(&self) -> ResolveCounts {
        ResolveCounts {
            queries: self.queries.load(Relaxed),
            timeouts: self.timeouts.load(Relaxed),
            refusals: self.refusals.load(Relaxed),
            servers_skipped: self.servers_skipped.load(Relaxed),
            second_attempts: self.second_attempts.load(Relaxed),
            limits_reached: self.limits_reached.load(Relaxed),
        }
    }

    /// Adds `counts`, to keep a total.
    pub(crate) fn add(&self, counts: ResolveCounts) {
        for (total, count) in [
            (&self.queries, counts.queries),
            (&self.timeouts, counts.timeouts),
            (&self.refusals, counts.refusals),
            (&self.servers_skipped, counts.servers_skipped),
            (&self.second_attempts, counts.second_attempts),
            (&self.limits_reached, counts.limits_reached),
        ] {
            total.fetch_add(count, Relaxed);
        }
    }
}

impl ResolveCounts {
    /// What was added since `earlier`.
    pub(crate) fn since(self, earlier: Self) -> Self {
        Self {
            queries: self.queries.saturating_sub(earlier.queries),
            timeouts: self.timeouts.saturating_sub(earlier.timeouts),
            refusals: self.refusals.saturating_sub(earlier.refusals),
            servers_skipped: self.servers_skipped.saturating_sub(earlier.servers_skipped),
            second_attempts: self.second_attempts.saturating_sub(earlier.second_attempts),
            limits_reached: self.limits_reached.saturating_sub(earlier.limits_reached),
        }
    }
}

/// The numbers in [`ResolveStats`] at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolveCounts {
    /// Requests sent to name servers. Repeats of an unanswered packet do not count.
    pub queries: u64,
    /// Requests and connections that name servers did not answer in time.
    pub timeouts: u64,
    /// Replies in which a name server refused or failed the request.
    pub refusals: u64,
    /// Times that a name server was not asked because it was silent recently.
    pub servers_skipped: u64,
    /// Questions tried again with less demanding rules for name servers.
    pub second_attempts: u64,
    /// Questions given up because they cost too much: requests, nested zones or
    /// records in a reply.
    pub limits_reached: u64,
}
