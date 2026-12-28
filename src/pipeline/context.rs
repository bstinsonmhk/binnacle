//! What is known about a query while it is answered, and what is kept after.

use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

use hickory_proto::op::ResponseCode;

use crate::{
    dns::{DnssecStatus, QueryFlags, Question, Reply},
    resolve::ResolveError,
};

/// How a query arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    /// DNS over UDP.
    Udp,
    /// DNS over TCP.
    Tcp,
}

/// The five stages, in the order a query meets them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stage {
    /// Names this server is authoritative for.
    LocalZone,
    /// Names exempt from blocking.
    Allowlist,
    /// Blocked names.
    Blocklist,
    /// Earlier replies.
    Cache,
    /// Recursion or forwarding.
    Resolver,
}

/// How a query ended. The labels appear in metrics and later in events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// Answered from the local zone or by resolving, NXDOMAIN included.
    Answered,
    /// Answered by the blocklist.
    Blocked,
    /// Answered from the cache.
    Cached,
    /// No useful answer: any response code but NOERROR and NXDOMAIN.
    Failed,
}

/// What the cache did for a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheLookup {
    /// An earlier stage answered, so this query says nothing about the hit rate.
    NotConsulted,
    /// The cache had the reply.
    Hit,
    /// The cache had an expired reply, used because resolving failed or was slow.
    Stale,
    /// The cache did not have the reply.
    Miss,
}

/// A query on its way through the pipeline.
#[derive(Debug)]
pub struct QueryContext {
    /// The client's address. IPv4-mapped IPv6 addresses are converted to IPv4.
    pub client: IpAddr,
    /// How the query arrived.
    pub transport: Transport,
    /// What was asked.
    pub question: Question,
    /// The request bits that affect the answer.
    pub flags: QueryFlags,
    /// Set by the allowlist to exempt this query from the blocklist.
    pub allowed: bool,
    pub(super) cache: CacheLookup,
    pub(super) upstream: Option<Duration>,
    pub(super) error: Option<ResolveError>,
    received_at: Instant,
}

impl QueryContext {
    /// Starts the clock on a query that has just been received.
    pub fn new(
        client: IpAddr,
        transport: Transport,
        question: Question,
        flags: QueryFlags,
    ) -> Self {
        Self {
            client: client.to_canonical(),
            transport,
            question,
            flags,
            allowed: false,
            cache: CacheLookup::NotConsulted,
            upstream: None,
            error: None,
            received_at: Instant::now(),
        }
    }

    /// Stops the clock.
    pub(super) fn finish(self, stage: Stage, outcome: Outcome, reply: &Reply) -> QueryRecord {
        QueryRecord {
            client: self.client,
            transport: self.transport,
            question: self.question,
            flags: self.flags,
            response_code: reply.response_code,
            dnssec: reply.dnssec,
            stage,
            outcome,
            cache: self.cache,
            total: self.received_at.elapsed(),
            upstream: self.upstream,
            error: self.error,
        }
    }
}

/// Everything there is to report about a finished query: the input to metrics
/// now, and to the query log and SIEM events later.
#[derive(Clone, Debug)]
pub struct QueryRecord {
    /// The client's address.
    pub client: IpAddr,
    /// How the query arrived.
    pub transport: Transport,
    /// What was asked.
    pub question: Question,
    /// The request bits that affect the answer.
    pub flags: QueryFlags,
    /// The response code sent.
    pub response_code: ResponseCode,
    /// What validation concluded.
    pub dnssec: DnssecStatus,
    /// The stage that produced the reply.
    pub stage: Stage,
    /// How the query ended.
    pub outcome: Outcome,
    /// What the cache did.
    pub cache: CacheLookup,
    /// From receipt of the parsed query to the finished reply. Excludes encoding
    /// and the time the packet spent in the kernel.
    pub total: Duration,
    /// The part of `total` spent in the resolver, or `None` if it was not asked.
    pub upstream: Option<Duration>,
    /// Why the query failed, if resolving is what failed.
    pub error: Option<ResolveError>,
}
