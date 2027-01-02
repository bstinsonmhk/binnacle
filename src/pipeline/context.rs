//! What is known about a query while it is answered, and what is kept after.

use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use hickory_proto::op::ResponseCode;

use crate::{
    cache::{
        AnswerError::{self, Deadline, Resolve, Shed},
        CacheLookup,
    },
    dns::{DnssecStatus, ExtendedError, QueryFlags, Question, Reply},
    resolve::ResolveError,
    zone::Part,
};

/// How a query arrived, as far as the answer and the log are concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    /// DNS over UDP.
    Udp,
    /// DNS over TCP.
    Tcp,
    /// DNS over TLS.
    Dot,
    /// DNS over HTTPS.
    Doh,
}

/// The stages that can answer a query, in the order it meets them. The allowlist,
/// between the first two, only exempts names from the blocklist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stage {
    /// Names this server is authoritative for.
    LocalZone,
    /// Blocked names.
    Blocklist,
    /// Earlier replies.
    Cache,
    /// Recursion or forwarding.
    Resolver,
    /// The last two answered, but with a private address, which was refused.
    PrivateAnswers,
}

/// Where the content of a reply came from, as the query log shows it.
///
/// Not the same as [`Outcome`]: a remembered failure has the outcome `Failed`
/// and the source `Cache`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// The local zone.
    Local,
    /// The cache.
    Cache,
    /// Other name servers, asked from the root down.
    Recursion,
    /// An upstream resolver. Nothing produces this until forwarding exists.
    Forward,
    /// The blocklist, or whatever else decides without knowing the real answer.
    Policy,
}

/// What the allowlist and blocklist made of a query.
///
/// The allowlist and the blocklist can both match one name, and the query log
/// shows both ("allowed, otherwise blocked by ..."), so the parts are separate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyMatch {
    /// What was decided.
    pub verdict: Verdict,
    /// The single entry that decided, if it was one a person wrote. A match in a
    /// downloaded list has only [`lists`](Self::lists).
    pub rule: Option<Rule>,
    /// The ids of all blocklists that hold the name, whatever the verdict.
    pub lists: Vec<Arc<str>>,
}

/// The decision in a [`PolicyMatch`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// Neither list knows the name.
    #[default]
    NoMatch,
    /// Exempt from blocking.
    Allowed,
    /// Blocked.
    Blocked,
}

/// One entry of the allowlist or blocklist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The entry's id.
    pub id: Arc<str>,
    /// Which layer of the configuration it is in.
    pub origin: Origin,
}

/// The two layers of configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    /// The seed file.
    Seed,
    /// A change made while running.
    Runtime,
}

/// How a query ended, as the query log and events show it.
///
/// Metrics know no `Allowed`: such a query counts as answered or cached there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// Answered from the local zone or by resolving, NXDOMAIN included.
    Answered,
    /// Answered by the blocklist, or refused because of a private address.
    /// [`QueryRecord::stage`] says which.
    Blocked,
    /// Matched by an allow rule and then answered, from the cache or by resolving.
    /// [`QueryRecord::cache`] says which. A query that an allow rule matches and
    /// that fails is `Failed`.
    Allowed,
    /// Answered from the cache.
    Cached,
    /// No useful answer: any response code but NOERROR and NXDOMAIN.
    Failed,
}

/// A query on its way through the pipeline.
#[derive(Debug)]
pub struct QueryContext {
    /// The client's address. IPv4-mapped IPv6 addresses are converted to IPv4.
    pub client: IpAddr,
    /// The address at the other end of the socket. The same as `client`
    /// unless a trusted proxy speaks for the client.
    pub peer: IpAddr,
    /// When the query arrived, by the wall clock. For display and sorting only;
    /// the wall clock can jump.
    pub received: SystemTime,
    /// How the query arrived.
    pub transport: Transport,
    /// What was asked.
    pub question: Question,
    /// The request bits that affect the answer.
    pub flags: QueryFlags,
    /// What the allowlist and blocklist stages found.
    pub(super) policy: PolicyMatch,
    /// What the local zone has of an answer whose rest is public.
    pub(super) local_part: Option<Box<Part>>,
    pub(super) cache: Option<CacheLookup>,
    pub(super) upstream: Option<Duration>,
    pub(super) error: Option<AnswerError>,
    started: Instant,
}

impl QueryContext {
    /// Starts the clock on a query that has just been received.
    pub fn new(
        client: IpAddr,
        transport: Transport,
        question: Question,
        flags: QueryFlags,
    ) -> Self {
        let client = client.to_canonical();
        Self {
            client,
            peer: client,
            received: SystemTime::now(),
            transport,
            question,
            flags,
            policy: PolicyMatch::default(),
            local_part: None,
            cache: None,
            upstream: None,
            error: None,
            started: Instant::now(),
        }
    }

    /// Notes that the query came through somebody else.
    pub fn passed_on_by(mut self, peer: IpAddr) -> Self {
        self.peer = peer.to_canonical();
        self
    }

    /// Stops the clock.
    pub(super) fn finish(self, stage: Stage, outcome: Outcome, reply: &Reply) -> QueryRecord {
        QueryRecord {
            list: self.policy.lists.first().cloned(),
            allow: self
                .policy
                .rule
                .as_ref()
                .filter(|_| self.policy.verdict == Verdict::Allowed)
                .map(|rule| Arc::clone(&rule.id)),
            client: self.client,
            peer: self.peer,
            received: self.received,
            transport: self.transport,
            question: self.question,
            flags: self.flags,
            response_code: reply.response_code,
            dnssec: reply.dnssec,
            extended_error: reply.extended_error,
            stage,
            source: match stage {
                Stage::LocalZone => Source::Local,
                Stage::Blocklist | Stage::PrivateAnswers => Source::Policy,
                Stage::Cache => Source::Cache,
                Stage::Resolver => Source::Recursion,
            },
            policy: self.policy,
            outcome,
            cache: self.cache,
            total: self.started.elapsed(),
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
    /// The address at the other end of the socket.
    pub peer: IpAddr,
    /// When the query arrived, by the wall clock.
    pub received: SystemTime,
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
    /// The extended error in the reply. Set even when the client did not use
    /// EDNS and so did not get to see it.
    pub extended_error: Option<ExtendedError>,
    /// The stage that produced the reply.
    pub stage: Stage,
    /// Where the content of the reply came from.
    pub source: Source,
    /// What the allowlist and blocklist found.
    pub policy: PolicyMatch,
    /// The label of the first blocklist that matched. Also set for an allowed name
    /// that would have been blocked, so look at `outcome` to tell them apart.
    pub list: Option<Arc<str>>,
    /// The allow rule that matched, as in `example.com` or `*.example.com`,
    /// whether or not a blocklist holds the name.
    pub allow: Option<Arc<str>>,
    /// How the query ended.
    pub outcome: Outcome,
    /// What the cache did, or `None` if an earlier stage answered: then the query
    /// says nothing about the hit rate.
    pub cache: Option<CacheLookup>,
    /// From receipt of the parsed query to the finished reply. Excludes encoding
    /// and the time the packet spent in the kernel.
    pub total: Duration,
    /// The part of `total` spent in the resolver, or `None` if it was not asked.
    pub upstream: Option<Duration>,
    /// Why the query failed, if resolving is what failed.
    pub error: Option<AnswerError>,
}

/// Everything [`QueryRecord::failure_reason`] can say, so that metrics can show
/// a reason before it first happens.
pub const FAILURE_REASONS: [&str; 11] = [
    "dnssec_bogus",
    "dnssec_expired",
    "dnssec_not_yet_valid",
    "timeout",
    "unreachable",
    "upstream_refused",
    "upstream_failed",
    "limit_exceeded",
    "internal",
    "shed",
    "deadline",
];

impl QueryRecord {
    /// Why the query failed, as a label that never changes its meaning: metrics
    /// use it now, the query log and events will. `None` unless it failed.
    ///
    /// A new reason has to be added to [`FAILURE_REASONS`] as well.
    ///
    /// Finer than the extended error where an operator would act differently.
    pub fn failure_reason(&self) -> Option<&'static str> {
        if self.outcome != Outcome::Failed {
            return None;
        }
        Some(match (&self.error, self.extended_error) {
            (_, Some(ExtendedError::SignatureExpired)) => "dnssec_expired",
            (_, Some(ExtendedError::SignatureNotYetValid)) => "dnssec_not_yet_valid",
            (Some(Resolve(ResolveError::Bogus)), _) => "dnssec_bogus",
            (Some(Resolve(ResolveError::Timeout)), _) => "timeout",
            (Some(Resolve(ResolveError::Unreachable(_))), _) => "unreachable",
            (Some(Resolve(ResolveError::Upstream(ResponseCode::Refused))), _) => "upstream_refused",
            (Some(Resolve(ResolveError::Upstream(_))), _) => "upstream_failed",
            (Some(Resolve(ResolveError::LimitExceeded(_))), _) => "limit_exceeded",
            (Some(Resolve(ResolveError::Internal(_))), _) => "internal",
            (Some(Shed), _) => "shed",
            (Some(Deadline), _) => "deadline",
            // The resolver passed on a failure as if it were an answer.
            (None, _) => "upstream_failed",
        })
    }
}

impl From<&AnswerError> for ExtendedError {
    // No catch-all, so that whoever adds a cause has to choose its code.
    fn from(error: &AnswerError) -> Self {
        match error {
            Resolve(ResolveError::Bogus) => Self::DnssecBogus,
            // What usually uses up the deadline is servers that do not answer.
            Resolve(ResolveError::Timeout | ResolveError::Unreachable(_)) | Deadline => {
                Self::NoReachableAuthority
            }
            Resolve(ResolveError::Upstream(_)) => Self::NetworkError,
            // RFC 8914 has no code for an overloaded server. NotReady (14) is for
            // one that is still starting.
            Resolve(ResolveError::LimitExceeded(_) | ResolveError::Internal(_)) | Shed => {
                Self::Other
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_proto::rr::{DNSClass, RecordType};

    use super::*;

    fn failed(error: impl Into<AnswerError>, extended_error: Option<ExtendedError>) -> QueryRecord {
        let mut context = QueryContext::new(
            IpAddr::V6(Ipv4Addr::new(192, 168, 1, 7).to_ipv6_mapped()),
            Transport::Tcp,
            Question {
                name: "example.com.".parse().unwrap(),
                record_type: RecordType::A,
                class: DNSClass::IN,
            },
            QueryFlags::default(),
        );
        context.error = Some(error.into());
        let reply = Reply {
            extended_error,
            ..Reply::empty(ResponseCode::ServFail)
        };
        context.finish(Stage::Resolver, Outcome::Failed, &reply)
    }

    #[test]
    fn a_record_holds_what_the_query_log_needs() {
        let before = SystemTime::now();
        let record = failed(ResolveError::Timeout, None);
        assert_eq!(record.client, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)));
        assert_eq!(record.peer, record.client);
        assert!(record.received >= before && record.received <= SystemTime::now());
        assert_eq!(record.source, Source::Recursion);
        assert_eq!(record.policy, PolicyMatch::default());
    }

    #[test]
    fn failures_have_stable_reasons() {
        for (error, extended, reason) in [
            (ResolveError::Timeout.into(), None, "timeout"),
            (
                ResolveError::Upstream(ResponseCode::Refused).into(),
                Some(ExtendedError::NetworkError),
                "upstream_refused",
            ),
            (ResolveError::Bogus.into(), None, "dnssec_bogus"),
            (
                ResolveError::Bogus.into(),
                Some(ExtendedError::SignatureExpired),
                "dnssec_expired",
            ),
            (
                ResolveError::LimitExceeded("loop".to_owned()).into(),
                None,
                "limit_exceeded",
            ),
            (Shed, None, "shed"),
            (Deadline, None, "deadline"),
        ] {
            let error: AnswerError = error;
            assert!(FAILURE_REASONS.contains(&reason));
            assert_eq!(failed(error, extended).failure_reason(), Some(reason));
        }
        let mut answered = failed(ResolveError::Timeout, None);
        answered.outcome = Outcome::Answered;
        assert_eq!(answered.failure_reason(), None);
    }
}
