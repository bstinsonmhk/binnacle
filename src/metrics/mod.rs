//! Prometheus metrics and the `/metrics` route.
//!
//! | Name | Type | Labels |
//! | --- | --- | --- |
//! | `binnacle_queries_total` | counter | `type`, `rcode`, `outcome` |
//! | `binnacle_query_failures_total` | counter | `reason` |
//! | `binnacle_requests_rejected_total` | counter | `reason` |
//! | `binnacle_tcp_connections_rejected_total` | counter | `reason` |
//! | `binnacle_dot_up` | gauge, only if DNS over TLS is wanted | |
//! | `binnacle_query_duration_seconds` | histogram | `outcome` |
//! | `binnacle_upstream_duration_seconds` | histogram | |
//! | `binnacle_cache_lookups_total` | counter | `result` (`hit`, `stale`, `miss`, `remembered_failure`) |
//! | `binnacle_cache_entries` | gauge | |
//! | `binnacle_cache_bytes` | gauge | |
//! | `binnacle_cache_evictions_total` | counter | |
//! | `binnacle_cache_prefetches_total` | counter | |
//! | `binnacle_cache_remembered_failures_total` | counter | |
//! | `binnacle_resolutions_in_flight` | gauge | |
//! | `binnacle_resolutions_coalesced_total` | counter | |
//! | `binnacle_resolutions_shed_total` | counter | |
//! | `binnacle_resolutions_shed_over_share_total` | counter | |
//! | `binnacle_resolution_deadline_timeouts_total` | counter | |
//! | `binnacle_resolution_limits_reached_total` | counter | |
//! | `binnacle_resolution_second_attempts_total` | counter | |
//! | `binnacle_upstream_queries_total` | counter | |
//! | `binnacle_upstream_timeouts_total` | counter | |
//! | `binnacle_upstream_refusals_total` | counter | |
//! | `binnacle_upstream_servers_skipped_total` | counter | |
//!
//! The ones about blocking are in the module `blocking`, and those about the seed file
//! in `seed`.
//!
//! Every DNS request that arrives is counted once, in `queries_total` if it went
//! through the pipeline and in `requests_rejected_total` if it did not.
//!
//! The hit rate is `cache_lookups_total{result="hit"}` over the sum of all
//! results; Prometheus computes rates better than we can.
//!
//! Label values must come from a fixed set. A client chooses the record type, so
//! a type outside `record_type_label`'s list is counted as `other`; otherwise
//! one device could create 65,536 time series. Never add a label for the client,
//! the name or the upstream server.

mod blocking;
mod seed;

use std::sync::{Arc, atomic::Ordering::Relaxed};

use axum::{
    Router,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use hickory_proto::{op::ResponseCode, rr::RecordType};
use prometheus_client::{
    encoding::{EncodeLabelSet, text::encode},
    metrics::{counter::Counter, family::Family, gauge::Gauge, histogram::Histogram},
    registry::Registry,
};

pub use self::seed::SeedMetrics;
use crate::{
    PROJECT_NAME,
    block::Blocklists,
    cache::{CacheLookup, CacheStats, CachingResolver},
    pipeline::{FAILURE_REASONS, Outcome, QueryRecord, Stage},
};

/// Bucket bounds in seconds: fine enough below a millisecond to see a cached
/// answer, and reaching past the point where a client gives up.
const LATENCY_BUCKETS: [f64; 17] = [
    0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05,
    0.1, 0.25, 1.0, 5.0, 10.0,
];

/// Picks one number from the cache's statistics.
type Statistic = fn(&CacheStats) -> u64;

/// Sizes that the cache keeps: name, help and value.
const CACHE_GAUGES: [(&str, &str, Statistic); 3] = [
    ("cache_entries", "Replies currently in the cache", |stats| {
        stats.entries
    }),
    (
        "cache_bytes",
        "Estimated memory used by the replies in the cache",
        |stats| stats.bytes,
    ),
    (
        "resolutions_in_flight",
        "Resolutions currently in progress",
        |stats| stats.in_flight,
    ),
];

/// Counters that the cache keeps, for itself and for the resolver, whose numbers
/// are added when a resolution ends. The cache's hits, stale answers and misses
/// are left out, because `cache_lookups` counts them.
const CACHE_COUNTERS: [(&str, &str, Statistic); 13] = [
    (
        "cache_evictions",
        "Replies removed from the cache, or not stored, for lack of space",
        |stats| stats.evictions,
    ),
    (
        "cache_prefetches",
        "Replies resolved again before they expired",
        |stats| stats.prefetches,
    ),
    (
        "cache_remembered_failures",
        "Queries not resolved because the same question failed moments ago",
        |stats| stats.remembered_failures,
    ),
    (
        "resolutions_coalesced",
        "Queries that joined a resolution already in progress",
        |stats| stats.coalesced,
    ),
    (
        "resolutions_shed",
        "Queries refused because too many were being resolved or waiting",
        |stats| stats.shed,
    ),
    (
        "resolutions_shed_over_share",
        "The part of resolutions_shed where one client had used up its share",
        |stats| stats.shed_over_share,
    ),
    (
        "resolution_deadline_timeouts",
        "Resolutions abandoned because they took too long",
        |stats| stats.deadline_timeouts,
    ),
    (
        "resolution_limits_reached",
        "Resolutions given up because they cost too much: queries, nested zones or records",
        |stats| stats.resolver.limits_reached,
    ),
    (
        "resolution_second_attempts",
        "Resolutions tried again with less demanding rules for name servers",
        |stats| stats.resolver.second_attempts,
    ),
    (
        "upstream_queries",
        "Queries sent to name servers",
        |stats| stats.resolver.queries,
    ),
    (
        "upstream_timeouts",
        "Queries and connections that name servers did not answer in time",
        |stats| stats.resolver.timeouts,
    ),
    (
        "upstream_refusals",
        "Replies in which a name server refused or failed the query",
        |stats| stats.resolver.refusals,
    ),
    (
        "upstream_servers_skipped",
        "Times a name server was not asked because it was silent recently",
        |stats| stats.resolver.servers_skipped,
    ),
];

#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
struct QueryLabels {
    r#type: &'static str,
    rcode: &'static str,
    outcome: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
struct OutcomeLabel {
    outcome: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
struct ResultLabel {
    result: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
struct ReasonLabel {
    reason: &'static str,
}

/// Why a DNS request did not reach the pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// The client is not on the access list.
    ClientNotAllowed,
    /// Not a readable request with one question, or from an impossible address.
    Malformed,
    /// It was a response.
    NotAQuery,
    /// An operation other than QUERY.
    OpCode,
    /// An EDNS version we do not know.
    EdnsVersion,
    /// A class other than IN.
    Class,
    /// A type that is a request for something else, such as a zone transfer.
    RecordType,
    /// The client did not ask for recursion.
    NoRecursion,
    /// An ANY query, which gets a minimal answer instead of a lookup.
    Any,
    /// Too many queries in progress over UDP or HTTPS, in total or for this client.
    Overloaded,
}

impl Rejection {
    const ALL: [Self; 10] = [
        Self::ClientNotAllowed,
        Self::Malformed,
        Self::NotAQuery,
        Self::OpCode,
        Self::EdnsVersion,
        Self::Class,
        Self::RecordType,
        Self::NoRecursion,
        Self::Any,
        Self::Overloaded,
    ];

    fn label(self) -> ReasonLabel {
        let reason = match self {
            Self::ClientNotAllowed => "client_not_allowed",
            Self::Malformed => "malformed",
            Self::NotAQuery => "not_a_query",
            Self::OpCode => "opcode",
            Self::EdnsVersion => "edns_version",
            Self::Class => "class",
            Self::RecordType => "type",
            Self::NoRecursion => "no_recursion",
            Self::Any => "any",
            Self::Overloaded => "overloaded",
        };
        ReasonLabel { reason }
    }
}

/// Why a TCP connection for DNS was closed at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpRejection {
    /// The client is not on the access list.
    ClientNotAllowed,
    /// Too many connections in total.
    TooMany,
    /// Too many connections from this client.
    TooManyFromClient,
}

impl TcpRejection {
    const ALL: [Self; 3] = [
        Self::ClientNotAllowed,
        Self::TooMany,
        Self::TooManyFromClient,
    ];

    fn label(self) -> ReasonLabel {
        let reason = match self {
            Self::ClientNotAllowed => "client_not_allowed",
            Self::TooMany => "too_many",
            Self::TooManyFromClient => "too_many_from_client",
        };
        ReasonLabel { reason }
    }
}

/// The process's metrics. Shared through an `Arc`; every method takes `&self`.
pub struct Metrics {
    registry: Registry,
    queries: Family<QueryLabels, Counter>,
    query_failures: Family<ReasonLabel, Counter>,
    requests_rejected: Family<ReasonLabel, Counter>,
    connections_rejected: Family<ReasonLabel, Counter>,
    query_duration: Family<OutcomeLabel, Histogram>,
    upstream_duration: Histogram,
    cache_lookups: Family<ResultLabel, Counter>,
    cache_gauges: [(Gauge, Statistic); CACHE_GAUGES.len()],
    cache_counters: [(Counter, Statistic); CACHE_COUNTERS.len()],
    cache: CachingResolver,
    private_answers_refused: Counter,
    blocking: blocking::BlockingMetrics,
}

impl Metrics {
    /// Registers every metric. The cache is asked for its statistics on each
    /// scrape.
    pub fn new(cache: CachingResolver) -> Self {
        let mut registry = Registry::with_prefix(PROJECT_NAME.to_ascii_lowercase());
        let queries = Family::default();
        let query_failures = Family::<ReasonLabel, Counter>::default();
        let requests_rejected = Family::<ReasonLabel, Counter>::default();
        let connections_rejected = Family::<ReasonLabel, Counter>::default();
        // These start at zero rather than appearing with the first event, because
        // Prometheus cannot see a counter's first step otherwise.
        for reason in FAILURE_REASONS {
            drop(query_failures.get_or_create(&ReasonLabel { reason }));
        }
        for rejection in Rejection::ALL {
            drop(requests_rejected.get_or_create(&rejection.label()));
        }
        for rejection in TcpRejection::ALL {
            drop(connections_rejected.get_or_create(&rejection.label()));
        }
        let query_duration = Family::new_with_constructor(new_histogram as fn() -> Histogram);
        let upstream_duration = new_histogram();
        let cache_lookups = Family::default();

        registry.register(
            "queries",
            "Queries by record type, response code and outcome",
            queries.clone(),
        );
        registry.register(
            "query_failures",
            "Queries with the outcome failed, by reason",
            query_failures.clone(),
        );
        registry.register(
            "requests_rejected",
            "DNS requests that were not looked up, by reason",
            requests_rejected.clone(),
        );
        registry.register(
            "tcp_connections_rejected",
            "TCP connections for DNS that were closed at once, by reason",
            connections_rejected.clone(),
        );
        registry.register(
            "query_duration_seconds",
            "Time from having read a query to having its reply. Leaves out waiting in the \
             socket, reading, writing and sending, so clients see more",
            query_duration.clone(),
        );
        registry.register(
            "upstream_duration_seconds",
            "Time spent resolving queries that no earlier stage answered",
            upstream_duration.clone(),
        );
        registry.register(
            "cache_lookups",
            "Cache lookups by result",
            cache_lookups.clone(),
        );
        let cache_gauges = CACHE_GAUGES.map(|(name, help, statistic)| {
            let gauge = Gauge::default();
            registry.register(name, help, gauge.clone());
            (gauge, statistic)
        });
        let cache_counters = CACHE_COUNTERS.map(|(name, help, statistic)| {
            let counter = Counter::default();
            registry.register(name, help, counter.clone());
            (counter, statistic)
        });

        let private_answers_refused = Counter::default();
        registry.register(
            "private_answers_refused",
            "Public answers that were refused because they had a private address (protection \
             against DNS rebinding)",
            private_answers_refused.clone(),
        );
        let blocking = blocking::BlockingMetrics::new(&mut registry);

        Self {
            registry,
            queries,
            query_failures,
            requests_rejected,
            connections_rejected,
            query_duration,
            upstream_duration,
            cache_lookups,
            cache_gauges,
            cache_counters,
            cache,
            private_answers_refused,
            blocking,
        }
    }

    /// Reports on these blocklists too.
    pub fn with_blocklists(self, lists: Arc<Blocklists>) -> Self {
        self.blocking.watch(lists);
        self
    }

    /// Reports on these blocklists from now on, instead of those before.
    pub fn watch_blocklists(&self, lists: Arc<Blocklists>) {
        self.blocking.watch(lists);
    }

    /// For parts of the server that register metrics of their own at startup.
    pub fn registry_mut(&mut self) -> &mut Registry {
        &mut self.registry
    }

    /// Adds the gauge that says whether DNS over TLS is served. Only for a server that
    /// is meant to, so that 0 always means trouble.
    pub fn dot_up(&mut self) -> Gauge {
        let gauge = Gauge::default();
        self.registry.register(
            "dot_up",
            "Whether DNS over TLS is served. 0 means that its certificate cannot be used",
            gauge.clone(),
        );
        gauge
    }

    /// Counts one finished query.
    pub fn observe(&self, record: &QueryRecord) {
        self.blocking.observe(record);
        if record.stage == Stage::PrivateAnswers {
            self.private_answers_refused.inc();
        }
        let outcome = outcome_label(record);
        self.queries
            .get_or_create(&QueryLabels {
                r#type: record_type_label(record.question.record_type),
                rcode: response_code_label(record.response_code),
                outcome,
            })
            .inc();
        if let Some(reason) = record.failure_reason() {
            self.query_failures
                .get_or_create(&ReasonLabel { reason })
                .inc();
        }
        self.query_duration
            .get_or_create(&OutcomeLabel { outcome })
            .observe(record.total.as_secs_f64());
        if let Some(upstream) = record.upstream {
            self.upstream_duration.observe(upstream.as_secs_f64());
        }
        let Some(lookup) = record.cache else {
            return;
        };
        let result = match lookup {
            CacheLookup::Hit => "hit",
            CacheLookup::Stale => "stale",
            CacheLookup::Miss => "miss",
            CacheLookup::RememberedFailure => "remembered_failure",
        };
        self.cache_lookups
            .get_or_create(&ResultLabel { result })
            .inc();
    }

    /// Counts one DNS request that did not reach the pipeline.
    pub fn reject(&self, rejection: Rejection) {
        self.requests_rejected
            .get_or_create(&rejection.label())
            .inc();
    }

    /// Counts one TCP connection that was closed at once.
    pub fn reject_connection(&self, rejection: TcpRejection) {
        self.connections_rejected
            .get_or_create(&rejection.label())
            .inc();
    }

    /// Renders all metrics in the OpenMetrics text format.
    pub fn render(&self) -> Result<String, std::fmt::Error> {
        let stats = self.cache.stats();
        for (gauge, statistic) in &self.cache_gauges {
            gauge.set(i64::try_from(statistic(&stats)).unwrap_or(i64::MAX));
        }
        for (counter, statistic) in &self.cache_counters {
            // Never backwards, even if two scrapes overlap.
            counter.inner().fetch_max(statistic(&stats), Relaxed);
        }
        self.blocking.update();
        let mut text = String::new();
        encode(&mut text, &self.registry)?;
        Ok(text)
    }
}

/// The routes this module serves.
pub fn router(metrics: Arc<Metrics>) -> Router {
    Router::new()
        .route("/metrics", get(serve))
        .with_state(metrics)
}

async fn serve(State(metrics): State<Arc<Metrics>>) -> Response {
    match metrics.render() {
        Ok(text) => (
            [(
                header::CONTENT_TYPE,
                "application/openmetrics-text; version=1.0.0; charset=utf-8",
            )],
            text,
        )
            .into_response(),
        Err(error) => {
            tracing::error!(%error, "cannot render metrics");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

fn new_histogram() -> Histogram {
    Histogram::new(LATENCY_BUCKETS)
}

fn outcome_label(record: &QueryRecord) -> &'static str {
    match record.outcome {
        // An allow does not change how a query is answered, and dashboards that add
        // up these labels should not have to know about it.
        Outcome::Allowed if record.stage == Stage::Cache => "cached",
        Outcome::Answered | Outcome::Allowed => "answered",
        Outcome::Blocked => "blocked",
        Outcome::Cached => "cached",
        Outcome::Failed => "failed",
    }
}

fn record_type_label(record_type: RecordType) -> &'static str {
    match record_type {
        RecordType::A => "A",
        RecordType::AAAA => "AAAA",
        RecordType::ANY => "ANY",
        RecordType::CAA => "CAA",
        RecordType::CNAME => "CNAME",
        RecordType::DNSKEY => "DNSKEY",
        RecordType::DS => "DS",
        RecordType::HTTPS => "HTTPS",
        RecordType::MX => "MX",
        RecordType::NS => "NS",
        RecordType::PTR => "PTR",
        RecordType::SOA => "SOA",
        RecordType::SRV => "SRV",
        RecordType::SVCB => "SVCB",
        RecordType::TXT => "TXT",
        _ => "other",
    }
}

fn response_code_label(response_code: ResponseCode) -> &'static str {
    match response_code {
        ResponseCode::NoError => "NOERROR",
        ResponseCode::FormErr => "FORMERR",
        ResponseCode::ServFail => "SERVFAIL",
        ResponseCode::NXDomain => "NXDOMAIN",
        ResponseCode::NotImp => "NOTIMP",
        ResponseCode::Refused => "REFUSED",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr},
        time::{Duration, Instant, SystemTime},
    };

    use hickory_proto::rr::{DNSClass, RData, Record, rdata::A};

    use super::*;
    use crate::{
        dns::{DnssecStatus, QueryFlags, Question, Reply},
        pipeline::{PolicyMatch, Source, Transport},
        resolve::ResolveError,
    };

    fn empty_cache() -> CachingResolver {
        CachingResolver::new(Arc::new(crate::resolve::Unimplemented))
    }

    fn record(record_type: RecordType) -> QueryRecord {
        QueryRecord {
            client: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer: IpAddr::V4(Ipv4Addr::LOCALHOST),
            received: SystemTime::now(),
            transport: Transport::Udp,
            question: Question {
                name: "example.com.".parse().unwrap(),
                record_type,
                class: DNSClass::IN,
            },
            flags: QueryFlags::default(),
            response_code: ResponseCode::ServFail,
            dnssec: DnssecStatus::Unchecked,
            extended_error: None,
            stage: Stage::Resolver,
            source: Source::Recursion,
            policy: PolicyMatch::default(),
            list: None,
            allow: None,
            outcome: Outcome::Failed,
            cache: Some(CacheLookup::Miss),
            total: Duration::from_millis(3),
            upstream: Some(Duration::from_millis(2)),
            error: Some(ResolveError::Timeout.into()),
        }
    }

    #[test]
    fn a_query_reaches_every_metric() {
        let metrics = Metrics::new(empty_cache());
        metrics.observe(&record(RecordType::A));
        let text = metrics.render().unwrap();
        for line in [
            r#"binnacle_queries_total{type="A",rcode="SERVFAIL",outcome="failed"} 1"#,
            r#"binnacle_query_failures_total{reason="timeout"} 1"#,
            r#"binnacle_query_duration_seconds_count{outcome="failed"} 1"#,
            "binnacle_upstream_duration_seconds_count 1",
            r#"binnacle_cache_lookups_total{result="miss"} 1"#,
            "binnacle_cache_entries 0",
            "binnacle_cache_bytes 0",
            "binnacle_cache_evictions_total 0",
            "binnacle_cache_prefetches_total 0",
            "binnacle_cache_remembered_failures_total 0",
            "binnacle_resolutions_in_flight 0",
            "binnacle_resolutions_coalesced_total 0",
            "binnacle_resolutions_shed_total 0",
            "binnacle_resolutions_shed_over_share_total 0",
            "binnacle_resolution_deadline_timeouts_total 0",
            "binnacle_resolution_limits_reached_total 0",
            "binnacle_resolution_second_attempts_total 0",
            "binnacle_upstream_queries_total 0",
            "binnacle_upstream_timeouts_total 0",
            "binnacle_upstream_refusals_total 0",
            "binnacle_upstream_servers_skipped_total 0",
        ] {
            assert!(text.lines().any(|l| l == line), "no {line:?} in:\n{text}");
        }
    }

    /// Every statistic is distinct here, so that a mix-up would show.
    #[tokio::test(start_paused = true)]
    async fn the_statistics_of_the_cache_are_exported() {
        use crate::resolve;

        /// Answers names under "good" and never finishes any other.
        struct Partial;

        #[async_trait::async_trait]
        impl resolve::Resolver for Partial {
            async fn resolve(
                &self,
                question: &Question,
                stats: &Arc<resolve::ResolveStats>,
            ) -> Result<Reply, ResolveError> {
                stats.add(resolve::ResolveCounts {
                    queries: 1,
                    timeouts: 2,
                    refusals: 3,
                    servers_skipped: 4,
                    second_attempts: 5,
                    limits_reached: 6,
                });
                let name = question.name.to_string();
                if !name.ends_with("good.") {
                    std::future::pending::<()>().await;
                }
                let data = RData::A(A::new(192, 0, 2, 1));
                let mut reply = Reply::empty(ResponseCode::NoError);
                reply.answers = vec![Record::from_rdata(name.parse().unwrap(), 300, data)];
                Ok(reply)
            }
        }

        let cache = CachingResolver::new(Arc::new(Partial));
        let metrics = Metrics::new(cache.clone());
        // Clients with 64 questions each, so that nobody goes over their share.
        let ask = |name: String, index: u32| {
            let client = IpAddr::from(Ipv4Addr::from_bits(index / 64)).into();
            let cache = cache.clone();
            let question = Question {
                name: name.parse().unwrap(),
                record_type: RecordType::A,
                class: DNSClass::IN,
            };
            tokio::spawn(async move { cache.answer(&question, client, Instant::now()).await })
        };
        let soon = || tokio::time::sleep(Duration::from_millis(1));
        let value = |series: &str| -> u64 {
            let text = metrics.render().unwrap();
            let line = text.lines().find_map(|line| line.strip_prefix(series));
            line.unwrap().trim().parse().unwrap()
        };

        ask("www.good.".to_owned(), 0).await.unwrap();
        let mut waiting: Vec<_> = (0..256)
            .map(|index| ask(format!("x{index}.stuck."), index))
            .collect();
        soon().await;
        // Three join, two are turned away.
        waiting.extend((0..3).map(|index| ask(format!("x{index}.stuck."), index)));
        for index in 0..2 {
            ask(format!("y{index}.stuck."), index * 1000).await.unwrap();
        }
        soon().await;
        assert_eq!(value("binnacle_cache_entries "), 1);
        assert!(value("binnacle_cache_bytes ") > 500);
        assert_eq!(value("binnacle_resolutions_in_flight "), 256);

        for query in waiting {
            query.await.unwrap();
        }
        for _ in 0..4 {
            ask("x0.stuck.".to_owned(), 0).await.unwrap();
        }
        // Rendering again must not add anything up.
        for _ in 0..2 {
            assert_eq!(value("binnacle_resolutions_in_flight "), 0);
            assert_eq!(value("binnacle_resolutions_coalesced_total "), 3);
            assert_eq!(value("binnacle_resolutions_shed_total "), 2);
            let timeouts = value("binnacle_resolution_deadline_timeouts_total ");
            assert_eq!(timeouts, 256);
            let remembered = value("binnacle_cache_remembered_failures_total ");
            assert_eq!(remembered, 4);
            for (each, name) in [
                (1, "upstream_queries"),
                (2, "upstream_timeouts"),
                (3, "upstream_refusals"),
                (4, "upstream_servers_skipped"),
                (5, "resolution_second_attempts"),
                (6, "resolution_limits_reached"),
            ] {
                // 256 resolutions that timed out, and one that did not.
                assert_eq!(value(&format!("binnacle_{name}_total ")), each * 257);
            }
        }
    }

    #[test]
    fn a_remembered_failure_does_not_count_as_a_hit_or_as_upstream_time() {
        let metrics = Metrics::new(empty_cache());
        metrics.observe(&QueryRecord {
            cache: Some(CacheLookup::RememberedFailure),
            upstream: None,
            ..record(RecordType::A)
        });
        let text = metrics.render().unwrap();
        for line in [
            r#"binnacle_query_failures_total{reason="timeout"} 1"#,
            r#"binnacle_cache_lookups_total{result="remembered_failure"} 1"#,
            "binnacle_upstream_duration_seconds_count 0",
        ] {
            assert!(text.lines().any(|l| l == line), "no {line:?} in:\n{text}");
        }
        assert!(!text.contains(r#"result="hit""#), "{text}");
    }

    #[test]
    fn rejections_are_counted_from_zero() {
        let metrics = Metrics::new(empty_cache());
        metrics.reject(Rejection::Malformed);
        metrics.reject_connection(TcpRejection::TooMany);
        let text = metrics.render().unwrap();
        for line in [
            r#"binnacle_requests_rejected_total{reason="malformed"} 1"#,
            r#"binnacle_requests_rejected_total{reason="overloaded"} 0"#,
            r#"binnacle_tcp_connections_rejected_total{reason="too_many"} 1"#,
            r#"binnacle_tcp_connections_rejected_total{reason="client_not_allowed"} 0"#,
        ] {
            assert!(text.lines().any(|l| l == line), "no {line:?} in:\n{text}");
        }
    }

    #[test]
    fn client_chosen_record_types_cannot_multiply_series() {
        let metrics = Metrics::new(empty_cache());
        for code in 60_000..60_100 {
            metrics.observe(&record(RecordType::Unknown(code)));
        }
        let text = metrics.render().unwrap();
        let series = text
            .lines()
            .filter(|line| line.starts_with("binnacle_queries_total"))
            .count();
        assert_eq!(series, 1, "{text}");
    }

    /// Dashboards are written against these words, so changing one is a
    /// decision, not a refactoring.
    #[test]
    fn labels_are_the_documented_words() {
        for (outcome, stage, label) in [
            (Outcome::Answered, Stage::Resolver, "answered"),
            (Outcome::Blocked, Stage::Blocklist, "blocked"),
            (Outcome::Cached, Stage::Cache, "cached"),
            (Outcome::Failed, Stage::Resolver, "failed"),
            // No label of its own.
            (Outcome::Allowed, Stage::Resolver, "answered"),
            (Outcome::Allowed, Stage::Cache, "cached"),
        ] {
            let record = QueryRecord {
                stage,
                outcome,
                ..record(RecordType::A)
            };
            assert_eq!(outcome_label(&record), label);
        }
        for code in 0..24 {
            let code = ResponseCode::from(code >> 4, code & 15);
            let label = response_code_label(code);
            let expected = match u16::from(code) {
                0 => "NOERROR",
                1 => "FORMERR",
                2 => "SERVFAIL",
                3 => "NXDOMAIN",
                4 => "NOTIMP",
                5 => "REFUSED",
                _ => "other",
            };
            assert_eq!(label, expected);
        }
        for name in [
            "A", "AAAA", "ANY", "CAA", "CNAME", "DNSKEY", "DS", "HTTPS", "MX", "NS", "PTR", "SOA",
            "SRV", "SVCB", "TXT",
        ] {
            assert_eq!(record_type_label(name.parse().unwrap()), name);
        }
        assert_eq!(record_type_label(RecordType::NULL), "other");
    }

    #[test]
    fn lookups_are_counted_by_result_and_only_when_the_cache_was_asked() {
        let metrics = Metrics::new(empty_cache());
        for (cache, times) in [
            (Some(CacheLookup::Hit), 1),
            (Some(CacheLookup::Stale), 2),
            (Some(CacheLookup::Miss), 3),
            (None, 4),
        ] {
            for _ in 0..times {
                metrics.observe(&QueryRecord {
                    cache,
                    upstream: None,
                    ..record(RecordType::A)
                });
            }
        }
        let text = metrics.render().unwrap();
        for (result, count) in [("hit", 1), ("stale", 2), ("miss", 3)] {
            let line = format!(r#"binnacle_cache_lookups_total{{result="{result}"}} {count}"#);
            assert!(text.lines().any(|l| l == line), "no {line:?} in:\n{text}");
        }
        assert_eq!(text.matches("binnacle_cache_lookups_total{").count(), 3);
        // A query that did not wait for the resolver is not an upstream sample.
        let none = "binnacle_upstream_duration_seconds_count 0";
        assert!(text.lines().any(|l| l == none), "{text}");
    }

    #[test]
    fn failures_are_counted_from_zero() {
        let text = Metrics::new(empty_cache()).render().unwrap();
        for reason in FAILURE_REASONS {
            let line = format!(r#"binnacle_query_failures_total{{reason="{reason}"}} 0"#);
            assert!(text.lines().any(|l| l == line), "no {line:?} in:\n{text}");
        }
    }
}
