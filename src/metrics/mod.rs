//! Prometheus metrics and the `/metrics` route.
//!
//! | Name | Type | Labels |
//! | --- | --- | --- |
//! | `binnacle_queries_total` | counter | `type`, `rcode`, `outcome` |
//! | `binnacle_query_duration_seconds` | histogram | `outcome` |
//! | `binnacle_upstream_duration_seconds` | histogram | |
//! | `binnacle_cache_lookups_total` | counter | `result` (`hit`, `stale`, `miss`) |
//! | `binnacle_cache_entries` | gauge | |
//!
//! The hit rate is `cache_lookups_total{result="hit"}` over the sum of all
//! results; Prometheus computes rates better than we can.
//!
//! Label values must come from a fixed set. A client chooses the record type, so
//! a type outside `record_type_label`'s list is counted as `other`; otherwise
//! one device could create 65,536 time series.

use std::sync::Arc;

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

use crate::{
    PROJECT_NAME,
    cache::CachingResolver,
    pipeline::{CacheLookup, Outcome, QueryRecord},
};

/// Bucket bounds in seconds: fine enough below a millisecond to see a cached
/// answer, and reaching past the point where a client gives up.
const LATENCY_BUCKETS: [f64; 14] = [
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0, 5.0, 10.0,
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

/// The process's metrics. Shared through an `Arc`; every method takes `&self`.
pub struct Metrics {
    registry: Registry,
    queries: Family<QueryLabels, Counter>,
    query_duration: Family<OutcomeLabel, Histogram>,
    upstream_duration: Histogram,
    cache_lookups: Family<ResultLabel, Counter>,
    cache_entries: Gauge,
    cache: CachingResolver,
}

impl Metrics {
    /// Registers every metric. The cache is asked for its size on each scrape.
    pub fn new(cache: CachingResolver) -> Self {
        let mut registry = Registry::with_prefix(PROJECT_NAME.to_ascii_lowercase());
        let queries = Family::default();
        let query_duration = Family::new_with_constructor(new_histogram as fn() -> Histogram);
        let upstream_duration = new_histogram();
        let cache_lookups = Family::default();
        let cache_entries = Gauge::default();

        registry.register(
            "queries",
            "Queries by record type, response code and outcome",
            queries.clone(),
        );
        registry.register(
            "query_duration_seconds",
            "Time from receiving a query to having its reply",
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
        registry.register(
            "cache_entries",
            "Replies currently in the cache",
            cache_entries.clone(),
        );

        Self {
            registry,
            queries,
            query_duration,
            upstream_duration,
            cache_lookups,
            cache_entries,
            cache,
        }
    }

    /// Counts one finished query.
    pub fn observe(&self, record: &QueryRecord) {
        let outcome = outcome_label(record.outcome);
        self.queries
            .get_or_create(&QueryLabels {
                r#type: record_type_label(record.question.record_type),
                rcode: response_code_label(record.response_code),
                outcome,
            })
            .inc();
        self.query_duration
            .get_or_create(&OutcomeLabel { outcome })
            .observe(record.total.as_secs_f64());
        if let Some(upstream) = record.upstream {
            self.upstream_duration.observe(upstream.as_secs_f64());
        }
        let result = match record.cache {
            CacheLookup::Hit => "hit",
            CacheLookup::Stale => "stale",
            CacheLookup::Miss => "miss",
            CacheLookup::NotConsulted => return,
        };
        self.cache_lookups
            .get_or_create(&ResultLabel { result })
            .inc();
    }

    /// Renders all metrics in the OpenMetrics text format.
    pub fn render(&self) -> Result<String, std::fmt::Error> {
        self.cache_entries
            .set(i64::try_from(self.cache.stats().entries).unwrap_or(i64::MAX));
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

fn outcome_label(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Answered => "answered",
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
        time::Duration,
    };

    use hickory_proto::rr::DNSClass;

    use super::*;
    use crate::{
        dns::{DnssecStatus, QueryFlags, Question},
        pipeline::{Stage, Transport},
    };

    fn empty_cache() -> CachingResolver {
        CachingResolver::new(Arc::new(crate::resolve::Unimplemented))
    }

    fn record(record_type: RecordType) -> QueryRecord {
        QueryRecord {
            client: IpAddr::V4(Ipv4Addr::LOCALHOST),
            transport: Transport::Udp,
            question: Question {
                name: "example.com.".parse().unwrap(),
                record_type,
                class: DNSClass::IN,
            },
            flags: QueryFlags::default(),
            response_code: ResponseCode::ServFail,
            dnssec: DnssecStatus::Unchecked,
            stage: Stage::Resolver,
            outcome: Outcome::Failed,
            cache: CacheLookup::Miss,
            total: Duration::from_millis(3),
            upstream: Some(Duration::from_millis(2)),
            error: None,
        }
    }

    #[test]
    fn a_query_reaches_every_metric() {
        let metrics = Metrics::new(empty_cache());
        metrics.observe(&record(RecordType::A));
        let text = metrics.render().unwrap();
        for line in [
            r#"binnacle_queries_total{type="A",rcode="SERVFAIL",outcome="failed"} 1"#,
            r#"binnacle_query_duration_seconds_count{outcome="failed"} 1"#,
            "binnacle_upstream_duration_seconds_count 1",
            r#"binnacle_cache_lookups_total{result="miss"} 1"#,
            "binnacle_cache_entries 0",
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
}
