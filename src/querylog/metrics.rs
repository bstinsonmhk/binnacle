//! The numbers that say whether the query log and the events work.
//!
//! They exist only while the log or the events are turned on, so that an alert on
//! `query_log_up == 0` does not fire for somebody who wants no log.

use prometheus_client::{
    encoding::EncodeLabelSet,
    metrics::{counter::Counter, family::Family, gauge::Gauge, histogram::Histogram},
    registry::Registry,
};

/// Bucket bounds in seconds: from a batch that only touches memory to an SD card
/// that hangs.
const BATCH_BUCKETS: [f64; 12] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.5, 1.0, 5.0, 30.0,
];

/// Why old queries were deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pruned {
    /// Older than the retention.
    Age,
    /// The log was too large.
    Size,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
struct PrunedLabel {
    reason: &'static str,
}

/// Metrics of the SQLite log.
#[derive(Clone)]
pub struct LogMetrics {
    /// Whether the last attempt to use the database worked: 1 or 0.
    pub up: Gauge,
    /// Queries stored.
    pub written: Counter,
    /// Queries that will never be stored.
    pub dropped: Counter,
    /// Failed attempts to open, write or prune.
    pub errors: Counter,
    /// Time per batch.
    pub batch_duration: Histogram,
    /// Size of the database and its write-ahead log.
    pub size: Gauge,
    /// Age of the oldest query in the log.
    pub oldest_age: Gauge,
    pruned: Family<PrunedLabel, Counter>,
}

impl LogMetrics {
    /// Creates the metrics and registers them.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self {
            up: Gauge::default(),
            written: Counter::default(),
            dropped: Counter::default(),
            errors: Counter::default(),
            batch_duration: Histogram::new(BATCH_BUCKETS),
            size: Gauge::default(),
            oldest_age: Gauge::default(),
            pruned: Family::default(),
        };
        for reason in [Pruned::Age, Pruned::Size] {
            metrics.prune(reason, 0);
        }
        registry.register(
            "query_log_up",
            "1 if the query log could be used the last time it was tried, 0 if not",
            metrics.up.clone(),
        );
        registry.register(
            "query_log_rows_written",
            "Queries stored in the query log",
            metrics.written.clone(),
        );
        registry.register(
            "query_log_dropped",
            "Queries missing from the query log because it was too slow or could not be written",
            metrics.dropped.clone(),
        );
        registry.register(
            "query_log_write_errors",
            "Failed attempts to open, write or prune the query log",
            metrics.errors.clone(),
        );
        registry.register(
            "query_log_batch_duration_seconds",
            "Time to store one batch of queries",
            metrics.batch_duration.clone(),
        );
        registry.register(
            "query_log_size_bytes",
            "Size of all files of the query log, a damaged one that was set aside included",
            metrics.size.clone(),
        );
        registry.register(
            "query_log_oldest_row_age_seconds",
            "Age of the oldest query in the query log, 0 if it is empty",
            metrics.oldest_age.clone(),
        );
        registry.register(
            "query_log_pruned_rows",
            "Queries deleted from the query log because of their age or its size",
            metrics.pruned.clone(),
        );
        metrics
    }

    /// Counts deleted queries.
    pub fn prune(&self, reason: Pruned, rows: u64) {
        let reason = match reason {
            Pruned::Age => "age",
            Pruned::Size => "size",
        };
        self.pruned
            .get_or_create(&PrunedLabel { reason })
            .inc_by(rows);
    }
}

/// Metrics of the events on stdout.
#[derive(Clone)]
pub struct EventMetrics {
    /// Events printed.
    pub written: Counter,
    /// Events that will never be printed.
    pub dropped: Counter,
    /// Failed writes.
    pub errors: Counter,
}

impl EventMetrics {
    /// Creates the metrics and registers them.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self {
            written: Counter::default(),
            dropped: Counter::default(),
            errors: Counter::default(),
        };
        registry.register(
            "query_events_written",
            "Query events printed on stdout",
            metrics.written.clone(),
        );
        registry.register(
            "query_events_dropped",
            "Query events not printed because stdout was too slow or failed",
            metrics.dropped.clone(),
        );
        registry.register(
            "query_events_write_errors",
            "Failed writes to stdout",
            metrics.errors.clone(),
        );
        metrics
    }
}
