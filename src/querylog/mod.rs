//! What happened to each query: a searchable log in SQLite, and JSON events on
//! stdout.
//!
//! ```text
//! edge ──try_send──▶ queue ──▶ thread "query-log" ──▶ SQLite ◀── LogReader
//!      └─try_send──▶ queue ──▶ thread "query-events" ──▶ stdout
//! ```
//!
//! DNS never waits for either. A [`QuerySink`] puts the record into a bounded
//! queue and returns; if the queue is full because the disk or the reader of
//! stdout is slow, the record is dropped and counted. Everything slow, turning
//! names into text included, happens on the two threads.
//!
//! The log is best effort by design. What is lost, and when:
//!
//! - The process is killed: the queries of the last few seconds
//!   (`writer::BATCH_TIME`), which were not written yet.
//! - The power fails: also what the kernel had not written. The database stays
//!   intact; see `schema` for why that trade is made.
//! - The disk is full or fails: everything until it works again, except for what
//!   fits into the queue.
//!
//! Names in the log are text that any device on the network can choose. They reach
//! SQLite only as parameters, their length is bounded by the protocol, and `text`
//! turns every odd byte into an escape. Whoever displays them still has to escape
//! them for the place where they appear.

mod events;
mod metrics;
mod read;
mod schema;
mod store;
#[cfg(test)]
mod testing;
mod text;
mod worker;
mod writer;

use std::{
    fs,
    hash::{BuildHasher, Hasher, RandomState},
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use prometheus_client::registry::Registry;

pub use self::read::{Cursor, LogEntry, LogReader, MAX_LIMIT, NameFilter, Page, ReadError, Search};
use self::{
    metrics::{EventMetrics, LogMetrics},
    store::Limits,
    worker::{QUEUE_CAPACITY, Queue, Worker},
    writer::Settings,
};
use crate::{config::QueryLogConfig, pipeline::QueryRecord};

/// The file in the state directory that holds the log.
pub const FILE_NAME: &str = "query-log.sqlite3";

/// Receives every finished query.
pub trait QuerySink: Send + Sync + 'static {
    /// Takes note of a query. Called before its response is sent, so this must
    /// never wait: a sink that cannot keep up drops the record and counts it.
    fn record(&self, record: QueryRecord);
}

/// Forgets every query.
#[derive(Clone, Copy, Debug)]
pub struct NoSink;

impl QuerySink for NoSink {
    fn record(&self, _record: QueryRecord) {}
}

/// This process, as the log and the events name it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Run {
    /// The name that the operator, or the machine, gave this instance.
    instance: String,
    /// Different for every start of every instance.
    token: String,
}

impl Run {
    fn new(instance: String) -> Self {
        // The standard library's hash maps need keys from the system's random
        // numbers. Their hash of nothing is as random, and saves a dependency.
        let random = RandomState::new().build_hasher().finish();
        Self {
            instance,
            token: format!("{random:016x}"),
        }
    }

    /// The id of a query, unique among all instances.
    fn event_id(&self, sequence: u64) -> String {
        format!("{}-{sequence}", self.token)
    }
}

/// A finished query with its number.
struct Event {
    /// Counts the queries of this process, from 0.
    sequence: u64,
    record: QueryRecord,
}

/// Numbers each query once, so that it has the same id everywhere, and passes it
/// on.
struct Numbered {
    next: AtomicU64,
    queues: Vec<Queue>,
}

impl QuerySink for Numbered {
    fn record(&self, record: QueryRecord) {
        let sequence = self.next.fetch_add(1, Relaxed);
        let event = Arc::new(Event { sequence, record });
        for queue in &self.queues {
            queue.push(Arc::clone(&event));
        }
    }
}

/// What to call an instance that nobody named: the host name, which in Kubernetes
/// is the name of the pod.
fn host_name() -> String {
    let name = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    match name.trim() {
        "" => "unknown".to_owned(),
        name => name.to_owned(),
    }
}

/// The running log and events, whichever are turned on.
pub struct QueryLogs {
    sink: Arc<dyn QuerySink>,
    workers: Vec<Worker>,
}

impl QueryLogs {
    /// Where to send finished queries.
    pub fn sink(&self) -> Arc<dyn QuerySink> {
        Arc::clone(&self.sink)
    }

    /// Writes what is still queued and stops, waiting no longer than `within`.
    /// Returns whether that was enough. Queries recorded from now on are dropped.
    pub async fn stop(self, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        // Tell all of them first, so that they finish at the same time.
        let stopping: Vec<_> = self.workers.into_iter().map(Worker::stop).collect();
        let mut finished = true;
        for (name, done) in stopping {
            if tokio::time::timeout_at(deadline, done).await.is_err() {
                tracing::warn!("{name} did not finish in time; its last queries may be lost");
                finished = false;
            }
        }
        finished
    }
}

/// Starts the log and the events that the configuration asks for.
///
/// Never fails: a server that cannot keep its log still has to answer. What goes
/// wrong is logged, shows in the metrics, and is tried again.
pub fn start(
    instance: Option<&str>,
    state_dir: Option<&Path>,
    config: &QueryLogConfig,
    registry: &mut Registry,
) -> QueryLogs {
    let run = Run::new(instance.map_or_else(host_name, str::to_owned));
    let mut queues = Vec::new();
    let mut workers = Vec::new();
    let mut add = |what, started: io::Result<(Queue, Worker)>| match started {
        Ok((queue, worker)) => {
            queues.push(queue);
            workers.push(worker);
        }
        Err(error) => tracing::error!(%error, "cannot start a thread; {what} is off"),
    };

    match state_dir {
        _ if !config.enabled => tracing::info!("query log is off (--no-query-log)"),
        None => tracing::info!(
            "query log is off, because there is no state directory (--state-dir or \
             BINNACLE_STATE_DIR)"
        ),
        Some(directory) => {
            let path = directory.join(FILE_NAME);
            tracing::info!(
                path = %path.display(),
                days = config.retention.as_secs() / 86_400,
                max_mib = config.max_bytes / (1024 * 1024),
                anonymise = config.anonymise,
                instance = run.instance,
                "query log is on"
            );
            let metrics = LogMetrics::register(registry);
            let limits = Limits {
                retention: config.retention,
                max_bytes: config.max_bytes,
            };
            let settings = Settings {
                path,
                limits,
                anonymise: config.anonymise,
                run: run.clone(),
            };
            let started = writer::start(settings, metrics, QUEUE_CAPACITY);
            add("the query log", started);
        }
    }
    if config.events {
        tracing::info!(
            anonymise = config.anonymise,
            "query events on stdout are on; they show who looks up what"
        );
        let metrics = EventMetrics::register(registry);
        let started = events::start(io::stdout(), config.anonymise, run, metrics, QUEUE_CAPACITY);
        add("query events", started);
    }

    let sink: Arc<dyn QuerySink> = if queues.is_empty() {
        Arc::new(NoSink)
    } else {
        Arc::new(Numbered {
            next: AtomicU64::new(0),
            queues,
        })
    };
    QueryLogs { sink, workers }
}

#[cfg(test)]
mod tests;
