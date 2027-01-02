//! One line of JSON per query on stdout.
//!
//! The field names follow the Elastic Common Schema (ECS), version 8.11, and what
//! ECS has no word for is under `binnacle`. They are an interface: add fields, but do
//! not rename or remove any. `docs/reference.md` lists them.

use std::{
    io::{self, Write},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use serde_json::{Value, json};

use super::{
    Event, Run,
    metrics::EventMetrics,
    text,
    worker::{self, Intake, Queue, Worker},
};
use crate::{PROJECT_NAME, pipeline::Outcome};

const ECS_VERSION: &str = "8.11.0";

/// The most events to write at a time.
const BATCH: usize = 256;

/// How long to wait for queries. Only decides how often an idle thread wakes up.
const IDLE: Duration = Duration::from_secs(60);

/// How long to wait for more once there is one, so that a busy server does not pay
/// for waking this thread with every query.
const GATHER: Duration = Duration::from_millis(50);

/// How long to wait after a failed write, which usually means that nobody reads
/// stdout any more.
const RETRY: Duration = Duration::from_secs(1);

/// Starts the thread that writes to `output`.
pub fn start(
    output: impl Write + Send + 'static,
    anonymise: bool,
    run: Run,
    metrics: EventMetrics,
    capacity: usize,
) -> io::Result<(Queue, Worker)> {
    let dropped = metrics.dropped.clone();
    worker::spawn("query-events", capacity, dropped, move |intake| {
        write_events(intake, output, anonymise, &run, &metrics);
    })
}

fn write_events(
    intake: &Intake,
    mut output: impl Write,
    anonymise: bool,
    run: &Run,
    metrics: &EventMetrics,
) {
    let mut batch: Vec<Arc<Event>> = Vec::new();
    let mut text = Vec::new();
    let mut failing = false;
    loop {
        // Before looking at the queue, so that nothing slips in between.
        let stopping = intake.stopping();
        intake.collect(&mut batch, BATCH, Instant::now() + IDLE);
        if batch.is_empty() {
            if stopping {
                return;
            }
            continue;
        }
        intake.collect(&mut batch, BATCH, Instant::now() + GATHER);
        if failing {
            // The failed write may have ended in the middle of a line.
            text.push(b'\n');
        }
        for event in &batch {
            // Escapes line breaks and control characters, so one event is one line.
            text.extend_from_slice(json(event, anonymise, run).to_string().as_bytes());
            text.push(b'\n');
        }
        let result = output.write_all(&text).and_then(|()| output.flush());
        text.clear();
        let count = batch.len() as u64;
        batch.clear();
        match result {
            Ok(()) => {
                metrics.written.inc_by(count);
                failing = false;
            }
            Err(error) => {
                metrics.dropped.inc_by(count);
                metrics.errors.inc();
                if !failing {
                    tracing::error!(%error, "cannot write query events to stdout");
                }
                failing = true;
                intake.sleep(Instant::now() + RETRY);
            }
        }
    }
}

/// The event for one query.
fn json(event: &Event, anonymise: bool, run: &Run) -> Value {
    let record = &event.record;
    let mut ours = json!({
        "outcome": text::outcome(record.outcome),
        // ECS wants the transport layer in its own field, and has none for this.
        "protocol": text::transport(record.transport),
        "dnssec": text::dnssec(record.dnssec),
    });
    // Fields that do not apply are left out.
    for (field, value) in [
        ("list", record.list.as_deref().map(Value::from)),
        ("allow", record.allow.as_deref().map(Value::from)),
        ("cache", record.cache.map(|cache| text::cache(cache).into())),
        ("upstream_duration", record.upstream.map(nanoseconds)),
        ("failure", record.failure_reason().map(Value::from)),
    ] {
        if let (Some(value), Some(ours)) = (value, ours.as_object_mut()) {
            ours.insert(field.to_owned(), value);
        }
    }
    let (kind, success) = match record.outcome {
        Outcome::Blocked => (json!(["protocol", "denied"]), true),
        Outcome::Failed => (json!(["protocol"]), false),
        Outcome::Answered | Outcome::Allowed | Outcome::Cached => (json!(["protocol"]), true),
    };
    json!({
        "@timestamp": timestamp(record.received),
        "ecs": { "version": ECS_VERSION },
        "event": {
            "id": run.event_id(event.sequence),
            "kind": "event",
            "category": ["network"],
            "type": kind,
            "action": "dns_query",
            "outcome": if success { "success" } else { "failure" },
            "duration": nanoseconds(record.total),
        },
        "service": {
            "name": PROJECT_NAME.to_ascii_lowercase(),
            "node": { "name": run.instance },
        },
        "client": { "ip": text::client(record.client, anonymise).to_string() },
        "network": {
            "protocol": "dns",
            "transport": text::transport_layer(record.transport),
        },
        "dns": {
            "type": "answer",
            "question": {
                "name": text::presentation(&record.question.name),
                "type": text::record_type(record.question.record_type),
                "class": record.question.class.to_string(),
            },
            "response_code": text::response_code(record.response_code),
        },
        (PROJECT_NAME.to_ascii_lowercase()): ours,
    })
}

fn nanoseconds(time: Duration) -> Value {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX).into()
}

/// RFC 3339 in UTC, with milliseconds: `2026-12-28T16:05:09.123Z`.
fn timestamp(time: SystemTime) -> String {
    let since_1970 = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let (days, seconds) = (since_1970.as_secs() / 86_400, since_1970.as_secs() % 86_400);
    // Counts in years that begin in March, so that a leap day comes last. An era is
    // 400 years, or 146,097 days, after which the calendar repeats. 1970 began
    // 719,468 days after the start of March of the year 0. See
    // https://howardhinnant.github.io/date_algorithms.html#civil_from_days
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (year, month) = if month < 10 {
        (year, month + 3)
    } else {
        (year + 1, month - 9)
    };
    format!(
        "{:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        era * 400 + year,
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60,
        since_1970.subsec_millis()
    )
}

#[cfg(test)]
mod tests;
