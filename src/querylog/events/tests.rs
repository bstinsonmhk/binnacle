use std::sync::Mutex;

use hickory_proto::{op::ResponseCode, rr::Name};
use prometheus_client::registry::Registry;

use super::*;
use crate::{
    cache::CacheLookup,
    dns::DnssecStatus,
    pipeline::{QueryRecord, Transport},
    querylog::testing::{at, events, named, record, run},
    resolve::ResolveError,
};

const PATIENCE: Duration = Duration::from_secs(20);

fn json_of(record: QueryRecord, anonymise: bool) -> Value {
    let event = Event {
        sequence: 7,
        record,
    };
    json(&event, anonymise, &run())
}

/// The documented interface, field by field.
#[test]
fn an_event_has_the_documented_fields() {
    let allowed = QueryRecord {
        outcome: Outcome::Allowed,
        list: Some("ads".into()),
        allow: Some("*.example.com".into()),
        cache: Some(CacheLookup::Miss),
        upstream: Some(Duration::from_micros(40)),
        ..record("WWW.example.com.", at(0) + Duration::from_millis(5))
    };
    let expected = json!({
        "@timestamp": "2026-01-01T00:00:00.005Z",
        "ecs": { "version": "8.11.0" },
        "event": {
            "id": "00000000000000aa-7",
            "kind": "event",
            "category": ["network"],
            "type": ["protocol"],
            "action": "dns_query",
            "outcome": "success",
            "duration": 42_000,
        },
        "service": { "name": "binnacle", "node": { "name": "node-1" } },
        "client": { "ip": "192.168.1.77" },
        "network": { "protocol": "dns", "transport": "udp" },
        "dns": {
            "type": "answer",
            "question": { "name": "www.example.com", "type": "A", "class": "IN" },
            "response_code": "NOERROR",
        },
        "binnacle": {
            "outcome": "allowed",
            "protocol": "udp",
            "list": "ads",
            "allow": "*.example.com",
            "cache": "miss",
            "dnssec": "secure",
            "upstream_duration": 40_000,
        },
    });
    assert_eq!(json_of(allowed, false), expected);
}

#[test]
fn blocked_and_failed_queries_are_easy_to_tell() {
    let blocked = json_of(
        QueryRecord {
            outcome: Outcome::Blocked,
            list: Some("ads".into()),
            cache: None,
            dnssec: DnssecStatus::Unchecked,
            ..record("ads.test.", at(0))
        },
        true,
    );
    assert_eq!(blocked["event"]["type"], json!(["protocol", "denied"]));
    assert_eq!(blocked["event"]["outcome"], "success");
    assert_eq!(blocked["client"]["ip"], "192.168.1.0");
    // What does not apply is absent, not null.
    let ours = json!({
        "outcome": "blocked", "protocol": "udp", "list": "ads", "dnssec": "unchecked",
    });
    assert_eq!(blocked["binnacle"], ours);

    let failed = json_of(
        QueryRecord {
            outcome: Outcome::Failed,
            response_code: ResponseCode::ServFail,
            error: Some(ResolveError::Bogus.into()),
            transport: Transport::Dot,
            ..record("bogus.test.", at(0))
        },
        false,
    );
    assert_eq!(failed["event"]["outcome"], "failure");
    assert_eq!(failed["binnacle"]["failure"], "dnssec_bogus");
    assert_eq!(failed["dns"]["response_code"], "SERVFAIL");
    // The transport layer, as ECS says, and ours for what it cannot tell.
    assert_eq!(failed["network"]["transport"], "tcp");
    assert_eq!(failed["binnacle"]["protocol"], "dot");
}

#[test]
fn an_event_is_one_line_whatever_the_name() {
    let label: &[u8] = b"a\n\"}\r\xff\x1b\0\\";
    let name = Name::from_labels([label, b"test"]).unwrap();
    let line = json_of(named(name, at(0)), false).to_string();
    assert!(
        line.bytes().all(|byte| (b' '..=b'~').contains(&byte)),
        "{line}"
    );
    let read: Value = serde_json::from_str(&line).unwrap();
    let name = r#"a\010\"}\013\255\027\000\\.test"#;
    assert_eq!(read["dns"]["question"]["name"], name);
}

#[test]
fn timestamps_follow_the_calendar() {
    for (seconds, text) in [
        (0, "1970-01-01T00:00:00.000Z"),
        (951_782_400, "2000-02-29T00:00:00.000Z"),
        (951_868_799, "2000-02-29T23:59:59.000Z"),
        (1_709_164_800, "2024-02-29T00:00:00.000Z"),
        (1_798_761_599, "2026-12-31T23:59:59.000Z"),
        (1_798_761_600, "2027-01-01T00:00:00.000Z"),
        (4_107_542_400, "2100-03-01T00:00:00.000Z"),
    ] {
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        assert_eq!(timestamp(time), text);
    }
}

/// An output whose writes can be held up or made to fail.
#[derive(Clone, Default)]
struct Output {
    text: Arc<Mutex<Vec<u8>>>,
    failures: Arc<Mutex<u32>>,
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut failures = self.failures.lock().unwrap();
        let mut text = self.text.lock().unwrap();
        if *failures > 0 {
            *failures -= 1;
            text.extend_from_slice(&bytes[..10]);
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        text.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn stop(worker: Worker) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (_, done) = worker.stop();
        let _ = tokio::time::timeout(PATIENCE, done).await.expect("hangs");
    });
}

fn wait(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_blocked_stdout_costs_events_but_no_time() {
    let output = Output::default();
    let metrics = EventMetrics::register(&mut Registry::default());
    let (queue, worker) = start(output.clone(), false, run(), metrics.clone(), 100).unwrap();
    let held = output.text.lock().unwrap();
    let started = Instant::now();
    for event in events(0, (0..5000).map(|_| record("a.test.", at(0)))) {
        queue.push(event);
    }
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(metrics.dropped.get() >= 5000 - 100 - 2 * BATCH as u64);
    drop(held);
    stop(worker);
    assert_eq!(metrics.written.get() + metrics.dropped.get(), 5000);
    let text = output.text.lock().unwrap();
    let lines = std::str::from_utf8(&text).unwrap().lines();
    let read = lines.map(|line| serde_json::from_str::<Value>(line).unwrap());
    assert_eq!(read.count() as u64, metrics.written.get());
}

#[test]
fn a_failed_write_does_not_spoil_the_events_after_it() {
    let output = Output::default();
    *output.failures.lock().unwrap() = 1;
    let metrics = EventMetrics::register(&mut Registry::default());
    let (queue, worker) = start(output.clone(), false, run(), metrics.clone(), 100).unwrap();
    let [first, second] = events(0, ["a.test.", "b.test."].map(|name| record(name, at(0))))
        .try_into()
        .ok()
        .unwrap();
    queue.push(first);
    wait("the failure", || metrics.errors.get() == 1);
    queue.push(second);
    stop(worker);
    assert_eq!((metrics.written.get(), metrics.dropped.get()), (1, 1));
    let text = output.text.lock().unwrap();
    let last = std::str::from_utf8(&text).unwrap().lines().last().unwrap();
    let read: Value = serde_json::from_str(last).unwrap();
    assert_eq!(read["dns"]["question"]["name"], "b.test");
}
