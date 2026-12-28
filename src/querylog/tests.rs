use std::time::{Instant, SystemTime};

use super::{
    testing::{Directory, record},
    *,
};

fn config() -> QueryLogConfig {
    QueryLogConfig {
        enabled: true,
        ..QueryLogConfig::default()
    }
}

#[tokio::test]
async fn without_a_state_directory_nothing_is_stored_or_counted() {
    let mut registry = Registry::default();
    let logs = start(None, None, &config(), &mut registry);
    logs.sink().record(record("a.test.", SystemTime::now()));
    assert!(logs.workers.is_empty());
    let mut text = String::new();
    prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
    assert_eq!(text, "# EOF\n");
    assert!(logs.stop(Duration::from_secs(1)).await);
}

#[tokio::test]
async fn a_state_directory_alone_does_not_start_the_log() {
    let directory = Directory::new();
    let config = QueryLogConfig::default();
    let logs = start(
        None,
        Some(directory.path()),
        &config,
        &mut Registry::default(),
    );
    logs.stop(Duration::from_secs(1)).await;
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

/// Starts the real thing, and finds in the file what went in. Stopping must not
/// wait for the batch to be due.
#[tokio::test]
async fn stopping_writes_what_is_queued() {
    let directory = Directory::new();
    // The directory does not have to exist.
    let state = directory.path().join("deep/state");
    let logs = start(
        Some("node-1"),
        Some(&state),
        &config(),
        &mut Registry::default(),
    );
    let sink = logs.sink();
    for number in 0..2500 {
        sink.record(record(&format!("n{number}.test."), SystemTime::now()));
    }
    let started = Instant::now();
    assert!(logs.stop(Duration::from_secs(20)).await);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "waited for the batch"
    );

    let reader = LogReader::open(&state.join(FILE_NAME)).unwrap();
    let mut found = Vec::new();
    let mut after = None;
    loop {
        let page = reader.search(&Search::default(), after, 1000).unwrap();
        found.extend(page.entries);
        after = page.next;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(found.len(), 2500);
    assert!(found.iter().all(|entry| entry.instance == "node-1"));
    let mut ids: Vec<_> = found.iter().map(|entry| &entry.event_id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 2500, "event ids are unique");

    // Too late: gone, but nobody waits or fails.
    sink.record(record("late.test.", SystemTime::now()));
}

#[test]
fn every_run_has_its_own_ids_whatever_its_name() {
    let (one, other) = (Run::new("x".to_owned()), Run::new("x".to_owned()));
    assert_ne!(one.event_id(0), other.event_id(0));
    assert_eq!(one.token.len(), 16);
    assert!(!host_name().is_empty());
}
