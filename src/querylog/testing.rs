//! What the tests of this module share.

use std::{
    env, fs,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    process,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, SystemTime},
};

use hickory_proto::{
    op::ResponseCode,
    rr::{DNSClass, LowerName, Name, RecordType},
};

use super::{Event, FILE_NAME, Run, store::Store};
use crate::{
    cache::CacheLookup,
    dns::{DnssecStatus, QueryFlags, Question},
    pipeline::{Outcome, PolicyMatch, QueryRecord, Source, Stage, Transport},
};

/// A new directory for each test, deleted afterwards, also if the test fails. Stop a
/// writer and wait for it before that, or it starts a new log in the same place.
pub struct Directory(PathBuf);

impl Directory {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self::numbered(&env::temp_dir(), &NEXT)
    }

    /// Takes the next number that is free. A killed run leaves its directories behind,
    /// and process ids come round again.
    fn numbered(parent: &Path, next: &AtomicU64) -> Self {
        loop {
            let number = next.fetch_add(1, Relaxed);
            let path = parent.join(format!("binnacle-log-{}-{number}", process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => panic!("cannot create {}: {error}", path.display()),
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn log(&self) -> PathBuf {
        self.0.join(FILE_NAME)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn run() -> Run {
    Run {
        instance: "node-1".to_owned(),
        token: "00000000000000aa".to_owned(),
    }
}

/// A time that is easy to recognise: 2026-01-01, and so many seconds.
pub fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_225_600 + seconds)
}

/// A cached answer.
pub fn record(name: &str, received: SystemTime) -> QueryRecord {
    named(name.parse().unwrap(), received)
}

pub fn named(name: Name, received: SystemTime) -> QueryRecord {
    let client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77));
    QueryRecord {
        client,
        peer: client,
        received,
        transport: Transport::Udp,
        question: Question {
            name: LowerName::new(&name),
            record_type: RecordType::A,
            class: DNSClass::IN,
        },
        flags: QueryFlags::default(),
        response_code: ResponseCode::NoError,
        dnssec: DnssecStatus::Secure,
        extended_error: None,
        stage: Stage::Cache,
        source: Source::Cache,
        policy: PolicyMatch::default(),
        list: None,
        allow: None,
        outcome: Outcome::Cached,
        cache: Some(CacheLookup::Hit),
        total: Duration::from_micros(42),
        upstream: None,
        error: None,
    }
}

/// Numbers the records from `first`.
pub fn events(first: u64, records: impl IntoIterator<Item = QueryRecord>) -> Vec<Arc<Event>> {
    (first..)
        .zip(records)
        .map(|(sequence, record)| Arc::new(Event { sequence, record }))
        .collect()
}

/// A log that holds these records.
pub fn filled(directory: &Directory, records: Vec<QueryRecord>) -> Store {
    let mut store = Store::open(&directory.log()).unwrap();
    store.write(&run(), &events(0, records), false).unwrap();
    store
}

/// The answer of a query that counts something.
pub fn count(store: &Store, sql: &str) -> i64 {
    store
        .connection()
        .query_row(sql, (), |row| row.get(0))
        .unwrap()
}

#[test]
fn a_directory_that_exists_is_not_used_again() {
    let parent = Directory::new();
    let left = Directory::numbered(parent.path(), &AtomicU64::new(0));
    fs::write(left.log(), "from an earlier run").unwrap();
    let new = Directory::numbered(parent.path(), &AtomicU64::new(0));
    assert_ne!(new.path(), left.path());
    assert_eq!(fs::read_dir(new.path()).unwrap().count(), 0);
    assert!(left.log().exists());
}

#[test]
fn a_directory_is_removed_also_after_a_failed_test() {
    let directory = Directory::new();
    let path = directory.path().to_owned();
    fs::write(directory.log(), "a log").unwrap();
    let failed = std::thread::spawn(move || {
        let _directory = directory;
        // As a failed assertion does, without the noise.
        std::panic::resume_unwind(Box::new("failed"));
    });
    assert!(failed.join().is_err());
    assert!(!path.exists());
}
