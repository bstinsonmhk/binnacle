use std::{fs, io::Write as _};

use prometheus_client::registry::Registry;
use rusqlite::Connection;
use tokio::sync::oneshot::error::TryRecvError;

use super::*;
use crate::querylog::testing::{Directory, count, events, record, run};

const PATIENCE: Duration = Duration::from_secs(20);

struct Running {
    queue: Queue,
    worker: Thread,
    metrics: LogMetrics,
    next: u64,
}

impl Running {
    fn start(path: &Path, capacity: usize) -> Self {
        let metrics = LogMetrics::register(&mut Registry::default());
        let settings = Settings {
            path: path.to_owned(),
            limits: Limits {
                retention: Duration::from_secs(30 * 86_400),
                max_bytes: 1 << 30,
            },
            anonymise: false,
            run: run(),
        };
        let (queue, worker) = start(settings, metrics.clone(), capacity).unwrap();
        Self {
            queue,
            worker: Thread(Some(worker)),
            metrics,
            next: 0,
        }
    }

    fn push(&mut self, queries: u64) {
        let names = (0..queries).map(|n| record(&format!("n{n}.test."), SystemTime::now()));
        for event in events(self.next, names) {
            self.queue.push(event);
        }
        self.next += queries;
    }

    fn wait(&self, what: &str, done: impl Fn(&LogMetrics) -> bool) {
        let deadline = Instant::now() + PATIENCE;
        while !done(&self.metrics) {
            assert!(Instant::now() < deadline, "never happened: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn stop(mut self) -> LogMetrics {
        assert!(self.worker.stop(), "hangs");
        self.metrics
    }
}

/// Stops the thread when dropped and waits for it, also if the test fails. Declare it
/// after the directory: a thread that is still storing its queue when the directory
/// goes makes a new one there.
struct Thread(Option<Worker>);

impl Thread {
    /// Returns whether the thread has ended.
    fn stop(&mut self) -> bool {
        let Some(worker) = self.0.take() else {
            return true;
        };
        let (_, mut done) = worker.stop();
        let deadline = Instant::now() + PATIENCE;
        while matches!(done.try_recv(), Err(TryRecvError::Empty)) {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        // No panic here, because one may be on its way already.
        self.stop();
    }
}

fn rows(path: &Path) -> i64 {
    count(
        &Store::open(path).unwrap(),
        "SELECT count(*) FROM query_log",
    )
}

#[test]
fn a_full_batch_is_stored_at_once_and_a_small_one_after_a_while() {
    let directory = Directory::new();
    let mut log = Running::start(&directory.log(), 5000);
    log.wait("open", |metrics| metrics.up.get() == 1);

    let started = Instant::now();
    log.push(BATCH_ROWS as u64 + 10);
    log.wait("full batch", |metrics| metrics.written.get() > 0);
    assert_eq!(log.metrics.written.get(), BATCH_ROWS as u64);
    assert!(started.elapsed() < BATCH_TIME / 2);

    log.wait("the rest", |metrics| metrics.written.get() == 1010);
    let took = started.elapsed();
    assert!(took >= BATCH_TIME && took < BATCH_TIME * 2, "{took:?}");
    assert!(log.metrics.size.get() > 0);
    log.stop();
    assert_eq!(rows(&directory.log()), 1010);
}

/// Another process that holds the lock stalls the writer just as a dead disk does.
#[test]
fn a_stalled_writer_costs_queries_but_no_time() {
    let directory = Directory::new();
    let mut log = Running::start(&directory.log(), 100);
    log.wait("open", |metrics| metrics.up.get() == 1);
    let lock = Connection::open(directory.log()).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();

    // The first batch gets stuck, and then the queue fills up behind it.
    let slowest = (0..5000)
        .map(|_| {
            let started = Instant::now();
            log.push(1);
            started.elapsed()
        })
        .max()
        .unwrap();
    assert!(slowest < Duration::from_millis(500), "{slowest:?}");
    let dropped = log.metrics.dropped.get();
    // The thread takes up to a batch out of the queue before it gets stuck.
    assert!(dropped >= 5000 - 100 - 2 * BATCH_ROWS as u64, "{dropped}");

    log.wait("the lock is noticed", |metrics| metrics.up.get() == 0);
    lock.execute_batch("ROLLBACK").unwrap();
    log.wait("it works again", |metrics| metrics.up.get() == 1);
    let metrics = log.stop();
    assert!(metrics.errors.get() >= 1);
    // Every query is accounted for.
    assert_eq!(metrics.written.get() + metrics.dropped.get(), 5000);
    let stored = u64::try_from(rows(&directory.log())).unwrap();
    assert_eq!(stored, metrics.written.get());
}

#[test]
fn a_damaged_file_is_moved_away_and_replaced() {
    for damage in ["not a database", "a broken page"] {
        let directory = Directory::new();
        let path = directory.log();
        if damage == "not a database" {
            fs::write(
                &path,
                b"something else entirely, and longer than a header".repeat(9),
            )
            .unwrap();
        } else {
            let mut log = Running::start(&path, 5000);
            log.push(3000);
            log.stop();
            let mut bytes = fs::read(&path).unwrap();
            // The header survives, so that opening works and reading does not.
            bytes[4096..].fill(0xa5);
            fs::write(&path, bytes).unwrap();
        }
        let damaged = fs::read(&path).unwrap();

        let mut log = Running::start(&path, 100);
        log.push(10);
        let metrics = log.stop();
        assert_eq!(metrics.written.get(), 10, "{damage}");
        assert_eq!(metrics.dropped.get(), 0, "{damage}");
        assert!(metrics.errors.get() >= 1, "{damage}");
        assert_eq!(rows(&path), 10, "{damage}");
        let aside = schema::beside(&path, ".corrupt");
        assert_eq!(fs::read(aside).unwrap(), damaged, "{damage}");
    }
}

#[test]
fn an_unusable_directory_only_costs_the_log() {
    let directory = Directory::new();
    // A file where the directory should be. Permissions would not stop root, as
    // whom the tests may run.
    let blocker = directory.path().join("state");
    fs::write(&blocker, "").unwrap();
    let mut log = Running::start(&blocker.join("query-log.sqlite3"), 100);
    log.wait("the first failure", |metrics| metrics.errors.get() > 0);
    log.push(10);
    assert_eq!(log.metrics.up.get(), 0);

    // It is tried again, so fixing the problem is enough.
    fs::remove_file(&blocker).unwrap();
    log.wait("recovery", |metrics| metrics.up.get() == 1);
    let metrics = log.stop();
    assert_eq!((metrics.written.get(), metrics.dropped.get()), (10, 0));
}

/// However long the disk was full, the log is back this soon after.
#[test]
fn the_wait_between_attempts_is_bounded() {
    let seconds = |failures| retry_delay(failures).as_secs();
    assert_eq!([1, 2, 3, 4, 5, 6].map(seconds), [1, 2, 4, 8, 16, 30]);
    for failures in [7, 100, u32::MAX] {
        assert_eq!(seconds(failures), 30);
    }
}

/// Stopping does not wait for a log that does not work, and counts what is lost.
#[test]
fn stopping_gives_up_on_a_log_that_does_not_work() {
    let directory = Directory::new();
    let blocker = directory.path().join("state");
    fs::write(&blocker, "").unwrap();
    let mut log = Running::start(&blocker.join("query-log.sqlite3"), 100);
    log.push(10);
    let started = Instant::now();
    let metrics = log.stop();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!((metrics.written.get(), metrics.dropped.get()), (0, 10));
}

#[test]
fn a_deleted_log_is_started_again() {
    let directory = Directory::new();
    let path = directory.log();
    let mut log = Running::start(&path, 5000);
    log.push(1000);
    log.wait("the first batch", |metrics| metrics.written.get() == 1000);
    // The database last, so that these cannot be the files of the new log.
    for suffix in ["-wal", "-shm", ""] {
        let _ = fs::remove_file(schema::beside(&path, suffix));
    }
    // Noticed after the next batch at the latest, which is then lost with the file.
    // But the writer may still be busy with the maintenance that follows the first
    // batch, and notice it there. Then nothing more is lost.
    log.push(1000);
    log.wait("the second batch", |metrics| metrics.written.get() == 2000);
    log.push(1000);
    log.wait("the third batch", |metrics| metrics.written.get() == 3000);
    log.stop();
    let store = Store::open(&path).unwrap();
    let batches = [0, 1000, 2000].map(|first| {
        let last = first + 999;
        let sql = format!("SELECT count(*) FROM queries WHERE sequence BETWEEN {first} AND {last}");
        count(&store, &sql)
    });
    let [first, second, third] = batches;
    assert_eq!((first, third), (0, 1000), "{batches:?}");
    assert!(second == 0 || second == 1000, "{batches:?}");
    assert_eq!(count(&store, "SELECT count(*) FROM queries"), second + 1000);
}

/// A writer without its thread, to decide what happens in between.
fn by_hand(path: &Path) -> Writer {
    let settings = Settings {
        path: path.to_owned(),
        limits: Limits {
            retention: Duration::from_secs(30 * 86_400),
            max_bytes: 1 << 30,
        },
        anonymise: false,
        run: run(),
    };
    Writer::new(settings, LogMetrics::register(&mut Registry::default()))
}

/// Stores ten queries.
fn write_ten(writer: &mut Writer, first: u64) {
    let names = (0..10).map(|n| record(&format!("n{n}.test."), SystemTime::now()));
    writer.batch = events(first, names);
    writer.write().unwrap();
}

/// What another program finds, or `None` if it cannot even open the log.
fn seen(path: &Path) -> Option<i64> {
    let reader = schema::open_read_only(path).ok()?;
    let sql = "SELECT count(*) FROM query_log";
    reader.query_row(sql, (), |row| row.get(0)).ok()
}

/// `rm query-log.sqlite3*` takes the files one by one, the database first. If the
/// writer starts a new log in between, its other files are deleted at once.
#[test]
fn a_new_log_survives_the_end_of_the_deletion() {
    for lost in [&["-wal"][..], &["-shm"], &["-shm", "-wal"]] {
        let directory = Directory::new();
        let path = directory.log();
        let mut writer = by_hand(&path);
        write_ten(&mut writer, 0);
        fs::remove_file(&path).unwrap();
        writer.maintain().unwrap();
        for suffix in lost {
            fs::remove_file(schema::beside(&path, suffix)).unwrap();
        }
        write_ten(&mut writer, 10);
        writer.maintain().unwrap();
        // While the writer goes on.
        assert_eq!(seen(&path), Some(10), "{lost:?}");
        write_ten(&mut writer, 20);
        assert_eq!(seen(&path), Some(20), "{lost:?}");
        assert_eq!(writer.metrics.errors.get(), 0);
        // And after a restart.
        drop(writer);
        assert_eq!(rows(&path), 20);
    }
}

/// Somebody was reading when the files went. Nothing is lost, but it takes until they
/// are done.
#[test]
fn a_reader_only_delays_the_rescue_of_a_new_log() {
    let directory = Directory::new();
    let path = directory.log();
    let mut writer = by_hand(&path);
    write_ten(&mut writer, 0);
    let reader = schema::open_read_only(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM queries")
        .unwrap();
    write_ten(&mut writer, 10);
    fs::remove_file(schema::beside(&path, "-wal")).unwrap();
    fs::remove_file(schema::beside(&path, "-shm")).unwrap();
    assert!(!writer.maintain().unwrap());
    assert!(writer.full, "nothing may be added");

    drop(reader);
    writer.maintain().unwrap();
    assert!(!writer.full);
    assert_eq!(seen(&path), Some(20));
    drop(writer);
    let store = Store::open(&path).unwrap();
    let whole: String = store
        .connection()
        .query_row("PRAGMA integrity_check", (), |row| row.get(0))
        .unwrap();
    assert_eq!(whole, "ok");
    assert_eq!(rows(&path), 20);
}

/// SQLite reports a database that may not grow as it does a full disk.
#[test]
fn a_full_disk_stops_the_log_and_loses_nothing_stored() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.log()).unwrap();
    let batch = |number: u64| {
        let names =
            (0..1000).map(move |n| record(&format!("n{n}-{number}.test."), SystemTime::now()));
        events(number * 1000, names)
    };
    store.write(&run(), &batch(0), false).unwrap();
    let pages: i64 = store
        .connection()
        .query_row("PRAGMA page_count", (), |row| row.get(0))
        .unwrap();
    store
        .connection()
        .pragma_update_and_check(None, "max_page_count", pages, |_| Ok(()))
        .unwrap();
    let error = store.write(&run(), &batch(1), false).unwrap_err();
    assert!(error.to_string().contains("full"), "{error}");
    assert!(error.may_pass() && !error.is_corrupt());
    assert_eq!(count(&store, "SELECT count(*) FROM queries"), 1000);
    // Once there is room, the same batch goes in.
    drop(store);
    let mut store = Store::open(&directory.log()).unwrap();
    store.write(&run(), &batch(1), false).unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM queries"), 2000);
}

/// A measurement, not a check: `cargo test --release --lib measure -- --ignored
/// --nocapture --test-threads=1`.
#[test]
#[ignore = "a measurement"]
#[allow(clippy::cast_precision_loss)]
fn measure_the_writer() {
    let mut out = std::io::stderr();
    let long = "x".repeat(60);
    let long = format!("{long}.{long}.{long}.example.com");
    let small = 64 << 20;
    for (what, distinct, domain, max_bytes) in [
        ("2,000 names", 2_000, "some-service.example.com", 1 << 40),
        ("new names", u64::MAX, "some-service.example.com", 1 << 40),
        (
            "new names, full",
            u64::MAX,
            "some-service.example.com",
            small,
        ),
        ("long new names, full", u64::MAX, &long, small),
    ] {
        let limits = Limits {
            retention: Duration::from_secs(30 * 86_400),
            max_bytes,
        };
        let directory = Directory::new();
        let mut store = Store::open(&directory.log()).unwrap();
        let mut took = Duration::ZERO;
        let mut slowest = Duration::ZERO;
        // What the program wrote to files so far, the few lines of this test included.
        let bytes_written = || -> u64 {
            let io = fs::read_to_string("/proc/self/io").unwrap();
            let line = io.lines().find_map(|line| line.strip_prefix("wchar: "));
            line.unwrap().parse().unwrap()
        };
        let written = bytes_written();
        let rows = 400_000;
        for first in (0..rows).step_by(BATCH_ROWS) {
            let names = (first..first + BATCH_ROWS as u64).map(|n| {
                let mut record = record(
                    &format!("host-{}.{domain}.", (n * 7919) % distinct),
                    SystemTime::now(),
                );
                record.client = std::net::Ipv4Addr::from_bits(0xc0a8_0100 + (n % 40) as u32).into();
                record
            });
            let batch = events(first, names);
            let started = Instant::now();
            store.write(&run(), &batch, false).unwrap();
            while store
                .maintain(SystemTime::now(), true, &limits)
                .unwrap()
                .more
            {}
            let time = started.elapsed();
            took += time;
            slowest = slowest.max(time);
        }
        let rate = rows as f64 / took.as_secs_f64();
        let kept = count(&store, "SELECT count(*) FROM queries");
        drop(store);
        let bytes = fs::metadata(directory.log()).unwrap().len();
        writeln!(
            out,
            "{what}: {rate:.0} rows/s, slowest batch {slowest:?}, {} bytes per row, {} written",
            bytes / kept.cast_unsigned(),
            (bytes_written() - written) / rows
        )
        .unwrap();
    }

    // What a query pays: numbering, allocating and queueing the record.
    let (queue, worker) = worker::spawn(
        "drain",
        8192,
        prometheus_client::metrics::counter::Counter::default(),
        |intake| {
            let mut batch = Vec::new();
            while !intake.stopping() {
                intake.collect(&mut batch, 8192, Instant::now() + Duration::from_millis(50));
                batch.clear();
            }
        },
    )
    .unwrap();
    for (what, count) in [("with room", 4000_u32), ("queue full", 1_000_000)] {
        let records: Vec<_> = (0..count)
            .map(|_| record("www.some-service.example.com.", SystemTime::now()))
            .collect();
        std::thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        for (sequence, record) in (0..).zip(records) {
            queue.push(Arc::new(Event { sequence, record }));
        }
        writeln!(
            out,
            "on the DNS path, {what}: {:?} per query",
            started.elapsed() / count
        )
        .unwrap();
    }
    drop(worker);
}

/// A device on the network can ask faster than old queries are deleted. The size
/// cap has to hold meanwhile, or it can fill the disk.
#[test]
fn the_size_is_capped_during_a_flood() {
    const CAP: u64 = 16 << 20;
    let directory = Directory::new();
    let metrics = LogMetrics::register(&mut Registry::default());
    let settings = Settings {
        path: directory.log(),
        limits: Limits {
            retention: Duration::from_secs(30 * 86_400),
            max_bytes: CAP,
        },
        anonymise: false,
        run: run(),
    };
    let (queue, worker) = start(settings, metrics.clone(), worker::QUEUE_CAPACITY).unwrap();
    let mut worker = Thread(Some(worker));
    let started = Instant::now();
    let (mut sequence, mut largest) = (0, 0);
    while started.elapsed() < Duration::from_secs(15) {
        // As many as a small machine answers from the blocklist: 1,000 every 20 ms.
        let names = (0..1000_u64).map(|n| {
            let unique = (sequence + n).to_be_bytes();
            let filler = [0xff; 63];
            let labels: [&[u8]; 4] = [&unique, &filler, &filler, &filler];
            let name = hickory_proto::rr::Name::from_labels(labels).unwrap();
            crate::querylog::testing::named(name, SystemTime::now())
        });
        for event in events(sequence, names) {
            queue.push(event);
        }
        sequence += 1000;
        largest = largest.max(metrics.size.get());
        std::thread::sleep(Duration::from_millis(20));
    }
    let (written, dropped) = (metrics.written.get(), metrics.dropped.get());
    assert!(worker.stop(), "hangs");
    eprintln!("{sequence} asked, {written} written, {dropped} dropped, {largest} bytes");
    assert!(
        largest <= CAP.cast_signed() * 3 / 2,
        "{largest} bytes with a cap of {CAP}, after {written} queries"
    );
}

/// The same with the longest host names, which are stored whole, and with somebody
/// who reads all the time, so that the write-ahead log cannot be emptied.
#[test]
fn the_size_is_capped_although_somebody_reads() {
    const CAP: u64 = 16 << 20;
    let directory = Directory::new();
    let path = directory.log();
    let settings = Settings {
        path: path.clone(),
        limits: Limits {
            retention: Duration::from_secs(30 * 86_400),
            max_bytes: CAP,
        },
        anonymise: false,
        run: run(),
    };
    let metrics = LogMetrics::register(&mut Registry::default());
    let (queue, worker) = start(settings, metrics.clone(), worker::QUEUE_CAPACITY).unwrap();
    let mut worker = Thread(Some(worker));
    let long = "x".repeat(61);
    let mut sequence = 0;
    let mut flood = |time| {
        let started = Instant::now();
        let mut largest = 0;
        while started.elapsed() < time {
            let names = (0..1000_u64).map(|n| {
                let name = format!("n{}.{long}.{long}.{long}.example.", sequence + n);
                record(&name, SystemTime::now())
            });
            for event in events(sequence, names) {
                queue.push(event);
            }
            sequence += 1000;
            let size = |end| fs::metadata(schema::beside(&path, end)).map_or(0, |file| file.len());
            largest = largest.max(["", "-wal", "-shm"].map(size).iter().sum());
            std::thread::sleep(Duration::from_millis(20));
        }
        largest
    };
    let alone = flood(Duration::from_secs(4));
    assert!(alone <= CAP, "{alone}");
    let reader = schema::open_read_only(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM queries")
        .unwrap();
    let blocked = flood(Duration::from_secs(4));
    assert!(blocked <= CAP * 5 / 4, "{blocked}");

    // It goes on once the reader is done.
    let written = metrics.written.get();
    reader.execute_batch("COMMIT").unwrap();
    let released = Instant::now();
    let mut after = 0;
    // How long that takes depends on the machine and on what else it is doing.
    while metrics.written.get() < written + 10_000 {
        assert!(released.elapsed() < PATIENCE, "still not writing");
        after = flood(Duration::from_millis(500)).max(after);
    }
    assert!(after <= CAP * 5 / 4, "{after}");
    eprintln!("wrote again within {:?}", released.elapsed());
    eprintln!("{alone} alone, {blocked} with a reader, {after} afterwards");
    assert!(worker.stop(), "hangs");
}
