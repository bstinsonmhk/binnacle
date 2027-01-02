use std::{
    env,
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    thread,
};

use hickory_proto::{
    op::ResponseCode,
    rr::{Name, RecordType},
};

use super::*;
use crate::{
    pipeline::QueryRecord,
    querylog::testing::{Directory, at, count, events, filled, named, record, run},
    resolve::ResolveError,
};

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;

fn limits(days: u64, max_bytes: u64) -> Limits {
    Limits {
        retention: Duration::from_secs(days * DAY),
        max_bytes,
    }
}

const PLENTY: u64 = 1 << 30;

/// Repeats maintenance until nothing is left to do. Returns the deleted rows.
fn maintain(store: &mut Store, now: SystemTime, limits: &Limits) -> Vec<(Pruned, u64)> {
    let mut pruned = Vec::new();
    for _ in 0..10_000 {
        let done = store.maintain(now, true, limits).unwrap();
        pruned.extend(done.pruned);
        if !done.more {
            return pruned;
        }
    }
    panic!("maintenance does not end");
}

/// The view is what people and scripts read, so its words are checked here, column
/// by column.
#[test]
fn the_view_shows_every_field_as_text() {
    let directory = Directory::new();
    let blocked = QueryRecord {
        outcome: Outcome::Blocked,
        list: Some("ads".into()),
        cache: None,
        dnssec: DnssecStatus::Unchecked,
        transport: Transport::Tcp,
        ..record("Ads.Example.com.", at(1))
    };
    let mut failed = QueryRecord {
        outcome: Outcome::Failed,
        response_code: ResponseCode::ServFail,
        cache: Some(CacheLookup::Miss),
        dnssec: DnssecStatus::Bogus,
        error: Some(ResolveError::Timeout.into()),
        upstream: Some(Duration::from_millis(1500)),
        total: Duration::from_micros(1_500_250),
        ..record("broken.test.", at(2))
    };
    failed.question.record_type = RecordType::Unknown(65_400);
    let allowed = QueryRecord {
        outcome: Outcome::Allowed,
        list: Some("ads".into()),
        allow: Some("*.example.org".into()),
        client: "fd00::7".parse().unwrap(),
        ..record("ok.example.org.", at(3) + Duration::from_millis(7))
    };
    let store = filled(&directory, vec![blocked, failed, allowed]);

    let mut statement = store
        .connection()
        .prepare(
            "SELECT concat_ws('|', event_id, instance, time, client, protocol, name, type, rcode,
                 outcome, ifnull(list, '-'), ifnull(allow, '-'), ifnull(cache, '-'), dnssec,
                 total_ms, ifnull(upstream_ms, '-'), ifnull(failure, '-'))
             FROM query_log ORDER BY id",
        )
        .unwrap();
    let rows: Vec<String> = statement
        .query_map((), |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let expected = [
        "00000000000000aa-0|node-1|2026-01-01T00:00:01.000Z|192.168.1.77|tcp|ads.example.com|A|\
         NOERROR|blocked|ads|-|-|unchecked|0.042|-|-",
        "00000000000000aa-1|node-1|2026-01-01T00:00:02.000Z|192.168.1.77|udp|broken.test|\
         TYPE65400|SERVFAIL|failed|-|-|miss|bogus|1500.25|1500.0|timeout",
        "00000000000000aa-2|node-1|2026-01-01T00:00:03.007Z|fd00::7|udp|ok.example.org|A|\
         NOERROR|allowed|ads|*.example.org|hit|secure|0.042|-|-",
    ];
    assert_eq!(rows, expected);
}

/// The same words come out of the code and out of the view, for every value.
#[test]
fn the_view_agrees_with_the_words_used_elsewhere() {
    let directory = Directory::new();
    let store = filled(&directory, Vec::new());
    let word = |column: &str, value: i64| -> String {
        store.connection().execute_batch("BEGIN").unwrap();
        let sql = format!(
            "INSERT INTO queries (id, run, sequence, client, name, outcome, protocol, type, rcode,
                 dnssec, cache, total) VALUES (1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0);
             INSERT INTO clients VALUES (1, 'c'); INSERT INTO names VALUES (1, 'n', 'n');
             UPDATE queries SET {column} = {value};"
        );
        store.connection().execute_batch(&sql).unwrap();
        let sql = format!("SELECT {column} FROM query_log");
        let word = store.connection().query_row(&sql, (), |row| row.get(0));
        store.connection().execute_batch("ROLLBACK").unwrap();
        word.unwrap()
    };
    for outcome in [
        Outcome::Answered,
        Outcome::Blocked,
        Outcome::Allowed,
        Outcome::Cached,
        Outcome::Failed,
    ] {
        let expected = text::outcome(outcome);
        assert_eq!(word("outcome", outcome_code(outcome)), expected);
    }
    for transport in [
        Transport::Udp,
        Transport::Tcp,
        Transport::Dot,
        Transport::Doh,
    ] {
        let expected = text::transport(transport);
        assert_eq!(word("protocol", transport_code(transport)), expected);
    }
    for cache in [
        CacheLookup::Hit,
        CacheLookup::Stale,
        CacheLookup::Miss,
        CacheLookup::RememberedFailure,
    ] {
        assert_eq!(word("cache", cache_code(cache)), text::cache(cache));
    }
    for dnssec in [
        DnssecStatus::Secure,
        DnssecStatus::Insecure,
        DnssecStatus::Bogus,
        DnssecStatus::Unchecked,
    ] {
        assert_eq!(word("dnssec", dnssec_code(dnssec)), text::dnssec(dnssec));
    }
    for code in 0..=11 {
        let expected = text::response_code(<ResponseCode as From<u16>>::from(code));
        assert_eq!(word("rcode", code.into()), expected);
    }
    for code in [1, 2, 5, 6, 12, 15, 16, 28, 33, 43, 48, 64, 65, 257, 65_400] {
        let expected = text::record_type(RecordType::from(code));
        assert_eq!(word("type", code.into()), expected);
    }
}

#[test]
fn hostile_names_are_stored_as_harmless_text() {
    let directory = Directory::new();
    let injection: &[u8] = b"'); DROP TABLE queries; --";
    let odd: &[u8] = b"\0\n\xff\x1b[31m";
    let long = [b'\''; 63];
    let names = [
        Name::from_labels([injection, b"test"]).unwrap(),
        Name::from_labels([odd, b"test"]).unwrap(),
        Name::from_labels([&long[..], &long, &long, &long[..61]]).unwrap(),
        Name::root(),
    ];
    let records = names.map(|name| named(name, at(0))).to_vec();
    let store = filled(&directory, records);
    assert_eq!(count(&store, "SELECT count(*) FROM queries"), 4);
    let strange = "SELECT count(*) FROM names WHERE name GLOB '*[^!-~]*'";
    assert_eq!(count(&store, strange), 0);
    let found = r"SELECT count(*) FROM query_log WHERE name = '\000\010\255\027[31m.test'";
    assert_eq!(count(&store, found), 1);
    assert_eq!(count(&store, "SELECT max(length(name)) FROM names"), 253);
}

#[test]
fn names_clients_and_lists_are_stored_once() {
    let directory = Directory::new();
    let blocked = |second| QueryRecord {
        list: Some("ads".into()),
        ..record("ads.test.", at(second))
    };
    let mut store = filled(&directory, (0..50).map(blocked).collect());
    store
        .write(&run(), &events(50, (0..50).map(blocked)), false)
        .unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM queries"), 100);
    for table in ["names", "clients", "rules", "runs"] {
        let sql = format!("SELECT count(*) FROM {table}");
        assert_eq!(count(&store, &sql), 1, "{table}");
    }
}

#[test]
fn addresses_are_shortened_before_they_are_stored() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.log()).unwrap();
    let from = |client: &str| QueryRecord {
        client: client.parse().unwrap(),
        ..record("a.test.", at(0))
    };
    let clients = ["10.1.2.3", "10.1.2.99", "2001:db8:1:2:3:4:5:6"];
    store
        .write(&run(), &events(0, clients.map(from)), true)
        .unwrap();
    let all = "SELECT count(*) FROM clients";
    assert_eq!(count(&store, all), 2);
    let known = format!("{all} WHERE address IN ('10.1.2.0', '2001:db8:1::')");
    assert_eq!(count(&store, &known), 2);
    // Not in the free space of the file either.
    drop(store);
    let bytes = fs::read(directory.log()).unwrap();
    for trace in ["10.1.2.3", "10.1.2.99", "2:3:4"] {
        let found = bytes.windows(trace.len()).any(|w| w == trace.as_bytes());
        assert!(!found, "{trace}");
    }
}

/// Many at the same moment, twice over because another process or a clock that was
/// set back can use the same numbers, and at times that no clock should show.
#[test]
fn queries_of_the_same_moment_keep_apart() {
    let directory = Directory::new();
    let same = || (0..40).map(|_| record("a.test.", at(0)));
    let mut store = filled(&directory, same().collect());
    let other = Run {
        token: "bb".to_owned(),
        ..run()
    };
    store.write(&other, &events(0, same()), false).unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM queries"), 80);
    let ids = "SELECT count(DISTINCT event_id) FROM query_log";
    assert_eq!(count(&store, ids), 80);

    let before_1970 = SystemTime::UNIX_EPOCH - Duration::from_secs(9);
    let far = SystemTime::UNIX_EPOCH + Duration::from_secs(1 << 40);
    let odd = [before_1970, far].map(|time| record("a.test.", time));
    // The counter wraps around rather than reaching into the time.
    store
        .write(&run(), &events((1 << COUNTER_BITS) - 1, odd), false)
        .unwrap();
    assert_eq!(count(&store, "SELECT min(id) >> 20 FROM queries"), 0);
    let last = count(&store, "SELECT max(id) >> 20 FROM queries");
    assert_eq!(last, MAX_MILLISECOND);
}

#[test]
fn queries_past_their_time_are_deleted_with_what_only_they_used() {
    let directory = Directory::new();
    let old = |second| QueryRecord {
        client: "10.0.0.1".parse().unwrap(),
        ..record("old.test.", at(second))
    };
    let mut records: Vec<_> = (0..1200).map(old).collect();
    records.push(record("both.test.", at(5)));
    records.push(record("both.test.", at(31 * DAY)));
    records.push(record("new.test.", at(31 * DAY)));
    let mut store = filled(&directory, records);
    let limits = limits(30, PLENTY);

    // Within the hour of grace, nothing happens.
    let soon = at(30 * DAY + HOUR - 1);
    assert_eq!(maintain(&mut store, soon, &limits), []);

    // Nor on the word of a doubtful clock.
    let done = store.maintain(at(900 * DAY), false, &limits).unwrap();
    assert_eq!(done, Maintained::default());

    // Then everything past the limit goes, not only past the hour, and in steps.
    let pruned = maintain(&mut store, at(30 * DAY + HOUR + 1), &limits);
    let (steps, last) = pruned.split_at(2);
    assert_eq!(steps, [(Pruned::Age, 500), (Pruned::Age, 500)]);
    assert_eq!(last, [(Pruned::Age, 201)]);
    assert_eq!(count(&store, "SELECT count(*) FROM queries"), 2);
    assert_eq!(count(&store, "SELECT count(*) FROM query_log"), 2);
    let names = "SELECT count(*) FROM names";
    assert_eq!(count(&store, names), 2);
    assert_eq!(
        count(&store, &format!("{names} WHERE name = 'old.test'")),
        0
    );
    assert_eq!(count(&store, "SELECT count(*) FROM clients"), 1);
}

/// Writes far more than fits, as fast as possible.
#[test]
fn the_log_stays_below_its_size_and_keeps_the_newest() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.log()).unwrap();
    let limits = limits(30, 16 * 1024 * 1024);
    let mut largest = 0;
    let mut pruned = 0;
    for batch in 0..150 {
        let first = batch * 1000;
        // Every name is new, as when a device asks for random ones.
        let records =
            (first..first + 1000).map(|n| record(&format!("host-{n}.random.test."), at(n)));
        store.write(&run(), &events(first, records), false).unwrap();
        for (reason, rows) in maintain(&mut store, at(first + 1000), &limits) {
            assert_eq!(reason, Pruned::Size);
            pruned += rows;
        }
        largest = largest.max(store.usage().unwrap().file_bytes);
    }
    assert!(largest <= limits.max_bytes, "{largest}");
    let kept = count(&store, "SELECT count(*) FROM queries");
    assert_eq!(u64::try_from(kept).unwrap() + pruned, 150_000);
    // Not all thrown away, and nothing missing between the oldest and the newest.
    assert!(kept > 20_000, "{kept}");
    let span = "SELECT max(sequence) - min(sequence) + 1 FROM queries";
    assert_eq!(count(&store, span), kept);
    assert_eq!(count(&store, "SELECT count(*) FROM names"), kept);
    let newest = "SELECT max(sequence) FROM queries";
    assert_eq!(count(&store, newest), 149_999);
}

#[test]
fn a_lower_limit_shrinks_the_file() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.log()).unwrap();
    for batch in 0..150 {
        let first = batch * 1000;
        let records = (first..first + 1000).map(|n| record(&format!("host-{n}.test."), at(n)));
        store.write(&run(), &events(first, records), false).unwrap();
    }
    let small = limits(30, 16 * 1024 * 1024);
    assert!(store.usage().unwrap().database_bytes > small.max_bytes);
    // Somebody who is reading keeps the write-ahead log in use. It must not grow
    // without end meanwhile, and nobody waits.
    let reader = schema::open_read_only(&directory.log()).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM names")
        .unwrap();
    maintain(&mut store, at(150_000), &small);
    let started = std::time::Instant::now();
    let blocked = Maintained {
        full: true,
        ..Maintained::default()
    };
    let done = store.maintain(at(150_000), true, &small).unwrap();
    assert_eq!(done, blocked);
    assert!(started.elapsed() < BUSY_TIMEOUT, "waits for the reader");
    let wal = store.usage().unwrap().wal_bytes;
    assert!(wal < WAL_ALLOWANCE * 3 / 2, "{wal}");

    // The next rounds after that give the space back, while the log stays open.
    reader.execute_batch("COMMIT").unwrap();
    maintain(&mut store, at(150_000), &small);
    assert!(!store.maintain(at(150_000), true, &small).unwrap().full);
    let kept = count(&store, "SELECT count(*) FROM queries");
    let mut size = 0;
    for end in ["", "-wal", "-shm"] {
        size += fs::metadata(beside(&directory.log(), end)).unwrap().len();
    }
    assert_eq!(size, store.usage().unwrap().file_bytes);
    assert!(size <= small.max_bytes, "{size}");
    assert!(kept > 20_000, "{kept}");
}

/// Emptying the write-ahead log waits for the disk. Done for every 500 rows, shrinking
/// took several times as long on a slow disk, and nothing is logged meanwhile.
#[test]
fn shrinking_does_not_wait_for_the_disk_every_time() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.log()).unwrap();
    for batch in 0..150 {
        let first = batch * 1000;
        let records = (first..first + 1000).map(|n| record(&format!("host-{n}.test."), at(n)));
        store.write(&run(), &events(first, records), false).unwrap();
    }
    let small = limits(30, 16 * 1024 * 1024);
    assert!(store.usage().unwrap().file_bytes > small.max_bytes * 5 / 4);
    let (mut rounds, mut emptied, mut before) = (0, 0, u64::MAX);
    loop {
        let more = store.maintain(at(150_000), true, &small).unwrap().more;
        // A round writes something, so a shorter one was emptied in between.
        let wal = store.usage().unwrap().wal_bytes;
        emptied += u32::from(wal < before);
        before = wal;
        rounds += 1;
        if !more {
            break;
        }
    }
    eprintln!("emptied {emptied} times in {rounds} rounds");
    assert!(rounds > 100, "{rounds}");
    assert!(emptied < rounds / 5, "{emptied} times in {rounds} rounds");
    assert!(store.usage().unwrap().file_bytes <= small.max_bytes);
}

#[test]
fn a_damaged_log_stays_until_it_is_old_or_in_the_way() {
    let directory = Directory::new();
    let mut store = filled(&directory, vec![record("a.test.", at(0))]);
    let files = [".corrupt", ".corrupt-wal"].map(|end| beside(&directory.log(), end));
    let damage = |size: u64| {
        for file in &files {
            let file = fs::File::create(file).unwrap();
            file.set_len(size / 2).unwrap();
            file.set_modified(at(0)).unwrap();
        }
    };
    let limits = limits(30, 16 * 1024 * 1024);
    damage(4096);
    let old = at(30 * DAY + 1);
    for (now, trust) in [(at(30 * DAY), true), (old, false)] {
        store.maintain(now, trust, &limits).unwrap();
        assert!(files.iter().all(|file| file.exists()));
    }
    assert_eq!(store.usage().unwrap().aside_bytes, 4096);
    maintain(&mut store, old, &limits);
    assert!(!files.iter().any(|file| file.exists()), "too old");

    // Both together must not exceed the limit, and the current log matters more.
    damage(limits.max_bytes);
    assert_eq!(maintain(&mut store, at(1), &limits), []);
    assert!(!files.iter().any(|file| file.exists()), "too large");
    assert_eq!(count(&store, "SELECT count(*) FROM queries"), 1);
}

/// Set for the process that [`a_killed_process_leaves_whole_batches`] starts.
const VICTIM: &str = "BINNACLE_TEST_LOG_VICTIM";

/// Kills a process while it writes, many times over, at whatever point it is at.
#[test]
fn a_killed_process_leaves_whole_batches() {
    const BATCH: u64 = 200;
    let this_test = thread::current().name().unwrap().to_owned();
    if let Ok(path) = env::var(VICTIM) {
        let mut store = Store::open(Path::new(&path)).unwrap();
        let run = Run::new("victim".to_owned());
        for batch in 0..u64::MAX {
            let records = (0..BATCH).map(|n| record(&format!("n{n}-{batch}.test."), at(n)));
            let events = events(batch * BATCH, records);
            store.write(&run, &events, false).unwrap();
            // The parent reads this. It comes after the commit.
            eprintln!("stored {}", batch + 1);
        }
    }

    let directory = Directory::new();
    let mut stored = 0;
    for round in 0..8 {
        let mut victim = Command::new(env::current_exe().unwrap())
            .args(["--exact", &this_test, "--nocapture", "--test-threads=1"])
            .env(VICTIM, directory.log())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(victim.stderr.take().unwrap()).lines();
        let mut reported = 0;
        let mut follow = |line: String| {
            if let Some(batches) = line.strip_prefix("stored ") {
                reported = batches.parse().unwrap();
            }
        };
        follow(lines.next().unwrap().unwrap());
        thread::sleep(Duration::from_millis(7 * round));
        victim.kill().unwrap();
        victim.wait().unwrap();
        // What it said before it died.
        lines.map_while(Result::ok).for_each(&mut follow);

        let store = Store::open(&directory.log()).unwrap();
        let whole: String = store
            .connection()
            .query_row("PRAGMA integrity_check", (), |row| row.get(0))
            .unwrap();
        assert_eq!(whole, "ok");
        let rows = count(&store, "SELECT count(*) FROM query_log");
        let batches = u64::try_from(rows).unwrap() / BATCH;
        assert_eq!(u64::try_from(rows).unwrap() % BATCH, 0, "half a batch");
        // At most the one that was committed but not reported yet is extra.
        let new = batches - stored;
        assert!(
            reported >= 1 && (reported..=reported + 1).contains(&new),
            "{reported} {new}"
        );
        stored = batches;
    }
}

/// Retention is a promise about what the file holds, not only about what SQL shows.
#[test]
fn a_deleted_query_is_gone_from_the_file() {
    let directory = Directory::new();
    let old = record("very-private-name.test.", at(0));
    let mut store = filled(&directory, vec![old, record("new.test.", at(40 * DAY))]);
    maintain(&mut store, at(40 * DAY), &limits(30, 1 << 30));
    assert_eq!(count(&store, "SELECT count(*) FROM query_log"), 1);
    drop(store);
    let content = fs::read(directory.log()).unwrap();
    let left = content
        .windows(17)
        .any(|window| window == b"very-private-name");
    assert!(!left, "the name is still in the file");
}

/// What was stored while the clock was wrong must not outlive the retention.
#[test]
fn a_query_from_a_wrong_future_is_deleted_in_time() {
    let directory = Directory::new();
    let ahead = record("ahead.test.", at(10 * 365 * DAY));
    let mut store = filled(&directory, vec![record("true.test.", at(0)), ahead]);
    maintain(&mut store, at(60 * DAY), &limits(30, 1 << 30));
    assert_eq!(count(&store, "SELECT count(*) FROM query_log"), 0);
}

/// How many queries it takes to push everybody else's out of a log of 1 GiB.
#[test]
#[ignore = "a measurement"]
fn measure_hostile_names() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.log()).unwrap();
    for batch in 0..50_u64 {
        let records = (0..1000_u64).map(|n| {
            let unique = (batch * 1000 + n).to_be_bytes();
            let filler = [0xff; 63];
            let labels: [&[u8]; 4] = [&unique, &filler, &filler, &filler];
            named(Name::from_labels(labels).unwrap(), at(batch))
        });
        store
            .write(&run(), &events(batch * 1000, records), false)
            .unwrap();
    }
    let bytes = store.usage().unwrap().live_bytes;
    eprintln!("{} bytes for each query", bytes / 50_000);
}

/// Most queries are deleted together with the pages they are on, which then lie
/// unused in the file.
#[test]
fn deleted_queries_are_not_in_free_pages_either() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.log()).unwrap();
    let old = (0..5000).map(|n| record(&format!("private-{n}.test."), at(0)));
    store.write(&run(), &events(0, old), false).unwrap();
    let new = record("new.test.", at(40 * DAY));
    store.write(&run(), &events(5000, [new]), false).unwrap();
    maintain(&mut store, at(40 * DAY), &limits(30, PLENTY));
    assert!(count(&store, "PRAGMA freelist_count") > 50);
    drop(store);
    let content = fs::read(directory.log()).unwrap();
    assert!(!content.windows(8).any(|window| window == b"private-"));
}
