use std::io::Write as _;

use super::*;
use crate::{
    pipeline::QueryRecord,
    querylog::testing::{Directory, at, events, filled, record, run},
};

/// Queries at one second intervals, numbered from 0, by name, client and outcome.
fn sample(directory: &Directory) -> LogReader {
    let records = [
        ("example.com.", 1, Outcome::Answered),
        ("www.example.com.", 2, Outcome::Cached),
        ("notexample.com.", 1, Outcome::Cached),
        ("example.com.evil.test.", 2, Outcome::Blocked),
        ("a.b.example.com.", 1, Outcome::Blocked),
        ("example-com.test.", 3, Outcome::Failed),
        ("www.example.com.", 1, Outcome::Blocked),
        ("www.example.com.", 3, Outcome::Allowed),
    ];
    let records = (0..)
        .zip(records)
        .map(|(second, (name, client, outcome))| QueryRecord {
            client: [10, 0, 0, client].into(),
            outcome,
            ..record(name, at(second))
        });
    filled(directory, records.collect());
    LogReader::open(&directory.log()).unwrap()
}

/// The numbers of the queries found.
fn found(reader: &LogReader, search: &Search) -> Vec<u64> {
    let page = reader.search(search, None, MAX_LIMIT).unwrap();
    let number = |entry: &LogEntry| entry.event_id.split_once('-').unwrap().1.parse().unwrap();
    page.entries.iter().map(number).collect()
}

fn suffix(name: &str) -> NameFilter {
    NameFilter::Suffix(name.parse().unwrap())
}

#[test]
fn searches_combine_time_client_name_and_outcome() {
    let directory = Directory::new();
    let reader = sample(&directory);
    let all = Search::default;
    let exact = |name: &str| Some(NameFilter::Exact(name.parse().unwrap()));
    for (search, expected) in [
        (all(), &[7, 6, 5, 4, 3, 2, 1, 0][..]),
        (
            Search {
                since: Some(at(2)),
                until: Some(at(5)),
                ..all()
            },
            &[4, 3, 2],
        ),
        (
            Search {
                client: Some("::ffff:10.0.0.2".parse().unwrap()),
                ..all()
            },
            &[3, 1],
        ),
        (
            Search {
                outcome: Some(Outcome::Blocked),
                ..all()
            },
            &[6, 4, 3],
        ),
        (
            Search {
                name: exact("WWW.Example.com."),
                ..all()
            },
            &[7, 6, 1],
        ),
        (
            Search {
                name: exact("com."),
                ..all()
            },
            &[],
        ),
        // The name itself and what is under it, but not what merely looks alike.
        (
            Search {
                name: Some(suffix("Example.com.")),
                ..all()
            },
            &[7, 6, 4, 1, 0],
        ),
        (
            Search {
                name: Some(suffix(".")),
                since: Some(at(6)),
                ..all()
            },
            &[7, 6],
        ),
        (
            Search {
                since: Some(at(1)),
                until: Some(at(100)),
                client: Some([10, 0, 0, 1].into()),
                name: Some(suffix("example.com.")),
                outcome: Some(Outcome::Blocked),
            },
            &[6, 4],
        ),
    ] {
        assert_eq!(found(&reader, &search), expected, "{search:?}");
    }
}

#[test]
fn an_entry_holds_what_was_recorded() {
    let directory = Directory::new();
    let asked = QueryRecord {
        outcome: Outcome::Allowed,
        list: Some("ads".into()),
        allow: Some("x.test".into()),
        cache: Some(CacheLookup::Miss),
        upstream: Some(Duration::from_micros(17)),
        transport: Transport::Tcp,
        client: "fd00::1".parse().unwrap(),
        ..record("x.test.", at(3))
    };
    filled(&directory, vec![asked]);
    let reader = LogReader::open(&directory.log()).unwrap();
    let mut page = reader.search(&Search::default(), None, 1).unwrap();
    assert_eq!(page.next, None);
    let entry = page.entries.pop().unwrap();
    let expected = LogEntry {
        event_id: "00000000000000aa-0".to_owned(),
        instance: "node-1".to_owned(),
        time: at(3),
        client: "fd00::1".parse().unwrap(),
        transport: Transport::Tcp,
        name: "x.test".to_owned(),
        record_type: RecordType::A,
        response_code: ResponseCode::NoError,
        outcome: Outcome::Allowed,
        list: Some("ads".to_owned()),
        allow: Some("x.test".to_owned()),
        cache: Some(CacheLookup::Miss),
        dnssec: DnssecStatus::Secure,
        total: Duration::from_micros(42),
        upstream: Some(Duration::from_micros(17)),
        failure: None,
        id: entry.id,
    };
    assert_eq!(entry, expected);
    assert_eq!(reader.oldest().unwrap(), Some(at(3)));
}

/// Every query comes up exactly once, although new ones arrive between the pages
/// and many share a millisecond.
#[test]
fn pages_stay_stable_while_the_log_grows() {
    let directory = Directory::new();
    let old: Vec<_> = (0..95).map(|n| record("a.test.", at(n / 30))).collect();
    let mut store = filled(&directory, old);
    let reader = LogReader::open(&directory.log()).unwrap();
    let mut seen = Vec::new();
    let mut after = None;
    for page_number in 0..10 {
        let page = reader.search(&Search::default(), after, 10).unwrap();
        assert_eq!(page.entries.len(), if page_number < 9 { 10 } else { 5 });
        seen.extend(page.entries.into_iter().map(|entry| entry.id));
        let new = events(1000 + page_number, [record("new.test.", at(100))]);
        store.write(&run(), &new, false).unwrap();
        // The text form leads to the same place.
        after = page.next.map(|cursor| cursor.to_string().parse().unwrap());
        assert_eq!(after.is_none(), page_number == 9);
    }
    assert_eq!(seen.len(), 95);
    assert!(seen.is_sorted_by(|newer, older| newer > older));
}

#[test]
fn limits_are_kept_within_bounds() {
    let directory = Directory::new();
    let records = (0..1200).map(|n| record(&format!("n{n}.test."), at(n)));
    filled(&directory, records.collect());
    let reader = LogReader::open(&directory.log()).unwrap();
    for (limit, expected) in [(0, 1), (usize::MAX, MAX_LIMIT)] {
        let page = reader.search(&Search::default(), None, limit).unwrap();
        assert_eq!(page.entries.len(), expected);
        assert!(page.next.is_some());
        let top = reader.top_names(&Search::default(), limit).unwrap();
        assert_eq!(top.len(), expected);
    }
    // More names than are looked up one by one.
    let search = Search {
        name: Some(suffix("test.")),
        since: Some(at(1100)),
        ..Search::default()
    };
    assert_eq!(found(&reader, &search).len(), 100);
    let search = Search {
        client: Some([192, 168, 1, 77].into()),
        ..search
    };
    assert_eq!(found(&reader, &search).len(), 100);
}

#[test]
fn the_top_lists_count_within_the_search() {
    let directory = Directory::new();
    let reader = sample(&directory);
    let name = |name: &str, count| (name.to_owned(), count);
    let client = |last, count| (IpAddr::from([10, 0, 0, last]), count);
    let all = Search::default();
    let top = reader.top_names(&all, 2).unwrap();
    assert_eq!(top, [name("www.example.com", 3), name("example.com", 1)]);
    let top = reader.top_clients(&all, 10).unwrap();
    assert_eq!(top, [client(1, 4), client(2, 2), client(3, 2)]);

    let blocked = Search {
        outcome: Some(Outcome::Blocked),
        since: Some(at(4)),
        ..Search::default()
    };
    let top = reader.top_names(&blocked, 10).unwrap();
    assert_eq!(
        top,
        [name("www.example.com", 1), name("a.b.example.com", 1)]
    );
    let top = reader.top_clients(&blocked, 10).unwrap();
    assert_eq!(top, [client(1, 2)]);
}

#[test]
fn a_missing_log_and_a_slow_search_are_errors() {
    let directory = Directory::new();
    let missing = LogReader::open(&directory.log()).err().unwrap();
    assert!(matches!(missing, ReadError::Unavailable(_)));
    // Reading must not create it, or the writer would find a file without tables.
    assert!(!directory.log().exists());

    let reader = sample(&directory);
    reader.clock.deadline.store(0, Relaxed);
    std::thread::sleep(Duration::from_millis(2));
    let endless = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n)
                   SELECT count(*) FROM n";
    let error = reader
        .connection
        .query_row(endless, (), |row| row.get::<_, i64>(0))
        .unwrap_err();
    assert!(matches!(error.into(), ReadError::TooSlow));
    // The next search has its own time.
    assert_eq!(found(&reader, &Search::default()).len(), 8);
}

/// A measurement: how long searches take on a month of a busy home.
#[test]
#[ignore = "a measurement"]
#[allow(clippy::cast_precision_loss, clippy::cast_sign_loss)]
fn measure_searches() {
    const ROWS: u64 = 5_000_000;
    let directory = Directory::new();
    let mut store = filled(&directory, Vec::new());
    let mut random = 1_u64;
    for first in (0..ROWS).step_by(10_000) {
        let records = (first..first + 10_000).map(|n| {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let spread = (random >> 40) as f64 / f64::from(1 << 24);
            // Few names are frequent and many are rare: 50,000 in all.
            let name = (50_000_f64.powf(spread)) as u64;
            let domain = name % 3000;
            QueryRecord {
                client: [192, 168, 1, (random >> 33) as u8 % 40].into(),
                outcome: match (random >> 20) % 100 {
                    0 => Outcome::Failed,
                    1..20 => Outcome::Blocked,
                    20..60 => Outcome::Answered,
                    _ => Outcome::Cached,
                },
                ..record(
                    &format!("host-{name}.domain-{domain}.example."),
                    // 30 days.
                    at(n * 2_592_000 / ROWS),
                )
            }
        });
        store.write(&run(), &events(first, records), false).unwrap();
    }
    drop(store);
    let size = std::fs::metadata(directory.log()).unwrap().len();
    let mut out = std::io::stderr();
    writeln!(
        out,
        "{ROWS} rows, {} MiB, {} bytes each",
        size >> 20,
        size / ROWS
    )
    .unwrap();
    let reader = LogReader::open(&directory.log()).unwrap();
    let all = Search::default;
    let day = Search {
        since: Some(at(29 * 86_400)),
        ..all()
    };
    let blocked = Search {
        outcome: Some(Outcome::Blocked),
        ..all()
    };
    let name = |name| Search { name, ..all() };
    let rare = Name::from_ascii("host-49000.domain-1000.example.").unwrap();
    for (what, search) in [
        ("everything", all()),
        ("one day", day.clone()),
        ("blocked", blocked.clone()),
        (
            "a client, failed",
            Search {
                client: Some([192, 168, 1, 7].into()),
                outcome: Some(Outcome::Failed),
                ..all()
            },
        ),
        ("a rare name", name(Some(NameFilter::Exact(rare)))),
        ("a small domain", name(Some(suffix("domain-2999.example.")))),
        ("a frequent domain", name(Some(suffix("domain-1.example.")))),
        ("a huge domain", name(Some(suffix("example.")))),
        ("an unknown domain", name(Some(suffix("nowhere.")))),
    ] {
        let started = Instant::now();
        let page = reader.search(&search, None, 100);
        let page = page.map(|page| page.entries.len());
        let search_time = started.elapsed();
        let started = Instant::now();
        let top = reader.top_names(&search, 10).map(|top| top.len());
        let top_time = started.elapsed();
        writeln!(
            out,
            "{what}: page of {page:?} in {search_time:.1?}, top names {top:?} in {top_time:.1?}"
        )
        .unwrap();
    }
    let started = Instant::now();
    reader.top_clients(&all(), 10).unwrap();
    writeln!(
        out,
        "top clients of everything in {:.1?}",
        started.elapsed()
    )
    .unwrap();
}
