//! What is written to the query log, and that writing it never hurts DNS.
//!
//! The file is opened with `rusqlite`, as any other program would, while the
//! server runs.

use std::{
    collections::BTreeSet,
    fs::{self, Permissions},
    net::{IpAddr, Ipv4Addr, TcpListener},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    thread::sleep,
    time::{Duration, Instant},
};

use hickory_proto::{op::ResponseCode, rr::RecordType};
use rusqlite::Connection;

use crate::{
    common::{self, Server},
    fake::{
        Files, Lab, PLAIN,
        lists::{ListServer, domains, hosts},
        net,
    },
    filtering::{
        EVENTUALLY, ask_from, burst, check_blocked, check_resolves, eventually, eventually_within,
        raw_question, start, wait_blocked,
    },
    interface::{
        Row, Settings, age_log, log_file, metric, multiply_log, now, open_log, outcome, read_log,
        read_metric,
    },
};

const A: RecordType = RecordType::A;
const TXT: RecordType = RecordType::TXT;
const MIB: u64 = 1 << 20;
/// The longest pause between two attempts to write is 30 seconds. The rest is for the
/// attempt and for the batch to fill.
const RECOVERY: Duration = Duration::from_secs(45);
const DAY: Duration = Duration::from_secs(86_400);

/// Waits until this many rows match, and returns them. Fails on more.
#[track_caller]
fn wait_rows(state: &Path, count: usize, matching: impl Fn(&Row) -> bool) -> Vec<Row> {
    let found = eventually("rows in the log", || {
        let all = read_log(state)?;
        let found: Vec<_> = all.iter().filter(|row| matching(row)).cloned().collect();
        if found.len() < count {
            return Err(format!("{} of {count} rows in {all:#?}", found.len()));
        }
        Ok(found)
    });
    assert_eq!(found.len(), count, "{found:#?}");
    found
}

/// Every kind of outcome, and every field that ruling 2 names.
#[test]
fn q01_every_field() {
    let files = Files::new();
    let state = files.directory("state");
    let names = ["canary.invalid", "www.plain.lab", "www.plain.test"];
    let web = ListServer::with("/ads", hosts(&names));
    web.publish("/zone", domains(&["canary2.invalid", "remote.lab"]));
    let settings = Settings::new()
        .list(&web.url("/ads"))
        .list(&web.url("/zone"))
        .allow("*.plain.test")
        .state(&state);
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    wait_blocked(server, "canary.invalid.");
    wait_blocked(server, "canary2.invalid.");
    let before = now();
    check_blocked(server, "WWW.plain.lab.", RecordType::AAAA);
    check_blocked(server, "www.remote.lab.", TXT);
    check_resolves(server, "www.plain.test.", "192.0.2.6");
    server.query_tcp("www.nsec.test.", A);
    server.query("www.nsec.test.", A);
    server.query("missing.nsec.test.", TXT);
    lab.net
        .behave(PLAIN, net::fails_with(ResponseCode::ServFail));
    server.query("broken.plain.test.", A);
    let after = now();

    let one = |name: &str| {
        let row = wait_rows(&state, 1, |row| row.name == name).remove(0);
        assert_eq!(row.client, "127.0.0.1", "{row:?}");
        // Whole milliseconds are precise enough.
        let time = before - 0.002..=after + 0.002;
        assert!(time.contains(&row.time), "not in {time:?}: {row:?}");
        assert!((0.0..10.0).contains(&row.total), "{row:?}");
        row
    };

    let blocked = one("www.plain.lab");
    assert_eq!(blocked.outcome, outcome::BLOCKED);
    assert_eq!((&*blocked.kind, &*blocked.rcode), ("aaaa", "noerror"));
    assert_eq!(blocked.protocol, "udp");
    assert_eq!(blocked.list, Some(web.label("/ads")));
    let nothing = (blocked.allow, blocked.cache, blocked.upstream);
    assert_eq!(nothing, (None, None, None));

    // By an entry for the zone above it.
    let below = one("www.remote.lab");
    assert_eq!((&*below.outcome, &*below.kind), (outcome::BLOCKED, "txt"));
    assert_eq!(below.list, Some(web.label("/zone")));

    let allowed = one("www.plain.test");
    assert_eq!(allowed.outcome, outcome::ALLOWED);
    assert_eq!(allowed.rcode, "noerror");
    assert_eq!(allowed.allow.as_deref(), Some("*.plain.test"));
    assert_eq!(allowed.cache.as_deref(), Some("miss"));
    assert!(allowed.upstream.is_some_and(|time| time <= allowed.total));

    let twice = wait_rows(&state, 2, |row| row.name == "www.nsec.test");
    let [fresh, cached] = &twice[..] else {
        panic!("another kind of page or number of rows")
    };
    assert_eq!(fresh.outcome, outcome::ANSWERED);
    assert_eq!(fresh.protocol, "tcp");
    assert_eq!(fresh.cache.as_deref(), Some("miss"));
    assert_eq!(fresh.dnssec.as_deref(), Some("secure"));
    assert!(fresh.upstream.is_some());
    assert_eq!(cached.outcome, outcome::CACHED);
    assert_eq!(cached.protocol, "udp");
    assert_eq!(cached.cache.as_deref(), Some("hit"));
    assert_eq!(cached.dnssec.as_deref(), Some("secure"));
    assert_eq!(cached.upstream, None);
    for row in &twice {
        assert_eq!((&row.list, &row.allow), (&None, &None), "{row:?}");
    }

    let missing = one("missing.nsec.test");
    assert_eq!(missing.outcome, outcome::ANSWERED);
    assert_eq!(missing.rcode, "nxdomain");

    let failed = one("broken.plain.test");
    assert_eq!(failed.outcome, outcome::FAILED);
    assert_eq!(failed.rcode, "servfail");

    let mode: String = open_log(&state)
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal", "ruling 8");
}

/// A single query appears without others to fill a batch; a stop writes what is
/// left; and a restart adds to the file.
#[test]
fn q02_nothing_is_lost_over_a_restart() {
    let files = Files::new();
    let state = files.directory("state");
    let settings = Settings::new().state(&state);
    let Some(mut lab) = start(settings.clone().launch()) else {
        return;
    };
    lab.server.query("www.plain.test.", A);
    wait_rows(&state, 1, |row| row.name == "www.plain.test");
    burst(&lab.server, 500, |n| format!("n{n}.plain.test."));
    lab.restart(settings.launch());
    let rows = read_log(&state).unwrap();
    assert_eq!(rows.len(), 501, "rows after a clean stop");
    lab.server.query("www.nsec.test.", A);
    wait_rows(&state, 502, |_| true);
}

/// Rows that are written and drops that are counted add up to the queries.
#[track_caller]
fn check_accounts(server: &Server, state: &Path) {
    eventually("rows + drops = queries", || {
        #[allow(clippy::cast_precision_loss)]
        let rows = read_log(state)?.len() as f64;
        let read = |name| read_metric(server, name, "").ok_or(format!("no {name}"));
        let (dropped, queries) = (read(metric::DROPPED)?, read(metric::QUERIES)?);
        let equal = (rows + dropped - queries).abs() < 0.5;
        equal
            .then_some(())
            .ok_or(format!("{rows} + {dropped} is not {queries}"))
    });
}

/// Asks different blocked names, which cost the server the least, until the log
/// has dropped something. Every answer has to be prompt.
#[track_caller]
fn flood_until_drops(server: &Server) {
    let start = Instant::now();
    let long = "x".repeat(60);
    let mut round = 0;
    let dropped = || read_metric(server, metric::DROPPED, "").expect("no metric for drops");
    let before = dropped();
    while dropped() <= before {
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "{} queries and none was dropped",
            round * 5_000
        );
        let name = |n| format!("n{n}-{round}.{long}.{long}.ads.invalid.");
        burst(server, 5_000, name);
        round += 1;
    }
}

/// Ruling 3. Another program holds the lock that writers need, as a backup or a
/// slow disk would, for as long as it takes.
#[test]
fn q03_a_stuck_log_drops_rows_and_not_queries() {
    let files = Files::new();
    let state = files.directory("state");
    let web = ListServer::with("/ads", domains(&["ads.invalid"]));
    let settings = Settings::new().list(&web.url("/ads")).state(&state);
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    assert_eq!(read_metric(server, metric::DROPPED, ""), Some(0.0));
    wait_blocked(server, "ads.invalid.");
    wait_rows(&state, 1, |row| row.outcome == outcome::BLOCKED);
    let lock = open_log(&state).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    flood_until_drops(server);
    check_resolves(server, "www.plain.test.", "192.0.2.6");
    lock.execute_batch("ROLLBACK").unwrap();
    // It goes on by itself, and nothing disappeared without being counted.
    eventually("logs again", || {
        server.query("www.nsec.test.", A);
        let rows = read_log(&state)?;
        let found = rows.iter().any(|row| row.name == "www.nsec.test");
        found.then_some(()).ok_or("no new row".to_owned())
    });
    check_accounts(server, &state);
}

/// Decision 22: 30 days, or as set. The age of rows is changed in the file.
#[test]
fn q04_old_rows_are_deleted() {
    let files = Files::new();
    let state = files.directory("state");
    let settings = Settings::new().state(&state);
    let Some(mut lab) = start(settings.clone().launch()) else {
        return;
    };
    let mut log_as = |days: u32, name: &str, settings: &Settings| {
        lab.server.query(name, A);
        let name = name.trim_end_matches('.').to_owned();
        wait_rows(&state, 1, |row| row.name == name);
        assert!(lab.server.stop().success());
        age_log(&state, DAY * days);
        lab.server = lab
            .try_another(settings.clone().launch())
            .unwrap_or_else(|(status, log)| panic!("{status}: {}", log.join("\n")));
    };
    // The first gets 2 + 29 = 31 days old.
    log_as(2, "www.plain.test.", &settings);
    log_as(29, "www.nsec.test.", &settings);
    let has = |name| {
        let rows = read_log(&state)?;
        Ok::<_, String>(rows.iter().any(|row| row.name == name))
    };
    eventually("the row of 31 days is deleted", || {
        let there = has("www.plain.test")?;
        (!there).then_some(()).ok_or("it is there".to_owned())
    });
    assert_eq!(has("www.nsec.test"), Ok(true), "the one of 29 days is not");

    lab.restart(settings.retention_days(7).launch());
    eventually("with 7 days that one goes too", || {
        let there = has("www.nsec.test")?;
        (!there).then_some(()).ok_or("it is there".to_owned())
    });
}

/// What the log takes on disk, with its companions.
fn log_size(state: &Path) -> u64 {
    let file = log_file(state).unwrap();
    ["", "-wal", "-shm"]
        .iter()
        .filter_map(|end| fs::metadata(format!("{}{end}", file.display())).ok())
        .map(|metadata| metadata.len())
        .sum()
}

/// The oldest rows go first, and the disk space comes back.
#[test]
fn q05_the_size_is_capped() {
    const CAP: u64 = 16 * MIB;
    let files = Files::new();
    let state = files.directory("state");
    let settings = Settings::new().state(&state);
    let Some(mut lab) = start(settings.clone().launch()) else {
        return;
    };
    burst(&lab.server, 1_000, |n| format!("n{n}.filler.plain.test."));
    lab.server.query("www.plain.test.", A);
    wait_rows(&state, 1_001, |_| true);
    assert!(lab.server.stop().success());
    multiply_log(&state, 9);
    let before = log_size(&state);
    assert!(before > 2 * CAP, "only {before} bytes; add more rows");

    let started = lab.try_another(settings.log_max_mib(CAP / MIB).launch());
    lab.server = started.unwrap_or_else(|(status, log)| panic!("{status}: {}", log.join("\n")));
    lab.server.query("www.nsec.test.", A);
    // Looks at the size alone at first, because a reader keeps SQLite from
    // giving space back. The write-ahead log may keep some on top.
    eventually("the log shrinks to its cap", || {
        let size = log_size(&state);
        (size <= CAP * 3 / 2)
            .then_some(())
            .ok_or(format!("{size} bytes"))
    });
    let rows = eventually("the newest row is kept", || {
        let rows = read_log(&state)?;
        let newest = rows.last().map(|row| row.name.clone());
        (newest.as_deref() == Some("www.nsec.test"))
            .then_some(rows.len())
            .ok_or(format!("newest {newest:?}"))
    });
    assert!(rows > 1_000, "deleted nearly all: {rows} left");
}

/// Off by default, as decided. The whole file is searched, not only the column.
#[test]
fn q06_ipv4_clients_can_be_anonymous() {
    let client = IpAddr::V4(Ipv4Addr::new(127, 77, 88, 99));
    for (anonymous, expected) in [(false, "127.77.88.99"), (true, "127.77.88.0")] {
        let files = Files::new();
        let state = files.directory("state");
        let mut settings = Settings::new().state(&state);
        if anonymous {
            settings = settings.anonymise();
        }
        let Some(mut lab) = start(settings.launch()) else {
            return;
        };
        ask_from(&lab.server, client, "www.plain.test.");
        let rows = wait_rows(&state, 1, |_| true);
        assert_eq!(rows[0].client, expected);
        assert!(lab.server.stop().success());
        let whole = b"127.77.88.99";
        let found = crate::interface::files(&state).iter().any(|file| {
            let bytes = fs::read(file).unwrap();
            bytes.windows(whole.len()).any(|part| part == whole)
        });
        assert_eq!(found, !anonymous, "the whole address in the files");
    }
}

/// The only IPv6 address that every machine has is `::1`, of which the first 48
/// bits are zero.
#[test]
fn q06_ipv6_clients_can_be_anonymous() {
    if let Err(error) = TcpListener::bind("[::1]:0") {
        common::skip(&format!("no IPv6 loopback: {error}"));
        return;
    }
    for (anonymous, expected) in [(false, "::1"), (true, "::")] {
        let files = Files::new();
        let state = files.directory("state");
        let mut settings = Settings::new().state(&state);
        if anonymous {
            settings = settings.anonymise();
        }
        let settings = settings.env("BINNACLE_DNS_LISTEN", "[::1]:0");
        let Some(lab) = start(settings.launch()) else {
            return;
        };
        lab.server.query("www.plain.test.", A);
        let rows = wait_rows(&state, 1, |_| true);
        assert_eq!(rows[0].client, expected);
    }
}

/// What to put in front of the binary so that file permissions apply to it. Root
/// is above them, so it has to give that right up.
pub fn without_privileges() -> &'static [&'static str] {
    let root = fs::metadata("/proc/self").unwrap().uid() == 0;
    if root {
        &[
            "setpriv",
            "--bounding-set=-dac_override,-dac_read_search,-fowner,-chown",
        ]
    } else {
        &[]
    }
}

/// Makes a directory read-only and back, also when the test fails.
pub struct ReadOnly(PathBuf);

impl ReadOnly {
    pub fn new(directory: &Path) -> Self {
        Self::set(directory, 0o555, 0o444);
        // Otherwise the test would pass without testing anything.
        let words = [without_privileges(), &["touch"]].concat();
        let touched = Command::new(words[0])
            .args(&words[1..])
            .arg(directory.join("probe"))
            .output()
            .unwrap();
        assert!(!touched.status.success(), "the directory is still writable");
        Self(directory.to_owned())
    }

    fn set(directory: &Path, directories: u32, files: u32) {
        fs::set_permissions(directory, Permissions::from_mode(directories)).unwrap();
        for entry in fs::read_dir(directory).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                Self::set(&path, directories, files);
            } else {
                fs::set_permissions(path, Permissions::from_mode(files)).unwrap();
            }
        }
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        Self::set(&self.0, 0o755, 0o644);
    }
}

#[track_caller]
fn assert_complains(lab: &Lab) {
    eventually("the log says so", || {
        let log = lab.server.log();
        let loud = log
            .iter()
            .any(|line| line.contains(" WARN ") || line.contains(" ERROR "));
        // One that is not about the recursion overrides of these tests.
        let about = log.iter().any(|line| {
            (line.contains(" WARN ") || line.contains(" ERROR ")) && !line.contains("override")
        });
        (loud && about)
            .then_some(())
            .ok_or("no warning and no error".to_owned())
    });
}

/// Empty, and with files from an earlier run, whose list must still be used.
#[test]
fn q07_dns_works_with_a_read_only_state_directory() {
    let files = Files::new();
    let state = files.directory("state");
    let mut web = ListServer::with("/ads", hosts(&["canary.invalid", "www.plain.lab"]));
    let settings = Settings::new().list(&web.url("/ads")).state(&state);
    let sealed = settings.clone().through(without_privileges());
    let read_only = ReadOnly::new(&state);
    let Some(mut lab) = start(sealed.clone().launch()) else {
        return;
    };
    let check = |lab: &Lab| {
        wait_blocked(&lab.server, "canary.invalid.");
        check_blocked(&lab.server, "www.plain.lab.", A);
        check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
        burst(&lab.server, 2_000, |n| format!("n{}.plain.test.", n % 50));
        assert_complains(lab);
    };
    check(&lab);
    drop(read_only);

    lab.restart(settings.launch());
    wait_blocked(&lab.server, "canary.invalid.");
    wait_rows(&state, 1, |row| {
        row.name == "canary.invalid" && row.outcome == outcome::BLOCKED
    });
    assert!(lab.server.stop().success());
    let _read_only = ReadOnly::new(&state);
    web.stop();
    let started = lab.try_another(sealed.launch());
    lab.server = started.unwrap_or_else(|(status, log)| panic!("{status}: {}", log.join("\n")));
    check(&lab);
}

/// A limit on the size of files stands in for a full disk: writes fail in the
/// same way, though with EFBIG instead of ENOSPC. The container test uses a real
/// file system without space.
#[test]
fn q08_dns_works_with_a_full_disk() {
    let files = Files::new();
    let state = files.directory("state");
    let web = ListServer::with("/ads", domains(&["ads.invalid"]));
    // The shell's unit is 512 bytes or 1 KiB. The signal would end the process.
    let limit = "trap '' XFSZ; ulimit -S -f 256; exec \"$@\"";
    let settings = Settings::new()
        .list(&web.url("/ads"))
        .state(&state)
        .through(&["sh", "-c", limit, "sh"]);
    let Some(mut lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, "ads.invalid.");
    flood_until_drops(&lab.server);
    check_blocked(&lab.server, "ads.invalid.", A);
    check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
    assert_complains(&lab);
    assert!(lab.server.is_running());

    // The pause between attempts grows with every failure.
    eventually("several attempts", || {
        let failures = read_metric(&lab.server, metric::WRITE_ERRORS, "").unwrap_or(0.0);
        (failures >= 4.0)
            .then_some(())
            .ok_or(format!("{failures} attempts"))
    });

    // Somebody makes room. It logs again without a restart, and soon enough that
    // nobody gives up on it.
    let raised = Command::new("prlimit")
        .arg(format!("--pid={}", lab.server.process_id()))
        .arg("--fsize=unlimited:unlimited")
        .status()
        .unwrap();
    assert!(raised.success());
    eventually_within(RECOVERY, "logs again", || {
        lab.server.query("www.nsec.test.", A);
        let rows = read_log(&state)?;
        let found = rows.iter().any(|row| row.name == "www.nsec.test");
        found.then_some(()).ok_or("no new row".to_owned())
    });
    check_accounts(&lab.server, &state);
}

/// What a crash or a bad disk leaves behind. Whether the file is set aside or the
/// log stays off is not agreed; DNS works either way.
#[test]
fn q09_dns_works_with_a_damaged_log() {
    let files = Files::new();
    let state = files.directory("state");
    let settings = Settings::new().state(&state);
    let Some(mut lab) = start(settings.clone().launch()) else {
        return;
    };
    lab.server.query("www.plain.test.", A);
    wait_rows(&state, 1, |_| true);
    assert!(lab.server.stop().success());
    let file = log_file(&state).unwrap();
    let mut bytes = fs::read(&file).unwrap();
    bytes[100..].fill(0xA5);
    fs::write(&file, bytes).unwrap();
    // Its journal could still hold every page.
    for end in ["-wal", "-shm"] {
        let _ = fs::remove_file(format!("{}{end}", file.display()));
    }
    let started = lab.try_another(settings.launch());
    lab.server = started.unwrap_or_else(|(status, log)| panic!("{status}: {}", log.join("\n")));
    check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
    burst(&lab.server, 2_000, |n| format!("n{}.plain.test.", n % 50));
    assert_complains(&lab);
    assert!(lab.server.is_running());
}

/// A log from before DNS over TLS and HTTPS (format 1, up to version 0.4.0) is taken
/// over with everything in it. Such a version then refuses the file, as this one does
/// with what comes after it.
#[test]
fn q17_logs_of_other_versions() {
    let files = Files::new();
    let state = files.directory("state");
    let settings = Settings::new().state(&state);
    let Some(mut lab) = start(settings.clone().launch()) else {
        return;
    };
    // Starts again with a file as an older version leaves it.
    assert!(lab.server.stop().success());
    let file = log_file(&state).unwrap();
    fs::remove_file(&file).unwrap();
    let log = Connection::open(&file).unwrap();
    log.execute_batch(include_str!("../../src/querylog/schema_v1.sql"))
        .unwrap();
    log.execute_batch(&format!(
        "PRAGMA application_id = 0x424e434c; PRAGMA user_version = 1; PRAGMA journal_mode = WAL;
         INSERT INTO runs VALUES (1, 'aa', 'old');
         INSERT INTO clients VALUES (1, '192.168.1.7');
         INSERT INTO names VALUES (1, 'old.test', 'test.old');
         INSERT INTO queries (id, run, sequence, client, name, outcome, protocol, type, rcode,
             dnssec, total) VALUES ({0} << 20, 1, 0, 1, 1, 0, 0, 1, 0, 1, 9),
             (({0} << 20) + 1, 1, 1, 1, 1, 0, 1, 1, 0, 1, 9);",
        Duration::from_secs_f64(now() - 60.0).as_millis()
    ))
    .unwrap();
    drop(log);

    let run = || {
        let started = lab.try_another(settings.clone().launch());
        started.unwrap_or_else(|(status, log)| panic!("{status}: {}", log.join("\n")))
    };
    let mut server = run();
    check_resolves(&server, "www.plain.test.", "192.0.2.6");
    wait_rows(&state, 1, |row| row.name == "www.plain.test");
    let old = wait_rows(&state, 2, |row| row.name == "old.test");
    let told: Vec<_> = old.iter().map(|row| (&*row.protocol, &row.id)).collect();
    let id = |number: u8| Some(format!("aa-{number}"));
    assert_eq!(told, [("udp", &id(0)), ("tcp", &id(1))]);
    assert!(server.stop().success());

    let log = open_log(&state).unwrap();
    let version: i64 = log
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 2);
    log.pragma_update(None, "user_version", version + 1)
        .unwrap();
    drop(log);
    let before = fs::read(&file).unwrap();
    let mut server = run();
    check_resolves(&server, "www.plain.test.", "192.0.2.6");
    eventually("a complaint", || {
        let log = server.log();
        let found = log
            .iter()
            .any(|line| line.contains("the file has format 3"));
        found.then_some(()).ok_or(log.join("\n"))
    });
    assert_eq!(read_metric(&server, "binnacle_query_log_up", ""), Some(0.0));
    assert!(server.stop().success());
    assert_eq!(fs::read(&file).unwrap(), before);
}

/// A device chooses these names, and any byte is allowed.
#[test]
fn q10_hostile_names_are_only_data() {
    let files = Files::new();
    let state = files.directory("state");
    let Some(lab) = start(Settings::new().state(&state).launch()) else {
        return;
    };
    let labels: [&[u8]; 5] = [
        b"'); DROP TABLE queries; --",
        b"\"quoted\\",
        b"line\nbreak\0nul",
        b"\xff\xfe\x80",
        b"dot.inside",
    ];
    for label in labels {
        lab.server
            .send_udp(&raw_question(&[label, b"plain", b"test"], A));
    }
    let rows = wait_rows(&state, labels.len(), |_| true);
    let names: BTreeSet<_> = rows.iter().map(|row| &row.name).collect();
    assert_eq!(names.len(), labels.len(), "{names:#?}");
    for name in names {
        assert!(name.ends_with(".plain.test"), "{name:?}");
        assert!(!name.contains(['\n', '\0']), "not escaped: {name:?}");
    }
}

/// Ruling 14: rows of several instances will be merged, so ids must differ even
/// between instances that were started together with the same name, and after a
/// restart.
#[test]
fn q11_event_ids_never_collide() {
    let files = Files::new();
    let states = ["one", "two"].map(|name| files.directory(name));
    let settings = |state| Settings::new().state(state).instance("Kitchen-Pi");
    let Some(mut lab) = start(settings(&states[0]).launch()) else {
        return;
    };
    let ask = |server: &Server| burst(server, 1_000, |n| format!("n{}.plain.test.", n % 50));
    let mut other = lab
        .try_another(settings(&states[1]).launch())
        .unwrap_or_else(|(status, log)| panic!("{status}: {}", log.join("\n")));
    std::thread::scope(|scope| {
        scope.spawn(|| ask(&other));
        ask(&lab.server);
    });
    lab.restart(settings(&states[0]).launch());
    ask(&lab.server);
    assert!(lab.server.stop().success());
    assert!(other.stop().success());

    let mut ids = BTreeSet::new();
    let mut rows = 0;
    for state in &states {
        for row in read_log(state).unwrap() {
            assert_eq!(row.instance.as_deref(), Some("kitchen-pi"), "{row:?}");
            let id = row.id.clone().unwrap_or_else(|| panic!("no id: {row:?}"));
            assert!(ids.insert(id), "an id twice: {row:?}");
            rows += 1;
        }
    }
    assert_eq!(rows, 3_000);
}

/// Without a name the instance still has one, or a merged log could not say who
/// answered.
#[test]
fn q12_an_instance_has_a_name_by_default() {
    let files = Files::new();
    let state = files.directory("state");
    let Some(lab) = start(Settings::new().state(&state).launch()) else {
        return;
    };
    lab.server.query("www.plain.test.", A);
    let rows = wait_rows(&state, 1, |_| true);
    assert!(rows[0].instance.is_some(), "{rows:?}");
}

/// Requests that are refused before they are looked up are not queries, as in the
/// metrics.
#[test]
fn q13_metrics_and_log_agree() {
    let files = Files::new();
    let state = files.directory("state");
    let Some(lab) = start(Settings::new().state(&state).launch()) else {
        return;
    };
    burst(&lab.server, 300, |n| format!("n{}.plain.test.", n % 30));
    lab.server.query("www.plain.test.", RecordType::ANY);
    let mut refused = common::question("www.plain.test.", A);
    refused.metadata.recursion_desired = false;
    lab.server.send_udp(&refused);
    check_accounts(&lab.server, &state);
    let start = Instant::now();
    while start.elapsed() < EVENTUALLY {
        let written = read_metric(&lab.server, metric::WRITTEN, "").expect("no metric for rows");
        if (written - 300.0).abs() < 0.5 {
            return;
        }
        sleep(Duration::from_millis(50));
    }
    panic!("{} does not reach 300", metric::WRITTEN);
}

/// Who looks up what is private: the files are for their user alone.
#[test]
fn q14_the_log_is_private() {
    let files = Files::new();
    let state = files.directory("state");
    let settings = Settings::new().state_without_log(&state).log_from_env();
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    lab.server.query("www.plain.test.", A);
    wait_rows(&state, 1, |row| row.name == "www.plain.test");
    let log = log_file(&state).unwrap();
    for end in ["", "-wal", "-shm"] {
        let file = format!("{}{end}", log.display());
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{file} has mode {mode:o}");
    }
}

/// Keeping lists over a restart is no wish to keep queries.
#[test]
fn q15_a_state_directory_alone_keeps_no_queries() {
    let files = Files::new();
    let state = files.directory("state");
    let web = ListServer::with("/ads", hosts(&["canary.invalid"]));
    let settings = Settings::new().list(&web.url("/ads"));
    let Some(mut lab) = start(settings.state_without_log(&state).launch()) else {
        return;
    };
    wait_blocked(&lab.server, "canary.invalid.");
    check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
    assert!(lab.server.stop().success());
    let kept = crate::interface::files(&state);
    assert_eq!(log_file(&state), None, "{kept:?}");
    assert!(!kept.is_empty(), "the list was not kept");
    for file in kept {
        let bytes = fs::read(&file).unwrap();
        for name in [&b"plain.test"[..], b"plain\x04test"] {
            let found = bytes.windows(name.len()).any(|part| part == name);
            assert!(!found, "a query in {}", file.display());
        }
    }
}

/// Whoever asks for a log that has nowhere to go hears of it at once.
#[test]
fn q16_a_log_needs_a_directory() {
    let Some(lab) = start(Settings::new().launch()) else {
        return;
    };
    for settings in [Settings::new().log(), Settings::new().log_from_env()] {
        let Err((status, log)) = lab.try_another(settings.launch()) else {
            panic!("it started");
        };
        assert!(!status.success());
        let log = log.join("\n");
        assert!(log.contains("--state-dir"), "{log}");
    }
}
