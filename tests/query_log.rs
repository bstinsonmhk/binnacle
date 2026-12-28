//! The query log and the JSON events, seen from outside the real binary.
//!
//! No name can be resolved here, so every query fails unless its name is blocked.
//! What the log makes of other outcomes is tested next to its code.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

mod common;

use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use binnacle_dns::{
    app::LISTENING,
    block::Source,
    pipeline::Outcome,
    querylog::{FILE_NAME, LogReader, NameFilter, Search},
};
use common::question;
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RecordType,
};
use serde_json::Value;

const PATIENCE: Duration = Duration::from_secs(20);

/// An empty directory for one test.
fn directory(test: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("query-log-{test}"));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

/// The binary with its stdout in our hands. Killed when dropped.
struct Server {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
    dns: String,
    http: String,
}

impl Server {
    /// Root servers that cannot be reached, so that the internet does not matter.
    fn start(directory: &Path, args: &[&str]) -> Self {
        let (hints, anchor) = (directory.join("root.hints"), directory.join("root.key"));
        fs::write(
            &hints,
            ". 3600 NS a.rootsrv.\na.rootsrv. 3600 A 127.0.0.1\n",
        )
        .unwrap();
        let key = ". 172800 IN DNSKEY 257 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=\n";
        fs::write(&anchor, key).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_binnacle-dns"))
            .arg("--root-hints")
            .arg(&hints)
            .arg("--trust-anchor")
            .arg(&anchor)
            .args(["--upstream-port=1", "--allow-nameserver-net=127.0.0.0/8"])
            .args(args)
            .env("BINNACLE_DNS_LISTEN", "127.0.0.1:0")
            .env("BINNACLE_HTTP_LISTEN", "127.0.0.1:0")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let log = Arc::new(Mutex::new(Vec::new()));
        let lines = Arc::clone(&log);
        thread::spawn(move || {
            for line in stderr.lines().map_while(Result::ok) {
                eprintln!("[binnacle-dns] {line}");
                lines.lock().unwrap().push(line);
            }
        });
        let mut server = Self {
            child,
            log,
            dns: String::new(),
            http: String::new(),
        };
        server.dns = server.listens("dns");
        server.http = server.listens("http");
        server
    }

    /// Waits for the address of a listener.
    fn listens(&self, service: &str) -> String {
        let service = format!("service=\"{service}\"");
        let line = self.logs(&|line| line.contains(LISTENING) && line.contains(&service));
        let address = line
            .split_whitespace()
            .find_map(|w| w.strip_prefix("address="));
        address.unwrap().to_owned()
    }

    /// Waits for a line in the log.
    fn logs(&self, wanted: &dyn Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let found = self
                .log
                .lock()
                .unwrap()
                .iter()
                .find(|line| wanted(line))
                .cloned();
            if let Some(line) = found {
                return line;
            }
            assert!(Instant::now() < deadline, "not in the log");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Asks for a name that is not blocked.
    fn ask(&self, name: &str) {
        assert_eq!(self.response_code(name), ResponseCode::ServFail);
    }

    fn response_code(&self, name: &str) -> ResponseCode {
        let request = question(name, RecordType::A);
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(PATIENCE)).unwrap();
        socket
            .send_to(&request.to_vec().unwrap(), &self.dns)
            .unwrap();
        let mut buffer = [0; 1500];
        let length = socket.recv(&mut buffer).expect("no answer");
        let response = Message::from_vec(&buffer[..length]).unwrap();
        response.metadata.response_code
    }

    /// The value of a metric, or `None` if there is no such series.
    fn metric(&self, series: &str) -> Option<f64> {
        use std::io::Write;
        let mut stream = std::net::TcpStream::connect(&self.http).unwrap();
        let request = b"GET /metrics HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";
        stream.write_all(request).unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        let value = text
            .lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))?;
        Some(value.parse().unwrap())
    }

    fn wait_for(&self, series: &str, expected: f64) {
        let deadline = Instant::now() + PATIENCE;
        while self.metric(series) != Some(expected) {
            assert!(
                Instant::now() < deadline,
                "{series}: {:?}",
                self.metric(series)
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn stdout(&mut self) -> ChildStdout {
        self.child.stdout.take().unwrap()
    }

    /// Sends SIGTERM and returns how long the process took to exit.
    fn terminate(&mut self) -> Duration {
        let started = Instant::now();
        let id = self.child.id().to_string();
        let status = Command::new("kill").args(["-TERM", &id]).status().unwrap();
        assert!(status.success());
        while started.elapsed() < PATIENCE {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                return started.elapsed();
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("did not stop after SIGTERM");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_query_is_in_the_log_and_on_stdout_with_the_same_id() {
    let directory = directory("both");
    let state = directory.join("state");
    let state_flag = format!("--state-dir={}", state.display());
    let mut server = Server::start(
        &directory,
        &[
            &state_flag,
            "--query-log",
            "--query-events",
            "--instance-name=node-1",
        ],
    );
    server.ask("private-name.example.");
    server.ask("other.example.");
    for series in [
        "binnacle_query_log_dropped_total",
        "binnacle_query_log_write_errors_total",
        r#"binnacle_query_log_pruned_rows_total{reason="age"}"#,
        r#"binnacle_query_log_pruned_rows_total{reason="size"}"#,
        "binnacle_query_events_dropped_total",
        "binnacle_query_events_write_errors_total",
    ] {
        assert_eq!(server.metric(series), Some(0.0), "{series}");
    }
    server.wait_for("binnacle_query_events_written_total", 2.0);
    // Without being asked to: a batch does not wait for ever.
    server.wait_for("binnacle_query_log_rows_written_total", 2.0);
    server.wait_for("binnacle_query_log_batch_duration_seconds_count", 1.0);
    assert_eq!(server.metric("binnacle_query_log_up"), Some(1.0));
    assert!(server.metric("binnacle_query_log_size_bytes") > Some(0.0));
    assert!(server.metric("binnacle_query_log_oldest_row_age_seconds") >= Some(0.0));

    let mut stdout = server.stdout();
    server.terminate();
    let mut text = String::new();
    stdout.read_to_string(&mut text).unwrap();
    let events: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 2, "{text}");
    assert_eq!(events[0]["dns"]["question"]["name"], "private-name.example");
    assert_eq!(events[0]["service"]["node"]["name"], "node-1");
    assert_eq!(events[0]["binnacle"]["outcome"], "failed");

    let reader = LogReader::open(&state.join(FILE_NAME)).unwrap();
    let search = Search {
        name: Some(NameFilter::Suffix("private-name.example.".parse().unwrap())),
        ..Search::default()
    };
    let page = reader.search(&search, None, 10).unwrap();
    let [entry] = page.entries.as_slice() else {
        panic!("{page:?}")
    };
    assert_eq!(events[0]["event"]["id"], *entry.event_id);
    assert_eq!(entry.instance, "node-1");
    assert_eq!(entry.outcome, Outcome::Failed);
    assert!(entry.client.is_loopback());

    // What the server says about itself does not name names.
    let log = server.log.lock().unwrap().join("\n");
    assert!(!log.contains("private-name"), "{log}");
}

#[test]
fn the_log_says_which_list_blocked_a_name() {
    let directory = directory("blocked");
    // Serves the list once, which is all that a day of refreshing needs.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let list = format!("http://{}/list", listener.local_addr().unwrap());
    thread::spawn(move || {
        use std::io::Write;
        let (stream, _) = listener.accept().unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        while stream.read_line(&mut line).unwrap() > 2 {
            line.clear();
        }
        let body = "ads.example.com\nfine.example.com\n";
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n", body.len());
        write!(stream.get_mut(), "{head}Connection: close\r\n\r\n{body}").unwrap();
    });
    let label = list.parse::<Source>().unwrap().label();
    let state = directory.join("state");
    let mut server = Server::start(
        &directory,
        &[
            &format!("--state-dir={}", state.display()),
            "--query-log",
            &format!("--blocklist=domains={list}"),
            "--allow=fine.example.com",
            "--allow-http-blocklists",
            "--allow-blocklist-net=127.0.0.0/8",
        ],
    );
    server.wait_for(
        &format!("binnacle_blocklist_names{{list=\"{label}\"}}"),
        2.0,
    );
    assert_eq!(
        server.response_code("x.ads.example.com."),
        ResponseCode::NoError
    );
    server.ask("fine.example.com.");
    server.terminate();

    // Beside the saved copy of the list.
    assert!(state.join("blocklists").is_dir());
    let reader = LogReader::open(&state.join(FILE_NAME)).unwrap();
    let page = reader.search(&Search::default(), None, 10).unwrap();
    let [allowed, blocked] = page.entries.as_slice() else {
        panic!("{page:?}")
    };
    assert_eq!(blocked.outcome, Outcome::Blocked);
    assert_eq!(blocked.list.as_deref(), Some(&*label));
    assert_eq!((&blocked.allow, blocked.cache), (&None, None));
    // An allowed name whose lookup failed has failed, but the rule is there.
    assert_eq!(allowed.outcome, Outcome::Failed);
    assert_eq!(allowed.list.as_deref(), Some(&*label));
    assert_eq!(allowed.allow.as_deref(), Some("fine.example.com"));
}

#[test]
fn a_query_still_waiting_for_its_batch_is_stored_at_shutdown() {
    let directory = directory("shutdown");
    let state = format!("--state-dir={}", directory.display());
    let mut server = Server::start(&directory, &[&state, "--query-log", "--anonymise-clients"]);
    server.wait_for("binnacle_query_log_up", 1.0);
    server.ask("last.example.");
    let took = server.terminate();
    assert!(took < Duration::from_secs(4), "{took:?}");
    let reader = LogReader::open(&directory.join(FILE_NAME)).unwrap();
    let page = reader.search(&Search::default(), None, 10).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].name, "last.example");
    assert_eq!(page.entries[0].client.to_string(), "127.0.0.0");
}

#[test]
fn nothing_is_stored_or_printed_unless_asked_for() {
    let directory = directory("off");
    let state = directory.join("state");
    fs::create_dir(&state).unwrap();
    // The directory alone is for blocklists.
    let flag = format!("--state-dir={}", state.display());
    let mut server = Server::start(&directory, &[&flag]);
    server.logs(&|line| line.contains("query log is off"));
    server.ask("private-name.example.");
    assert_eq!(server.metric("binnacle_query_log_up"), None);
    let mut stdout = server.stdout();
    server.terminate();
    let mut text = String::new();
    stdout.read_to_string(&mut text).unwrap();
    assert_eq!(text, "");
    assert!(!state.join(FILE_NAME).exists());
}

#[test]
fn a_query_log_without_a_directory_is_refused_at_startup() {
    let output = Command::new(env!("CARGO_BIN_EXE_binnacle-dns"))
        .env("BINNACLE_QUERY_LOG", "true")
        .env_remove("BINNACLE_STATE_DIR")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("--state-dir"), "{error}");
}

#[test]
fn dns_works_without_a_usable_state_directory() {
    let directory = directory("unusable");
    let state = directory.join("state");
    fs::write(&state, "a file, not a directory").unwrap();
    let flag = format!("--state-dir={}", state.display());
    let mut server = Server::start(&directory, &[&flag, "--query-log"]);
    server.logs(&|line| line.contains("ERROR") && line.contains("cannot use the query log"));
    server.ask("one.example.");
    assert_eq!(server.metric("binnacle_query_log_up"), Some(0.0));

    fs::remove_file(&state).unwrap();
    server.logs(&|line| line.contains("the query log works again"));
    server.wait_for("binnacle_query_log_rows_written_total", 1.0);
    server.terminate();
}

/// Whoever reads the events can hang. Neither DNS nor shutdown waits for them.
#[test]
fn nobody_waits_for_a_stdout_that_is_not_read() {
    let directory = directory("stuck");
    let mut server = Server::start(&directory, &["--query-events"]);
    // A pipe holds 64 KiB, or about 130 events.
    for _ in 0..1000 {
        server.ask("again.example.");
    }
    let written = server
        .metric("binnacle_query_events_written_total")
        .unwrap();
    assert!(written < 1000.0, "the pipe is not full: {written}");
    let took = server.terminate();
    assert!(took < Duration::from_secs(8), "{took:?}");
}

/// One device that asks for blocked names as fast as it can must not fill the disk:
/// the cap has to hold during a flood too, not only after it. `FLOOD_RATE` sets the
/// queries per second, to find out how many it takes.
#[test]
fn a_flood_does_not_push_the_log_over_its_cap() {
    const CAP: u64 = 16 << 20;
    let rate: u64 = std::env::var("FLOOD_RATE").map_or(50_000, |rate| rate.parse().unwrap());
    let directory = directory("flood");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let list = format!("http://{}/list", listener.local_addr().unwrap());
    thread::spawn(move || {
        use std::io::Write;
        let (stream, _) = listener.accept().unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        while stream.read_line(&mut line).unwrap() > 2 {
            line.clear();
        }
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n";
        writeln!(stream.get_mut(), "{head}ads.com").unwrap();
    });
    let label = list.parse::<Source>().unwrap().label();
    let state = directory.join("state");
    let server = Server::start(
        &directory,
        &[
            &format!("--state-dir={}", state.display()),
            "--query-log",
            "--query-log-max-mib=16",
            &format!("--blocklist=domains={list}"),
            "--allow-http-blocklists",
            "--allow-blocklist-net=127.0.0.0/8",
        ],
    );
    server.wait_for(
        &format!("binnacle_blocklist_names{{list=\"{label}\"}}"),
        1.0,
    );

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(&server.dns).unwrap();
    socket.set_nonblocking(true).unwrap();
    let size = || -> u64 {
        ["", "-wal", "-shm"]
            .iter()
            .filter_map(|end| fs::metadata(state.join(format!("{FILE_NAME}{end}"))).ok())
            .map(|file| file.len())
            .sum()
    };
    let started = Instant::now();
    let (mut sent, mut largest) = (0_u64, 0);
    let mut buffer = [0; 1500];
    while started.elapsed() < Duration::from_secs(20) {
        let due = started.elapsed().as_micros() as u64 * rate / 1_000_000;
        while sent < due {
            // A header, a name of 252 bytes that nobody asked for before, A, IN.
            let mut query = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            query.push(8);
            query.extend_from_slice(&sent.to_be_bytes());
            for length in [63, 63, 63, 40] {
                query.push(length);
                query.extend(std::iter::repeat_n(0xff, length.into()));
            }
            query.extend_from_slice(b"\x03ads\x03com\0\0\x01\0\x01");
            let _ = socket.send(&query);
            sent += 1;
            while socket.recv(&mut buffer).is_ok() {}
        }
        largest = largest.max(size());
        thread::sleep(Duration::from_millis(1));
    }
    let metric = |name| server.metric(name).unwrap_or_default();
    eprintln!(
        "{sent} sent, {} written, {} dropped, largest {} MiB",
        metric("binnacle_query_log_rows_written_total"),
        metric("binnacle_query_log_dropped_total"),
        largest >> 20
    );
    assert!(
        largest <= CAP * 3 / 2,
        "{largest} bytes with a cap of {CAP}"
    );
}
