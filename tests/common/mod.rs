//! Runs the real binary for integration tests.
//!
//! The suites, each its own test binary:
//!
//! - `tests/smoke.rs`: the binary starts, answers, reports metrics and stops.
//! - `tests/hermetic/`: recursion against fake root, TLD and authoritative
//!   servers in the test process. Must pass with no network at all.
//! - `tests/live/`: queries that need the real internet. Every test there starts
//!   with [`live_tests_enabled`] and does nothing unless it returns true.

// Each test binary compiles its own copy and uses a different part of it.
#![allow(dead_code)]

use std::{
    env,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    process::{Child, Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use binnacle_dns::app::LISTENING;
use hickory_proto::{
    op::{Message, OpCode, Query},
    rr::{Name, RecordType},
};

/// Long enough for a loaded machine, short enough to notice a hang.
const TIMEOUT: Duration = Duration::from_secs(10);

/// Setting this to `1` runs the tests that need the internet.
const LIVE_TESTS: &str = "BINNACLE_LIVE_TESTS";

/// Whether to run tests that need the internet. Says so when it skips.
pub fn live_tests_enabled() -> bool {
    let enabled = env::var(LIVE_TESTS).is_ok_and(|value| value == "1");
    if !enabled {
        eprintln!("skipped: set {LIVE_TESTS}=1 to run tests that need the internet");
    }
    enabled
}

/// A running `binnacle-dns` on ephemeral loopback ports. Killed when dropped.
pub struct Server {
    child: Child,
    /// Serves DNS on UDP and TCP.
    pub dns: SocketAddr,
    /// Serves `/metrics`.
    pub http: SocketAddr,
}

impl Server {
    /// Starts the binary with extra command-line arguments and waits until it
    /// listens. Its log goes to the test's stderr.
    pub fn start(args: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_binnacle-dns"))
            .args(args)
            .env("BINNACLE_DNS_LISTEN", "127.0.0.1:0")
            .env("BINNACLE_HTTP_LISTEN", "127.0.0.1:0")
            .env("RUST_LOG", "info,binnacle_dns=debug,hickory_server=warn")
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot start the binary");

        let stderr = child.stderr.take().expect("stderr is piped");
        let (lines, log) = mpsc::channel();
        // Keeps reading after startup, or the binary would block on a full pipe.
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                eprintln!("[binnacle-dns] {line}");
                let _ = lines.send(line);
            }
        });

        let deadline = Instant::now() + TIMEOUT;
        let (mut dns, mut http) = (None, None);
        while dns.is_none() || http.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(line) = log.recv_timeout(left) else {
                let _ = child.kill();
                panic!("the binary did not start listening; its log is above");
            };
            if line.contains(LISTENING) {
                let address = field(&line, "address").and_then(|value| value.parse().ok());
                match field(&line, "service") {
                    Some("\"dns\"") => dns = address,
                    Some("\"http\"") => http = address,
                    other => panic!("unknown service {other:?} in {line:?}"),
                }
            }
        }
        Self {
            child,
            dns: dns.unwrap(),
            http: http.unwrap(),
        }
    }

    /// Asks one question over UDP.
    pub fn query(&self, name: &str, record_type: RecordType) -> Message {
        self.send_udp(&question(name, record_type))
    }

    /// Asks one question over TCP.
    pub fn query_tcp(&self, name: &str, record_type: RecordType) -> Message {
        let request = question(name, record_type);
        let bytes = request.to_vec().unwrap();
        let mut stream = TcpStream::connect_timeout(&self.dns, TIMEOUT).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream
            .write_all(&u16::try_from(bytes.len()).unwrap().to_be_bytes())
            .unwrap();
        stream.write_all(&bytes).unwrap();

        let mut length = [0; 2];
        stream.read_exact(&mut length).unwrap();
        let mut response = vec![0; u16::from_be_bytes(length).into()];
        stream.read_exact(&mut response).unwrap();
        parse_response(&request, &response)
    }

    /// Sends a request with any flags or EDNS options over UDP.
    pub fn send_udp(&self, request: &Message) -> Message {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.connect(self.dns).unwrap();
        socket.send(&request.to_vec().unwrap()).unwrap();
        let mut buffer = [0; 65_535];
        let length = socket.recv(&mut buffer).expect("no response");
        parse_response(request, &buffer[..length])
    }

    /// Fetches `/metrics` as text.
    pub fn metrics(&self) -> String {
        let mut stream = TcpStream::connect_timeout(&self.http, TIMEOUT).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        response
    }

    /// Sends SIGTERM and waits for the process to exit.
    pub fn terminate(mut self) -> ExitStatus {
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success(), "cannot signal the binary");
        let deadline = Instant::now() + TIMEOUT;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("the binary did not stop after SIGTERM");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Both fail harmlessly if the process has already exited.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A recursive query with a random id.
pub fn question(name: &str, record_type: RecordType) -> Message {
    let mut request = Message::query();
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(
        name.parse::<Name>().expect("invalid name in test"),
        record_type,
    ));
    request
}

fn parse_response(request: &Message, bytes: &[u8]) -> Message {
    let response = Message::from_vec(bytes).expect("unreadable response");
    assert_eq!(response.metadata.id, request.metadata.id);
    assert_eq!(response.metadata.op_code, OpCode::Query);
    assert_eq!(response.queries, request.queries);
    response
}

/// The value of `name=value` in a log line.
fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
}
