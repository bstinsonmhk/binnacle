//! Runs the real binary for integration tests.
//!
//! The suites, each its own test binary:
//!
//! - `tests/smoke.rs`: the binary starts, answers, reports metrics and stops.
//! - `tests/hermetic/`: recursion against fake root, TLD and authoritative
//!   servers in the test process. Must pass with no network at all.
//! - `tests/live/`: queries that need the real internet. Every test there starts
//!   with [`live_tests_enabled`] and does nothing unless it returns true.
//!
//! Environment variables:
//!
//! - `BINNACLE_LIVE_TESTS=1` runs the live suite.
//! - `BINNACLE_FORBID_SKIPS=1` makes a test fail where it would skip itself.
//!   Set in CI, which must not turn green by skipping.
//! - `BINNACLE_TEST_SUBJECT=unbound` runs the hermetic suite against Unbound
//!   instead of our binary, to show that the suite itself is right. It needs
//!   `unbound` in the path and permission to bind port 53.

// Each test binary compiles its own copy and uses a different part of it.
#![allow(dead_code)]

use std::{
    env,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use binnacle_dns::app::LISTENING;
use hickory_proto::{
    op::{Edns, Message, OpCode, Query},
    rr::{Name, RecordType},
};

/// Long enough for a loaded machine, short enough to notice a hang.
fn patience() -> Duration {
    match subject() {
        Subject::Binnacle => Duration::from_secs(10),
        // Keeps trying dead servers long after clients have given up.
        Subject::Unbound => Duration::from_secs(90),
    }
}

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

/// Setting this to `1` turns every skipped test into a failure.
const FORBID_SKIPS: &str = "BINNACLE_FORBID_SKIPS";

/// Reports that the running test cannot run here. The caller then returns.
pub fn skip(reason: &str) {
    assert!(
        env::var(FORBID_SKIPS).as_deref() != Ok("1"),
        "{FORBID_SKIPS}=1, but this test cannot run: {reason}"
    );
    announce("SKIPPED", reason);
}

/// Writes past the test harness, which hides what `eprintln!` prints from tests
/// that pass.
fn announce(what: &str, reason: &str) {
    let thread = thread::current();
    let test = thread.name().unwrap_or("a test");
    let _ = writeln!(std::io::stderr(), "{what} {test}: {reason}");
}

/// Which resolver the hermetic suite examines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    /// Our binary.
    Binnacle,
    /// Unbound, to examine the suite.
    Unbound,
}

pub fn subject() -> Subject {
    match env::var("BINNACLE_TEST_SUBJECT").as_deref() {
        Err(_) | Ok("binnacle") => Subject::Binnacle,
        Ok("unbound") => Subject::Unbound,
        Ok(other) => panic!("BINNACLE_TEST_SUBJECT cannot be {other:?}"),
    }
}

/// Whether an answer came soon enough. Unbound is not judged on time.
pub fn in_time(took: Duration, limit: Duration) -> bool {
    subject() == Subject::Unbound || took < limit
}

/// True if a test does not apply because it is Unbound's turn. `what` says why.
pub fn not_for_unbound(what: &str) -> bool {
    let unbound = subject() == Subject::Unbound;
    if unbound {
        announce("NOT FOR UNBOUND", what);
    }
    unbound
}

/// A running `binnacle-dns` on ephemeral loopback ports. Killed when dropped.
pub struct Server {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
    /// Serves DNS on UDP and TCP.
    pub dns: SocketAddr,
    /// Serves `/metrics`.
    pub http: SocketAddr,
}

impl Server {
    /// Starts the binary with extra command-line arguments and waits until it
    /// listens. Its log goes to the test's stderr.
    pub fn start(args: &[&str]) -> Self {
        Self::start_with(args, &[])
    }

    /// Like [`start`](Self::start), with environment variables that win over the
    /// usual ones. An empty value removes the variable.
    pub fn start_with(args: &[&str], env: &[(&str, &str)]) -> Self {
        Self::try_start(args, env).unwrap_or_else(|(status, log)| {
            panic!("the binary did not start ({status}):\n{}", log.join("\n"))
        })
    }

    /// Starts the binary, or returns its exit status and log if it stops before
    /// it listens.
    pub fn try_start(
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Result<Self, (ExitStatus, Vec<String>)> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_binnacle-dns"));
        command
            .args(args)
            .env("BINNACLE_DNS_LISTEN", "127.0.0.1:0")
            .env("BINNACLE_HTTP_LISTEN", "127.0.0.1:0")
            .env("RUST_LOG", "info,binnacle_dns=debug,hickory_server=warn")
            .stdin(Stdio::null())
            .stderr(Stdio::piped());
        for (name, value) in env {
            if value.is_empty() {
                command.env_remove(name);
            } else {
                command.env(name, value);
            }
        }
        let child = command.spawn().expect("cannot start the binary");
        let unknown = SocketAddr::from(([127, 0, 0, 1], 0));
        let (mut server, lines) = Self::follow(child, "binnacle-dns", unknown, unknown);

        let deadline = Instant::now() + patience();
        let (mut dns, mut http) = (None, None);
        while dns.is_none() || http.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = match lines.recv_timeout(left) {
                Ok(line) => line,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    panic!("the binary did not start listening; its log is above")
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err((server.child.wait().unwrap(), server.log()));
                }
            };
            if line.contains(LISTENING) {
                let address = field(&line, "address").and_then(|value| value.parse().ok());
                match field(&line, "service") {
                    // The first, if there are several.
                    Some("\"dns\"") => dns = dns.or(address),
                    Some("\"http\"") => http = address,
                    other => panic!("unknown service {other:?} in {line:?}"),
                }
            }
        }
        server.dns = dns.unwrap();
        server.http = http.unwrap();
        Ok(server)
    }

    /// Starts Unbound as a recursive, validating resolver on a fake internet.
    /// `write` stores the configuration and returns its path. There is no
    /// metrics endpoint.
    pub fn start_unbound(hints: &str, anchor: &str, write: impl FnOnce(&str) -> String) -> Self {
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let dns = free.local_addr().unwrap();
        drop(free);
        let path = write(&format!(
            "server:
    interface: 127.0.0.1
    port: {}
    access-control: 127.0.0.0/8 allow
    username: \"\"
    chroot: \"\"
    directory: \"/\"
    pidfile: \"\"
    use-syslog: no
    logfile: \"\"
    do-ip6: no
    do-not-query-localhost: no
    unblock-lan-zones: yes
    local-zone: \"test.\" nodefault
    module-config: \"validator iterator\"
    root-hints: \"{hints}\"
    trust-anchor-file: \"{anchor}\"
    trust-anchor-signaling: no
    qname-minimisation: yes
    aggressive-nsec: no
    val-log-level: 2
    discard-timeout: 0
remote-control:
    control-enable: no
",
            dns.port()
        ));
        let child = Command::new("unbound")
            .args(["-d", "-c", &path])
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot start Unbound; is it installed?");
        let (server, _) = Self::follow(child, "unbound", dns, dns);
        let deadline = Instant::now() + patience();
        while TcpStream::connect(dns).is_err() {
            assert!(Instant::now() < deadline, "Unbound does not listen");
            thread::sleep(Duration::from_millis(5));
        }
        server
    }

    /// Collects the process's stderr. Each line also goes to the receiver.
    fn follow(
        mut child: Child,
        label: &'static str,
        dns: SocketAddr,
        http: SocketAddr,
    ) -> (Self, mpsc::Receiver<String>) {
        let stderr = child.stderr.take().expect("stderr is piped");
        let (lines, receiver) = mpsc::channel();
        let log = Arc::new(Mutex::new(Vec::new()));
        let server = Self {
            child,
            log: log.clone(),
            dns,
            http,
        };
        // Keeps reading after startup, or the process would block on a full pipe.
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                eprintln!("[{label}] {line}");
                log.lock().unwrap().push(line.clone());
                let _ = lines.send(line);
            }
        });
        (server, receiver)
    }

    /// What the process has logged so far.
    pub fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    /// The processor time that the server has used so far. Linux only.
    pub fn processor_time(&self) -> Duration {
        let path = format!("/proc/{}/stat", self.process_id());
        let stat = std::fs::read_to_string(path).unwrap();
        // The fields after the command name, which may contain spaces.
        let fields: Vec<_> = stat
            .rsplit(')')
            .next()
            .unwrap()
            .split_whitespace()
            .collect();
        let ticks: u64 = fields[11..13]
            .iter()
            .map(|n| n.parse::<u64>().unwrap())
            .sum();
        // Linux reports ticks of 10 ms to programs whatever the kernel uses.
        Duration::from_millis(ticks * 10)
    }

    /// The process id, to look the process up in `/proc`.
    pub fn process_id(&self) -> u32 {
        self.child.id()
    }

    /// Asks one question over UDP.
    pub fn query(&self, name: &str, record_type: RecordType) -> Message {
        self.send_udp(&question(name, record_type))
    }

    /// Asks one question over TCP.
    pub fn query_tcp(&self, name: &str, record_type: RecordType) -> Message {
        self.send_tcp(&question(name, record_type))
    }

    /// Sends a request with any flags or EDNS options over TCP.
    pub fn send_tcp(&self, request: &Message) -> Message {
        let mut stream = self.connect();
        write_framed(&mut stream, &request.to_vec().unwrap());
        parse_response(request, &read_framed(&mut stream).expect("no response"))
    }

    /// Opens a TCP connection to the DNS port.
    pub fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect_timeout(&self.dns, patience()).unwrap();
        stream.set_read_timeout(Some(patience())).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
    }

    /// Sends a request with any flags or EDNS options over UDP.
    pub fn send_udp(&self, request: &Message) -> Message {
        let response = self
            .exchange(&request.to_vec().unwrap(), patience())
            .expect("no response");
        parse_response(request, &response)
    }

    /// Sends one datagram and returns the first that comes back, if any.
    pub fn exchange(&self, request: &[u8], timeout: Duration) -> Option<Vec<u8>> {
        let local = if self.dns.is_ipv4() {
            "127.0.0.1:0"
        } else {
            "[::1]:0"
        };
        let socket = UdpSocket::bind(local).unwrap();
        socket.set_read_timeout(Some(timeout)).unwrap();
        socket.connect(self.dns).unwrap();
        socket.send(request).unwrap();
        let mut buffer = [0; 65_535];
        let length = socket.recv(&mut buffer).ok()?;
        Some(buffer[..length].to_vec())
    }

    /// Fetches `/metrics` as text.
    pub fn metrics(&self) -> String {
        let mut stream = TcpStream::connect_timeout(&self.http, patience()).unwrap();
        stream.set_read_timeout(Some(patience())).unwrap();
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
        let deadline = Instant::now() + patience();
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

/// A recursive query with a random id. Keeps the name's letter case.
pub fn question(name: &str, record_type: RecordType) -> Message {
    let mut request = Message::query();
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(
        Name::from_ascii(name).expect("invalid name in test"),
        record_type,
    ));
    request
}

/// The same with DO set and the usual EDNS buffer size.
pub fn dnssec_question(name: &str, record_type: RecordType) -> Message {
    let mut request = question(name, record_type);
    let mut edns = Edns::new();
    edns.set_max_payload(1232).set_dnssec_ok(true);
    request.set_edns(edns);
    request
}

/// Writes a DNS message to a TCP connection.
pub fn write_framed(stream: &mut TcpStream, bytes: &[u8]) {
    let length = u16::try_from(bytes.len()).unwrap().to_be_bytes();
    stream.write_all(&[&length, bytes].concat()).unwrap();
}

/// Reads a DNS message from a TCP connection.
pub fn read_framed(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let mut response = vec![0; u16::from_be_bytes(length).into()];
    stream.read_exact(&mut response)?;
    Ok(response)
}

/// Decodes a response and checks that it belongs to the request.
pub fn parse_response(request: &Message, bytes: &[u8]) -> Message {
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
