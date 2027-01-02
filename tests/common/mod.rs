//! Runs the real binary for integration tests.
//!
//! The suites, each its own test binary:
//!
//! - `tests/smoke.rs`: the binary starts, answers, reports metrics and stops.
//! - `tests/hermetic/`: recursion against fake root, TLD and authoritative
//!   servers in the test process. Must pass with no network at all.
//!
//! Checks against the real internet are not Rust tests: see `ci/live/`.
//!
//! Environment variables:
//!
//! - `BINNACLE_FORBID_SKIPS=1` makes a test fail where it would skip itself.
//!   Set in CI, which must not turn green by skipping.
//! - `BINNACLE_TEST_SUBJECT=unbound` runs the hermetic suite against Unbound
//!   instead of our binary, to show that the suite itself is right. It needs
//!   `unbound` in the path and permission to bind port 53.
//! - `BINNACLE_TEST_BINARY=/path` runs another build of our binary, such as a
//!   release build or one with a fault planted in it.

// Each test binary compiles its own copy and uses a different part of it.
#![allow(dead_code)]

use std::{
    env,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    process::{Child, ChildStdout, Command, ExitStatus, Stdio},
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
pub fn announce(what: &str, reason: &str) {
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

/// What happens to the binary's standard output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Stdout {
    /// Read all the time and kept for [`Server::stdout`].
    #[default]
    Kept,
    /// A pipe that nobody reads.
    Stuck,
    /// A pipe whose reader has gone away.
    Closed,
}

/// How to start the binary.
#[derive(Clone, Debug, Default)]
pub struct Launch {
    /// A program, with arguments, that starts the binary: it gets the binary's
    /// path and arguments after its own.
    pub through: Vec<String>,
    pub args: Vec<String>,
    /// These win over the usual ones. An empty value removes the variable.
    pub env: Vec<(String, String)>,
    pub stdout: Stdout,
}

impl Launch {
    pub fn new(args: &[&str], env: &[(&str, &str)]) -> Self {
        let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
        Self {
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            env: env.iter().map(owned).collect(),
            ..Self::default()
        }
    }
}

/// A running `binnacle-dns` on ephemeral loopback ports. Killed when dropped.
pub struct Server {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
    stdout: Arc<Mutex<Vec<String>>>,
    /// Keeps an unread pipe open.
    unread: Option<ChildStdout>,
    /// Serves DNS on UDP and TCP.
    pub dns: SocketAddr,
    /// Serves DNS over TLS, if that is on. The first, if there are several.
    pub dot: Option<SocketAddr>,
    /// Serves DNS over HTTPS to proxies, if that is on. Likewise.
    pub doh: Option<SocketAddr>,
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
        Self::launch(&Launch::new(args, env))
    }

    /// Starts the binary as described and waits until it listens.
    #[track_caller]
    pub fn launch(launch: &Launch) -> Self {
        Self::try_launch(launch).unwrap_or_else(|(status, log)| {
            panic!("the binary did not start ({status}):\n{}", log.join("\n"))
        })
    }

    /// Starts the binary, or returns its exit status and log if it stops before
    /// it listens.
    pub fn try_start(
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Result<Self, (ExitStatus, Vec<String>)> {
        Self::try_launch(&Launch::new(args, env))
    }

    /// The same for any way of starting it.
    pub fn try_launch(launch: &Launch) -> Result<Self, (ExitStatus, Vec<String>)> {
        let binary = env::var("BINNACLE_TEST_BINARY")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_binnacle-dns").to_owned());
        let mut words = launch.through.iter().chain([&binary]).chain(&launch.args);
        let mut command = Command::new(words.next().unwrap());
        command
            .args(words)
            .env("BINNACLE_DNS_LISTEN", "127.0.0.1:0")
            .env("BINNACLE_HTTP_LISTEN", "127.0.0.1:0")
            .env("RUST_LOG", "info,binnacle_dns=debug,hickory_server=warn")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (name, value) in &launch.env {
            if value.is_empty() {
                command.env_remove(name);
            } else {
                command.env(name, value);
            }
        }
        let mut child = command.spawn().expect("cannot start the binary");
        let pipe = child.stdout.take().unwrap();
        let unknown = SocketAddr::from(([127, 0, 0, 1], 0));
        let (mut server, lines) = Self::follow(child, "binnacle-dns", unknown, unknown);
        match launch.stdout {
            Stdout::Kept => {
                let kept = server.stdout.clone();
                thread::spawn(move || {
                    for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                        kept.lock().unwrap().push(line);
                    }
                });
            }
            Stdout::Stuck => server.unread = Some(pipe),
            Stdout::Closed => drop(pipe),
        }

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
                    Some("\"dot\"") => server.dot = server.dot.or(address),
                    Some("\"doh\"") => server.doh = server.doh.or(address),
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
            stdout: Arc::default(),
            unread: None,
            dns,
            dot: None,
            doh: None,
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

    /// The lines on standard output so far. Always empty unless they are
    /// [kept](Stdout::Kept).
    pub fn stdout(&self) -> Vec<String> {
        self.stdout.lock().unwrap().clone()
    }

    /// The memory that the process has in RAM: now, and at most so far, in bytes.
    /// Linux only.
    pub fn memory(&self) -> (u64, u64) {
        let path = format!("/proc/{}/status", self.process_id());
        let status = std::fs::read_to_string(path).unwrap();
        let read = |name| {
            let line = status.lines().find_map(|line| line.strip_prefix(name));
            let number = line.unwrap().split_whitespace().next().unwrap();
            number.parse::<u64>().unwrap() * 1024
        };
        (read("VmRSS:"), read("VmHWM:"))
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

    /// Whether the process is still there.
    pub fn is_running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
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
        let (request_bytes, limit) = (request.to_vec().unwrap(), patience());
        let response = self
            .try_exchange_from(self.loopback(), &request_bytes, limit)
            // The kind tells a slow server from one that is gone.
            .unwrap_or_else(|error| panic!("no response: {error} ({:?})", error.kind()));
        parse_response(request, &response)
    }

    /// Sends one datagram and returns the first that comes back, if any.
    pub fn exchange(&self, request: &[u8], timeout: Duration) -> Option<Vec<u8>> {
        self.exchange_from(self.loopback(), request, timeout)
    }

    fn loopback(&self) -> IpAddr {
        match self.dns {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        }
    }

    /// The same as a client with another address.
    pub fn exchange_from(
        &self,
        client: IpAddr,
        request: &[u8],
        timeout: Duration,
    ) -> Option<Vec<u8>> {
        self.try_exchange_from(client, request, timeout).ok()
    }

    fn try_exchange_from(
        &self,
        client: IpAddr,
        request: &[u8],
        timeout: Duration,
    ) -> io::Result<Vec<u8>> {
        let socket = UdpSocket::bind((client, 0)).unwrap();
        socket.set_read_timeout(Some(timeout)).unwrap();
        socket.connect(self.dns).unwrap();
        socket.send(request).unwrap();
        let end = Instant::now() + timeout;
        let mut buffer = [0; 65_535];
        loop {
            match socket.recv(&mut buffer) {
                Ok(length) => return Ok(buffer[..length].to_vec()),
                // Linux does that to a process that was paused, however briefly.
                Err(error)
                    if error.kind() == io::ErrorKind::Interrupted && Instant::now() < end => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// Fetches `/metrics` as text.
    pub fn metrics(&self) -> String {
        let response = self.http_get("/metrics");
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        response
    }

    /// Asks the HTTP server for a path and returns all of the response.
    pub fn http_get(&self, path: &str) -> String {
        let mut stream = TcpStream::connect_timeout(&self.http, patience()).unwrap();
        stream.set_read_timeout(Some(patience())).unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    /// Sends SIGTERM and waits for the process to exit.
    pub fn terminate(mut self) -> ExitStatus {
        self.stop()
    }

    /// The same, for a server that is part of something else.
    pub fn stop(&mut self) -> ExitStatus {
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
pub fn write_framed(stream: &mut impl Write, bytes: &[u8]) {
    let length = u16::try_from(bytes.len()).unwrap().to_be_bytes();
    stream.write_all(&[&length, bytes].concat()).unwrap();
}

/// Reads a DNS message from a TCP connection.
pub fn read_framed(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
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
