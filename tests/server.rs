//! The listeners: who is served, what the limits are, and what survives.
//!
//! Most tests drive the real binary with requests that need no resolver. Those
//! that need answers of a certain kind run the listeners in the test process, on
//! real sockets, in front of a made-up resolver.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

mod common;

use std::{
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use binnacle_dns::{
    app::LISTENING,
    cache::CachingResolver,
    dns::{Question, Reply},
    metrics::Metrics,
    pipeline::{Filter, Pipeline, QueryContext, Stages},
    resolve::{ResolveError, ResolveStats, Resolver},
    server::{
        AccessList, DnsServer, DnsSockets, Edge,
        limits::{
            HTTP_CONNECTIONS_PER_CLIENT, TCP_CONNECTIONS, TCP_CONNECTIONS_PER_CLIENT,
            TCP_IDLE_TIMEOUT, UDP_QUERIES_PER_CLIENT,
        },
    },
};
use common::question;
use hickory_proto::{
    op::{Edns, Message, OpCode, ResponseCode},
    rr::{
        DNSClass, RData, Record, RecordType,
        rdata::{
            A, TXT,
            opt::{EdnsCode, EdnsOption},
        },
    },
};
use socket2::{Domain, Socket, Type};
use tokio::runtime::Runtime;

const TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Clients

/// A request that is answered without a lookup: REFUSED, for want of RD.
fn probe() -> Message {
    let mut request = question("probe.example.", RecordType::A);
    request.metadata.recursion_desired = false;
    request
}

/// A UDP client with the given source address.
fn udp_client(source: [u8; 4], server: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind((Ipv4Addr::from(source), 0)).unwrap();
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    socket.connect(server).unwrap();
    socket
}

fn exchange(socket: &UdpSocket, request: &Message) -> Message {
    socket.send(&request.to_vec().unwrap()).unwrap();
    receive(socket)
}

fn receive(socket: &UdpSocket) -> Message {
    let mut buffer = [0; 65_535];
    let length = socket.recv(&mut buffer).expect("no response");
    Message::from_vec(&buffer[..length]).unwrap()
}

/// A TCP connection from the given source address.
fn tcp_client(source: [u8; 4], server: SocketAddr) -> TcpStream {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    socket.bind(&SocketAddr::from((source, 0)).into()).unwrap();
    socket.connect(&server.into()).unwrap();
    let stream = TcpStream::from(socket);
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream
}

fn framed(message: &[u8]) -> Vec<u8> {
    let mut bytes = u16::try_from(message.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(message);
    bytes
}

fn read_framed(stream: &mut TcpStream) -> std::io::Result<Message> {
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let mut message = vec![0; u16::from_be_bytes(length).into()];
    stream.read_exact(&mut message)?;
    Ok(Message::from_vec(&message).unwrap())
}

fn exchange_tcp(stream: &mut TcpStream, request: &Message) -> std::io::Result<Message> {
    stream.write_all(&framed(&request.to_vec().unwrap()))?;
    read_framed(stream)
}

/// Waits for the server to close the connection, and fails if it says anything.
fn assert_closed(stream: &mut TcpStream) {
    match stream.read(&mut [0]) {
        Ok(0) => {}
        Err(error) if error.kind() == ErrorKind::ConnectionReset => {}
        other => panic!("not closed: {other:?}"),
    }
}

/// The value of a metric, given everything before the value on its line.
fn value(metrics: &str, series: &str) -> u64 {
    metrics
        .lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or_default()
}

fn rejected(metrics: &str, reason: &str) -> u64 {
    value(
        metrics,
        &format!("binnacle_requests_rejected_total{{reason=\"{reason}\"}}"),
    )
}

fn connections_rejected(metrics: &str, reason: &str) -> u64 {
    value(
        metrics,
        &format!("binnacle_tcp_connections_rejected_total{{reason=\"{reason}\"}}"),
    )
}

/// Fetches a path and returns the whole HTTP response.
fn http_get(server: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(server).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

// ---------------------------------------------------------------------------
// The binary, with its output kept

/// Like [`common::Server`], for tests that look at the log or choose the address
/// to listen on.
struct Observed {
    child: Child,
    output: Arc<Mutex<String>>,
    dns: SocketAddr,
    http: SocketAddr,
}

impl Observed {
    /// Starts the binary with its default log filter.
    fn start(listen: &str, args: &[&str]) -> Self {
        Self::start_logging(None, listen, args)
    }

    /// Starts the binary with `RUST_LOG` set, or not set.
    fn start_logging(filter: Option<&str>, listen: &str, args: &[&str]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_binnacle-dns"));
        match filter {
            Some(filter) => command.env("RUST_LOG", filter),
            None => command.env_remove("RUST_LOG"),
        };
        let mut child = command
            .args(args)
            .env("BINNACLE_DNS_LISTEN", listen)
            .env("BINNACLE_HTTP_LISTEN", "127.0.0.1:0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let output = Arc::new(Mutex::new(String::new()));
        keep(child.stdout.take().unwrap(), Arc::clone(&output));
        keep(child.stderr.take().unwrap(), Arc::clone(&output));

        let address = |service: &str| {
            let deadline = Instant::now() + TIMEOUT;
            let service = format!("service=\"{service}\"");
            while Instant::now() < deadline {
                let log = output.lock().unwrap().clone();
                let line = log
                    .lines()
                    .find(|line| line.contains(LISTENING) && line.contains(&service));
                if let Some(line) = line {
                    let address = line.split("address=").nth(1).unwrap();
                    return address.split_whitespace().next().unwrap().parse().unwrap();
                }
                thread::sleep(Duration::from_millis(5));
            }
            panic!("not listening: {}", output.lock().unwrap());
        };
        let (dns, http) = (address("dns"), address("http"));
        Self {
            child,
            output,
            dns,
            http,
        }
    }

    /// Everything written to stdout and stderr so far.
    fn output(&self) -> String {
        // Lets the reader threads catch up.
        thread::sleep(Duration::from_millis(200));
        self.output.lock().unwrap().clone()
    }

    fn metrics(&self) -> String {
        http_get(self.http, "/metrics")
    }
}

impl Drop for Observed {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn keep(source: impl Read + Send + 'static, output: Arc<Mutex<String>>) {
    thread::spawn(move || {
        for line in BufReader::new(source).lines().map_while(Result::ok) {
            let mut output = output.lock().unwrap();
            output.push_str(&line);
            output.push('\n');
        }
    });
}

// ---------------------------------------------------------------------------
// Access

#[test]
fn clients_outside_the_allowed_networks_are_refused() {
    let server = common::Server::start(&["--allow-client", "127.0.0.2"]);

    let stranger = udp_client([127, 0, 0, 1], server.dns);
    let response = exchange(&stranger, &question("example.com.", RecordType::A));
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);
    assert!(!response.metadata.recursion_available);
    assert_closed(&mut tcp_client([127, 0, 0, 1], server.dns));

    // An ANY query is answered without a lookup, but only for clients.
    let any = question("example.com.", RecordType::ANY);
    let client = udp_client([127, 0, 0, 2], server.dns);
    assert_eq!(exchange(&client, &any).answers.len(), 1);
    let mut client = tcp_client([127, 0, 0, 2], server.dns);
    assert_eq!(exchange_tcp(&mut client, &any).unwrap().answers.len(), 1);

    let metrics = server.metrics();
    assert_eq!(rejected(&metrics, "client_not_allowed"), 1);
    assert_eq!(connections_rejected(&metrics, "client_not_allowed"), 1);
    assert!(!metrics.contains("binnacle_queries_total{"), "{metrics}");
}

/// An IPv4 client of a socket bound to `[::]` has an IPv4-mapped address there.
#[test]
fn the_access_list_covers_ipv6_and_mapped_addresses() {
    if let Err(error) = UdpSocket::bind("[::1]:0") {
        // Not `eprintln!`, which the test runner hides when a test passes.
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED the_access_list_covers_ipv6_and_mapped_addresses: no IPv6 here ({error})"
        );
        return;
    }
    let ask = |server: &Observed, client: &str, address: &str| {
        let socket = UdpSocket::bind(client).unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket
            .connect(SocketAddr::new(address.parse().unwrap(), server.dns.port()))
            .unwrap();
        let response = exchange(&socket, &question("example.com.", RecordType::ANY));
        response.metadata.response_code
    };

    let server = Observed::start("[::]:0", &["--allow-client", "127.0.0.0/8"]);
    let mapped = ask(&server, "127.0.0.1:0", "127.0.0.1");
    assert_eq!(mapped, ResponseCode::NoError);
    assert_eq!(ask(&server, "[::1]:0", "::1"), ResponseCode::Refused);

    let server = Observed::start("[::]:0", &["--allow-client", "::1"]);
    let mapped = ask(&server, "127.0.0.1:0", "127.0.0.1");
    assert_eq!(mapped, ResponseCode::Refused);
    assert_eq!(ask(&server, "[::1]:0", "::1"), ResponseCode::NoError);
}

// ---------------------------------------------------------------------------
// TCP

#[test]
fn tcp_connections_are_limited_per_client_and_in_total() {
    let server = common::Server::start(&[]);
    let mut open = Vec::new();
    let clients = u8::try_from(TCP_CONNECTIONS / TCP_CONNECTIONS_PER_CLIENT).unwrap();
    for client in 1..=clients {
        for _ in 0..TCP_CONNECTIONS_PER_CLIENT {
            let mut stream = tcp_client([127, 0, 0, client], server.dns);
            // An answer proves that the connection holds a place.
            exchange_tcp(&mut stream, &probe()).unwrap();
            open.push(stream);
        }
        if client == 1 {
            assert_closed(&mut tcp_client([127, 0, 0, 1], server.dns));
        }
    }
    assert_closed(&mut tcp_client([127, 0, 0, 99], server.dns));

    let metrics = server.metrics();
    assert_eq!(connections_rejected(&metrics, "too_many_from_client"), 1);
    assert_eq!(connections_rejected(&metrics, "too_many"), 1);

    // UDP does not care, and open connections still work.
    let udp = udp_client([127, 0, 0, 1], server.dns);
    let response = exchange(&udp, &probe());
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);
    exchange_tcp(&mut open[0], &probe()).unwrap();

    // A closed connection makes room, once the server has noticed.
    drop(open.pop());
    let deadline = Instant::now() + TIMEOUT;
    while exchange_tcp(&mut tcp_client([127, 0, 0, 99], server.dns), &probe()).is_err() {
        assert!(Instant::now() < deadline, "the place was not given back");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn silent_and_slow_tcp_clients_are_disconnected() {
    let server = common::Server::start(&[]);
    let started = Instant::now();
    let slack = Duration::from_secs(3);

    let mut silent = tcp_client([127, 0, 0, 1], server.dns);
    silent
        .set_read_timeout(Some(TCP_IDLE_TIMEOUT + slack))
        .unwrap();
    // Sends a byte now and then, which must not buy more time.
    let mut slow = tcp_client([127, 0, 0, 1], server.dns);
    let mut writer = slow.try_clone().unwrap();
    thread::spawn(move || {
        for byte in framed(&probe().to_vec().unwrap()) {
            if writer.write_all(&[byte]).is_err() {
                return;
            }
            thread::sleep(Duration::from_secs(1));
        }
    });
    slow.set_read_timeout(Some(TCP_IDLE_TIMEOUT + slack))
        .unwrap();

    assert_closed(&mut silent);
    let after = started.elapsed();
    assert!(after >= TCP_IDLE_TIMEOUT, "closed after {after:?}");
    assert_closed(&mut slow);
    let after = started.elapsed();
    assert!(after < TCP_IDLE_TIMEOUT + slack, "closed after {after:?}");
}

#[test]
fn tcp_framing_can_be_split_joined_and_broken() {
    let server = common::Server::start(&[]);

    // Three queries at once, answered in order.
    let mut stream = tcp_client([127, 0, 0, 1], server.dns);
    let requests = [probe(), probe(), probe()];
    let bytes: Vec<u8> = requests
        .iter()
        .flat_map(|request| framed(&request.to_vec().unwrap()))
        .collect();
    stream.write_all(&bytes).unwrap();
    for request in &requests {
        let response = read_framed(&mut stream).unwrap();
        assert_eq!(response.metadata.id, request.metadata.id);
    }
    // One query in many pieces, on the same connection.
    stream.set_nodelay(true).unwrap();
    for byte in framed(&probe().to_vec().unwrap()) {
        stream.write_all(&[byte]).unwrap();
        thread::sleep(Duration::from_millis(1));
    }
    read_framed(&mut stream).unwrap();

    // Not DNS: the server hangs up.
    let mut empty = tcp_client([127, 0, 0, 1], server.dns);
    empty.write_all(&[0, 0]).unwrap();
    assert_closed(&mut empty);
    // Promises more than it sends.
    let mut partial = tcp_client([127, 0, 0, 1], server.dns);
    partial.write_all(&[0xff, 0xff, 1, 2, 3]).unwrap();
    drop(partial);
    // The largest message there is, full of nothing.
    let mut huge = tcp_client([127, 0, 0, 1], server.dns);
    huge.write_all(&framed(&[0; 65_535])).unwrap();
    let response = read_framed(&mut huge).unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::FormErr);

    exchange_tcp(&mut stream, &probe()).unwrap();
}

// ---------------------------------------------------------------------------
// Robustness and privacy

/// The in-process version of this test, next to the code, tries far more packets
/// and checks the responses. This one is about the process as a whole.
#[test]
fn garbage_does_not_stop_the_process() {
    let server = Observed::start("127.0.0.1:0", &[]);
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state >> 32).unwrap()
    };
    let mut valid = probe();
    valid.edns = Some(Edns::new());
    let valid = valid.to_vec().unwrap();
    let mut packet = |index: usize| -> Vec<u8> {
        if index.is_multiple_of(3) {
            let length = random() % 700;
            return (0..length).map(|_| random() as u8).collect();
        }
        let mut packet = valid.clone();
        for _ in 0..=random() % 3 {
            let index = random() % packet.len();
            packet[index] = random() as u8;
        }
        packet.truncate(1 + random() % (2 * packet.len()));
        packet
    };

    let socket = udp_client([127, 0, 0, 1], server.dns);
    socket.set_nonblocking(true).unwrap();
    for index in 0..10_000 {
        let _ = socket.send(&packet(index));
        let _ = socket.recv(&mut [0; 2048]);
    }
    for index in 0..500 {
        let mut stream = tcp_client([127, 0, 0, 1], server.dns);
        let packet = packet(index);
        // Some with a frame that is right, some without.
        let _ = stream.write_all(&if index % 2 == 0 {
            framed(&packet)
        } else {
            packet
        });
    }

    let client = udp_client([127, 0, 0, 2], server.dns);
    let response = exchange(&client, &probe());
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);
    let output = server.output();
    assert!(!output.contains("panicked"), "{output}");
    let metrics = server.metrics();
    assert!(rejected(&metrics, "malformed") > 100, "{metrics}");
}

/// The root server of a private DNS tree, for lookups that fail in ways that make
/// Hickory log. Behaves as the first label of the question says.
struct HostileRoot {
    address: SocketAddr,
    files: [std::path::PathBuf; 2],
}

impl HostileRoot {
    fn start() -> Self {
        static STARTED: AtomicUsize = AtomicUsize::new(0);
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buffer = [0; 2048];
            while let Ok((length, client)) = socket.recv_from(&mut buffer) {
                let request = Message::from_vec(&buffer[..length]).unwrap();
                if let Some(response) = Self::respond(&request) {
                    let _ = socket.send_to(&response.to_vec().unwrap(), client);
                }
            }
        });
        // A well-formed Ed25519 key that signs nothing.
        let key = format!(". 1 IN DNSKEY 257 3 15 {}=\n", "A".repeat(43));
        let hints = format!(". 1 IN NS ns.\nns. 1 IN A {}\n", address.ip());
        let index = STARTED.fetch_add(1, Ordering::Relaxed);
        let files = [("hints", hints), ("anchor", key)].map(|(name, text)| {
            let name = format!("binnacle-server-{}-{index}-{name}", std::process::id());
            let path = std::env::temp_dir().join(name);
            std::fs::write(&path, text).unwrap();
            path
        });
        Self { address, files }
    }

    fn respond(request: &Message) -> Option<Message> {
        let question = request.queries.first()?;
        let name = question.name().clone();
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.add_query(question.clone());
        let mut record = Record::from_rdata(name.clone(), 60, RData::A(A::new(192, 0, 2, 1)));
        let label = name.to_string().to_lowercase();
        if label.starts_with("silent") {
            return None;
        } else if label.starts_with("refused") {
            response.metadata.response_code = ResponseCode::Refused;
        } else if label.starts_with("chaos") {
            record.dns_class = DNSClass::CH;
            response.answers.push(record);
        } else if question.query_type() == RecordType::A {
            // Without a signature, although the root is signed.
            response.answers.push(record);
        }
        Some(response)
    }

    fn arguments(&self) -> [String; 4] {
        [
            format!("--root-hints={}", self.files[0].display()),
            format!("--trust-anchor={}", self.files[1].display()),
            format!("--upstream-port={}", self.address.port()),
            "--allow-nameserver-net=127.0.0.0/8".to_owned(),
        ]
    }
}

impl Drop for HostileRoot {
    fn drop(&mut self) {
        for file in &self.files {
            let _ = std::fs::remove_file(file);
        }
    }
}

/// From what a name server does to what the client and the metrics say about it,
/// for a failure that just happened and for one that is remembered.
#[test]
fn failed_lookups_say_why() {
    let root = HostileRoot::start();
    let arguments = root.arguments();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let server = Observed::start("127.0.0.1:0", &arguments);
    let client = udp_client([127, 0, 0, 1], server.dns);
    for (kind, code, reason) in [
        ("bogus", 6, "dnssec_bogus"),
        ("silent", 22, "timeout"),
        ("refused", 23, "upstream_refused"),
    ] {
        let mut request = question(&format!("{kind}.example."), RecordType::A);
        request.edns = Some(Edns::new());
        for turn in 1..=2 {
            let response = exchange(&client, &request);
            assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
            assert!(!response.metadata.authentic_data);
            let edns = response.edns.unwrap();
            let error = edns.option(EdnsCode::Unknown(15)).unwrap();
            assert_eq!(*error, EdnsOption::Unknown(15, vec![0, code]), "{kind}");
            let series = format!("binnacle_query_failures_total{{reason=\"{reason}\"}}");
            assert_eq!(value(&server.metrics(), &series), turn, "{kind}");
        }
    }
}

/// Whatever general level somebody chooses, and however resolving fails.
#[test]
fn failed_lookups_do_not_log_who_asked_what() {
    const SECRET: &str = "very-private-name";
    let root = HostileRoot::start();
    let ask = |filter: Option<&str>| {
        let arguments = root.arguments();
        let mut arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        arguments.push("--allow-client=127.0.0.3");
        let server = Observed::start_logging(filter, "127.0.0.1:0", &arguments);
        let startup = server.output();
        let client = udp_client([127, 0, 0, 3], server.dns);
        for kind in ["bogus", "refused", "chaos", "silent"] {
            let name = format!("{kind}.{SECRET}.");
            let response = exchange(&client, &question(&name, RecordType::A));
            let code = response.metadata.response_code;
            assert_eq!(code, ResponseCode::ServFail, "{name}");
        }
        let output = server.output();
        output.strip_prefix(&startup).unwrap().to_owned()
    };

    for filter in [None, Some("info"), Some("debug,binnacle_dns=info")] {
        assert_eq!(ask(filter), "", "logged something with {filter:?}");
    }

    // Hickory does write about these lookups if it may, even at the error level.
    // The second filter is the README's example: names may appear in our own debug
    // messages, and only there.
    for (filter, source) in [
        ("info,hickory_net=error,hickory_resolver=error", "hickory_"),
        ("info,binnacle_dns=debug", "binnacle_dns"),
    ] {
        // Upstream questions are in random case.
        let output = ask(Some(filter)).to_lowercase();
        assert!(output.contains(SECRET), "{filter}: {output}");
        assert!(!output.contains("127.0.0.3"), "{filter}: {output}");
        for line in output.lines() {
            assert!(line.contains(source), "{filter}: {line}");
        }
    }
}

#[test]
fn default_logs_and_metrics_do_not_tell_who_asked_what() {
    let server = Observed::start("127.0.0.1:0", &["--allow-client", "127.0.0.0/30"]);
    let startup = server.output();

    // An address and names that appear nowhere else.
    let client = udp_client([127, 0, 0, 3], server.dns);
    let name = "very-private-name.example.";
    exchange(&client, &question(name, RecordType::A));
    exchange(&client, &question(name, RecordType::ANY));
    exchange(&client, &question(name, RecordType::AXFR));
    let mut stream = tcp_client([127, 0, 0, 3], server.dns);
    exchange_tcp(&mut stream, &question(name, RecordType::TXT)).unwrap();
    client.send(&[0; 20]).unwrap();
    receive(&client);
    assert_eq!(server.output(), startup, "logged something per query");

    // Refusing a client is worth one line, but not one per query.
    let stranger = udp_client([127, 0, 0, 77], server.dns);
    for _ in 0..3 {
        exchange(&stranger, &question(name, RecordType::A));
    }
    let output = server.output();
    let added = output.strip_prefix(&startup).unwrap();
    assert_eq!(added.lines().count(), 1, "{added}");

    let metrics = server.metrics();
    assert!(metrics.contains("binnacle_queries_total{type=\"A\""));
    for text in [&output, &metrics] {
        for secret in ["very-private-name", "127.0.0.3", "127.0.0.77"] {
            assert!(!text.contains(secret), "{secret:?} in:\n{text}");
        }
    }
}

// ---------------------------------------------------------------------------
// Health and shutdown

#[test]
fn health_endpoints_answer() {
    let server = common::Server::start(&[]);
    for path in ["/livez", "/readyz"] {
        let response = http_get(server.http, path);
        assert!(response.starts_with("HTTP/1.1 200 "), "{path}: {response}");
    }
}

/// Otherwise one device could use up the file descriptors that resolving needs,
/// or keep Kubernetes from seeing that the server is alive.
#[test]
fn one_client_cannot_block_the_http_listener() {
    let server = common::Server::start(&[]);
    let mut open: Vec<_> = (0..=HTTP_CONNECTIONS_PER_CLIENT)
        .map(|_| tcp_client([127, 0, 0, 1], server.http))
        .collect();
    assert_closed(open.last_mut().unwrap());

    let mut other = tcp_client([127, 0, 0, 2], server.http);
    other
        .write_all(b"GET /livez HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    other.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
}

#[test]
fn idle_connections_do_not_delay_shutdown() {
    let server = common::Server::start(&[]);
    let mut dns = tcp_client([127, 0, 0, 1], server.dns);
    exchange_tcp(&mut dns, &probe()).unwrap();
    let mut partial = tcp_client([127, 0, 0, 1], server.dns);
    partial.write_all(&[0, 50, 1]).unwrap();
    let _http = TcpStream::connect(server.http).unwrap();

    let started = Instant::now();
    assert!(server.terminate().success());
    let took = started.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert_closed(&mut dns);
}

// ---------------------------------------------------------------------------
// In front of a made-up resolver

/// Behaves as the first label of the name says.
struct Scripted;

#[async_trait]
impl Resolver for Scripted {
    async fn resolve(
        &self,
        question: &Question,
        _: &Arc<ResolveStats>,
    ) -> Result<Reply, ResolveError> {
        let name = question.name.to_string();
        let mut reply = Reply::empty(ResponseCode::NoError);
        match name.split('.').next().unwrap() {
            "slow" => tokio::time::sleep(Duration::from_millis(400)).await,
            "stuck" => std::future::pending().await,
            "big" => {
                reply.answers = (0..60)
                    .map(|index| {
                        let text = format!("{index:0>60}");
                        let data = RData::TXT(TXT::try_from(text).unwrap());
                        Record::from_rdata(name.parse().unwrap(), 300, data)
                    })
                    .collect();
            }
            _ => {}
        }
        Ok(reply)
    }
}

/// Panics in the task that answers the query. A panic in the resolver would not
/// do: resolutions have tasks of their own, and the client gets SERVFAIL.
struct PanicOnDemand;

impl Filter for PanicOnDemand {
    fn check(&self, context: &mut QueryContext) -> Option<Reply> {
        let name = context.question.name.to_string();
        assert!(!name.starts_with("panic."), "this panic is part of a test");
        None
    }
}

/// The listeners in this process.
struct InProcess {
    runtime: Runtime,
    server: DnsServer,
    metrics: Arc<Metrics>,
    dns: SocketAddr,
}

impl InProcess {
    fn start() -> Self {
        let runtime = Runtime::new().unwrap();
        let answers = CachingResolver::new(Arc::new(Scripted));
        let pipeline = Pipeline::new(answers.clone());
        pipeline.replace(Stages {
            local_zone: Box::new(PanicOnDemand),
            ..Stages::default()
        });
        let metrics = Arc::new(Metrics::new(answers));
        let access = AccessList::new(vec!["127.0.0.0/8".parse().unwrap()]);
        let edge = Edge::new(access, Arc::new(pipeline), Arc::clone(&metrics));
        let (server, dns) = runtime.block_on(async {
            let sockets = DnsSockets::bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = sockets.address();
            (DnsServer::start(vec![sockets], edge), address)
        });
        Self {
            runtime,
            server,
            metrics,
            dns,
        }
    }
}

#[test]
fn a_truncated_answer_is_whole_over_tcp() {
    let server = InProcess::start();
    let client = udp_client([127, 0, 0, 1], server.dns);
    let mut request = question("big.example.", RecordType::TXT);
    for (advertised, limit) in [(None, 512), (Some(700), 700), (Some(65_535), 1232)] {
        request.edns = advertised.map(|size| {
            let mut edns = Edns::new();
            edns.set_max_payload(size);
            edns
        });
        client.send(&request.to_vec().unwrap()).unwrap();
        let mut buffer = [0; 65_535];
        let length = client.recv(&mut buffer).unwrap();
        assert!(length <= limit, "{length} bytes for {advertised:?}");
        let response = Message::from_vec(&buffer[..length]).unwrap();
        assert!(response.metadata.truncation);
        assert!(response.answers.len() < 60);
    }
    let mut stream = tcp_client([127, 0, 0, 1], server.dns);
    let response = exchange_tcp(&mut stream, &request).unwrap();
    assert!(!response.metadata.truncation);
    assert_eq!(response.answers.len(), 60);
}

#[test]
fn a_client_that_never_reads_is_disconnected() {
    // Far more than the socket buffers on both sides hold: over 10 MB.
    const QUERIES: usize = 2500;
    let server = InProcess::start();
    let mut stream = tcp_client([127, 0, 0, 1], server.dns);
    let request = question("big.example.", RecordType::TXT);
    let queries = framed(&request.to_vec().unwrap()).repeat(QUERIES);
    stream.write_all(&queries).unwrap();
    thread::sleep(TCP_IDLE_TIMEOUT + Duration::from_secs(2));

    // Whatever the buffers held is still there. Had the server waited, reading
    // would set it going again, and every answer would arrive.
    let mut answers = 0;
    let end = loop {
        match read_framed(&mut stream) {
            Ok(_) => answers += 1,
            Err(error) => break error.kind(),
        }
        assert!(answers != QUERIES, "the server was still waiting");
    };
    assert!(
        matches!(end, ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset),
        "{end:?} after {answers} answers"
    );
    server.runtime.shutdown_background();
}

#[test]
fn shutdown_finishes_queries_in_progress() {
    let InProcess {
        runtime,
        server,
        dns,
        ..
    } = InProcess::start();
    let slow = question("slow.example.", RecordType::A);
    let udp = udp_client([127, 0, 0, 1], dns);
    udp.send(&slow.to_vec().unwrap()).unwrap();
    let mut tcp = tcp_client([127, 0, 0, 1], dns);
    tcp.write_all(&framed(&slow.to_vec().unwrap())).unwrap();
    thread::sleep(Duration::from_millis(100));

    let started = Instant::now();
    assert!(runtime.block_on(server.stop(TIMEOUT)));
    assert!(started.elapsed() < Duration::from_secs(2));
    // Both answers have been sent by now.
    let response = receive(&udp);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    let response = read_framed(&mut tcp).unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_closed(&mut tcp);
    // Nobody listens any more, on either transport.
    assert!(TcpStream::connect(dns).is_err());
    UdpSocket::bind(dns).unwrap();
}

/// Without a UDP query, which would keep the server waiting as well.
#[test]
fn shutdown_finishes_a_query_over_tcp() {
    let InProcess {
        runtime,
        server,
        dns,
        ..
    } = InProcess::start();
    let mut tcp = tcp_client([127, 0, 0, 1], dns);
    let slow = question("slow.example.", RecordType::A).to_vec().unwrap();
    tcp.write_all(&framed(&slow)).unwrap();
    thread::sleep(Duration::from_millis(100));

    assert!(runtime.block_on(server.stop(TIMEOUT)));
    // What has not been sent by now never will be.
    runtime.shutdown_background();
    let response = read_framed(&mut tcp).unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
}

#[test]
fn the_longest_names_can_be_asked_for() {
    let server = InProcess::start();
    let label = "x".repeat(61);
    let name = format!("{label}.{label}.{label}.{label}.");
    let request = question(&name, RecordType::ANY);
    assert!(request.to_vec().unwrap().len() > 250);
    let response = exchange(&udp_client([127, 0, 0, 1], server.dns), &request);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.queries, request.queries);
    server.runtime.shutdown_background();
}

#[test]
fn shutdown_does_not_wait_for_ever() {
    let InProcess {
        runtime,
        server,
        dns,
        ..
    } = InProcess::start();
    let stuck = question("stuck.example.", RecordType::A);
    let client = udp_client([127, 0, 0, 1], dns);
    client.send(&stuck.to_vec().unwrap()).unwrap();
    thread::sleep(Duration::from_millis(100));

    let limit = Duration::from_millis(300);
    let started = Instant::now();
    assert!(!runtime.block_on(server.stop(limit)));
    assert!(started.elapsed() >= limit);
    assert!(started.elapsed() < Duration::from_secs(2));
    runtime.shutdown_background();
}

#[test]
fn one_client_cannot_use_up_the_udp_queries() {
    const EXCESS: usize = 40;
    let server = InProcess::start();
    let greedy = udp_client([127, 0, 0, 1], server.dns);
    let stuck = question("stuck.example.", RecordType::A).to_vec().unwrap();
    for index in 0..UDP_QUERIES_PER_CLIENT + EXCESS {
        greedy.send(&stuck).unwrap();
        // Slowly enough for the smallest receive buffer.
        if index % 50 == 0 {
            thread::sleep(Duration::from_millis(5));
        }
    }
    let overloaded = || rejected(&server.metrics.render().unwrap(), "overloaded");
    let deadline = Instant::now() + TIMEOUT;
    while overloaded() < EXCESS as u64 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(overloaded(), EXCESS as u64);

    let other = udp_client([127, 0, 0, 2], server.dns);
    let response = exchange(&other, &probe());
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);
    server.runtime.shutdown_background();
}

#[test]
fn a_panic_costs_one_query() {
    let server = InProcess::start();
    let client = udp_client([127, 0, 0, 1], server.dns);
    let panic = question("panic.example.", RecordType::A).to_vec().unwrap();
    // More than one client may have in progress: the places must come back.
    for _ in 0..UDP_QUERIES_PER_CLIENT + 10 {
        client.send(&panic).unwrap();
        thread::sleep(Duration::from_micros(200));
    }
    thread::sleep(Duration::from_millis(100));
    let response = exchange(&client, &question("fine.example.", RecordType::A));
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    let metrics = server.metrics.render().unwrap();
    assert_eq!(rejected(&metrics, "overloaded"), 0);
}
