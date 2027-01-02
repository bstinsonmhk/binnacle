//! DNS over TLS (issue 89): the same answers, limits and log as on port 53, and what
//! hostile clients can do to the handshake and to the connection after it.

use std::{
    fmt::Write as _,
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::Arc,
    thread::sleep,
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RecordType,
};
use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, ProtocolVersion, RootCertStore, StreamOwned,
    SupportedProtocolVersion,
    version::{TLS12, TLS13},
};
use socket2::{Domain, Socket, Type};

use crate::{
    common::{self, Server, parse_response, read_framed, write_framed},
    fake::{
        Denial, Files, Lab, ip,
        lists::{ListServer, hosts},
        net,
    },
    filtering::{PROMPT, check_blocked, eventually, start, wait_blocked},
    interface::{Row, Settings, event, read_log, read_metric},
};

const A: RecordType = RecordType::A;
const AAAA: RecordType = RecordType::AAAA;
const TXT: RecordType = RecordType::TXT;

const LOCALHOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// A client that is not the one that other tests and the probes use.
const OTHER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 9);

/// The name in the certificate.
const NAME: &str = "dns.test";

/// The limits in `docs/reference.md`.
const HANDSHAKE: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(10);
const PER_CLIENT: usize = 8;

type Tls = StreamOwned<ClientConnection, TcpStream>;

/// Text that holds a certificate or a key.
fn pem(kind: &str, der: &[u8]) -> String {
    let base64 = data_encoding::BASE64.encode(der);
    format!("-----BEGIN {kind}-----\n{base64}\n-----END {kind}-----\n")
}

/// A certificate made for one test, and a client that trusts nothing else.
struct Identity {
    files: Files,
    certificate: String,
    key: String,
    roots: RootCertStore,
}

impl Identity {
    fn new() -> Self {
        let made = rcgen::generate_simple_self_signed([NAME.to_owned()]).unwrap();
        let files = Files::new();
        let mut roots = RootCertStore::empty();
        roots.add(made.cert.der().clone()).unwrap();
        Self {
            certificate: files.write("tls.crt", &pem("CERTIFICATE", made.cert.der())),
            key: files.write(
                "tls.key",
                &pem("PRIVATE KEY", &made.signing_key.serialize_der()),
            ),
            files,
            roots,
        }
    }

    /// Turns DNS over TLS on.
    fn on(&self, settings: Settings) -> Settings {
        settings
            .env("BINNACLE_DOT_LISTEN", "127.0.0.1:0")
            .env("BINNACLE_DOT_CERT", &self.certificate)
            .env("BINNACLE_DOT_KEY", &self.key)
    }

    fn client(&self, versions: &[&'static SupportedProtocolVersion]) -> ClientConfig {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        config.alpn_protocols = vec![b"dot".to_vec()];
        config
    }

    /// Connects as most clients would.
    fn connect(&self, server: &Server) -> Tls {
        let client = Arc::new(self.client(&[&TLS13, &TLS12]));
        handshake(dial(server, LOCALHOST), &client).unwrap()
    }
}

/// A TCP connection to the port for TLS, and nothing sent yet.
fn dial(server: &Server, from: Ipv4Addr) -> TcpStream {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    socket.bind(&SocketAddr::from((from, 0)).into()).unwrap();
    let to = server.dot.expect("DNS over TLS is off");
    socket.connect(&to.into()).unwrap();
    let stream = TcpStream::from(socket);
    stream.set_read_timeout(Some(IDLE * 2)).unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

fn handshake(mut stream: TcpStream, config: &Arc<ClientConfig>) -> io::Result<Tls> {
    let name = NAME.try_into().unwrap();
    let mut session = ClientConnection::new(Arc::clone(config), name).unwrap();
    while session.is_handshaking() {
        session.complete_io(&mut stream)?;
    }
    Ok(StreamOwned::new(session, stream))
}

fn exchange(stream: &mut (impl Read + Write), request: &Message) -> Message {
    write_framed(stream, &request.to_vec().unwrap());
    parse_response(request, &read_framed(stream).expect("no response"))
}

/// The standard world, with DNS over TLS turned on.
#[track_caller]
fn encrypted(build: impl FnOnce(&mut net::Plan)) -> Option<(Identity, Lab)> {
    if common::not_for_unbound("this is about our listener") {
        return None;
    }
    let identity = Identity::new();
    let launch = identity.on(Settings::new()).launch();
    Some((identity, crate::fake::lab_with(launch, build)?))
}

#[track_caller]
fn assert_healthy(identity: &Identity, server: &Server) {
    let started = Instant::now();
    let request = common::question("www.plain.test.", A);
    let reply = exchange(&mut identity.connect(server), &request);
    assert_eq!(reply.answers.len(), 1, "{reply}");
    assert_eq!(server.query_tcp("www.plain.test.", A).answers.len(), 1);
    assert!(started.elapsed() < 2 * PROMPT, "{:?}", started.elapsed());
    let log = server.log().join("\n");
    assert!(!log.contains("panicked"), "{log}");
}

/// Waits for the end of a raw connection, and returns what came before it.
#[track_caller]
fn read_to_end(stream: &mut TcpStream) -> Vec<u8> {
    let mut received = Vec::new();
    match stream.read_to_end(&mut received) {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::ConnectionReset => {}
        Err(error) => panic!("not closed: {error}"),
    }
    received
}

/// What a client can tell about an answer, apart from how much time it has left.
fn content(reply: &Message) -> String {
    let mut text = format!("{:?} {:?}", reply.metadata, reply.edns);
    for record in reply.answers.iter().chain(&reply.authorities) {
        write!(text, "\n{} {}", record.name, record.data).unwrap();
    }
    text
}

/// The condition of the issue: local, allowed, blocked and resolved names get the same
/// answer as on port 53, and the same row in the log and the same event, with the
/// address of the client.
#[test]
fn t01_answers_and_records_are_those_of_port_53() {
    const SEED: &str = "
version: 1
zones:
  - name: home.arpa
    records:
      - {name: nas.home.arpa, type: A, value: 192.168.1.10}
";
    let identity = Identity::new();
    let state = identity.files.directory("state");
    let seed = identity.files.write("seed.yaml", SEED);
    let web = ListServer::with(
        "/ads",
        hosts(&["canary.invalid", "www.plain.lab", "www.plain.test"]),
    );
    let settings = Settings::new()
        .list(&web.url("/ads"))
        .allow("www.plain.test")
        .arg(format!("--seed={seed}"))
        .state(&state)
        .events();
    let Some(lab) = start(identity.on(settings).launch()) else {
        return;
    };
    let server = &lab.server;
    wait_blocked(server, "canary.invalid.");
    check_blocked(server, "www.plain.lab.", A);

    let client = Arc::new(identity.client(&[&TLS13]));
    let mut tls = handshake(dial(server, OTHER), &client).unwrap();
    let cases = [
        ("nas.home.arpa.", A, ResponseCode::NoError, "answered"),
        ("nas.home.arpa.", AAAA, ResponseCode::NoError, "answered"),
        ("none.home.arpa.", A, ResponseCode::NXDomain, "answered"),
        ("www.plain.lab.", A, ResponseCode::NoError, "blocked"),
        ("www.plain.test.", A, ResponseCode::NoError, "allowed"),
        ("www.nsec.test.", A, ResponseCode::NoError, "cached"),
        ("missing.nsec.test.", A, ResponseCode::NXDomain, "cached"),
    ];
    for (name, kind, code, _) in cases {
        let request = common::dnssec_question(name, kind);
        // So that both of the others find it in the cache.
        server.send_udp(&request);
        let plain = server.send_tcp(&request);
        let encrypted = exchange(&mut tls, &request);
        assert_eq!(encrypted.metadata.response_code, code, "{encrypted}");
        assert_eq!(content(&encrypted), content(&plain));
    }

    let compare = |what: &str, all: &[Row]| {
        for (name, kind, _, outcome) in cases {
            let of = |client: Ipv4Addr| {
                let (client, name) = (client.to_string(), name.trim_end_matches('.'));
                let kind = kind.to_string().to_lowercase();
                let mut found = all.iter().filter(|row| {
                    (&*row.client, &*row.name, &*row.kind) == (&*client, name, &*kind)
                        && row.protocol == "tcp"
                });
                // All that differs between two queries from different clients.
                found.next().map(|row| Row {
                    time: 0.0,
                    total: 0.0,
                    id: None,
                    client: String::new(),
                    ..row.clone()
                })
            };
            let ours = of(OTHER).ok_or(format!("{what}: {name} is missing"))?;
            let plain = of(LOCALHOST).ok_or(format!("{what}: plain {name} is missing"))?;
            assert_eq!(ours.outcome, outcome, "{what}: {ours:?}");
            assert_eq!(ours, plain, "{what}");
        }
        Ok(())
    };
    eventually("rows", || compare("log", &read_log(&state)?));
    eventually("events", || {
        let events: Result<Vec<_>, _> = server.stdout().iter().map(|line| event(line)).collect();
        compare("events", &events?)
    });
    let ours = read_log(&state).unwrap();
    let ours = ours.iter().filter(|row| row.client == OTHER.to_string());
    assert_eq!(ours.count(), cases.len(), "one row for each query");
}

/// A query over TLS fills the cache, and the limits per client know who asks.
#[test]
fn t02_what_is_resolved_over_tls_is_cached_for_all() {
    let Some((identity, lab)) = encrypted(|_| {}) else {
        return;
    };
    let request = common::dnssec_question("www.nsec.test.", A);
    let reply = exchange(&mut identity.connect(&lab.server), &request);
    assert!(reply.metadata.authentic_data, "{reply}");
    assert_eq!(lab.net.count("www.nsec.test.", A), 1);
    lab.server.send_udp(&request);
    assert_eq!(lab.net.count("www.nsec.test.", A), 1);
}

#[test]
fn t03_many_queries_on_one_connection() {
    const MANY: usize = 300;
    let Some((identity, lab)) = encrypted(|plan| {
        // More than two TLS records, and more than UDP can carry.
        let text = (0..200).fold(String::new(), |mut text, n| {
            writeln!(text, "big TXT \"{n:03}{}\"", "x".repeat(200)).unwrap();
            text
        });
        plan.zone("big.test.", &[ip(20)], Denial::Unsigned, &text);
    }) else {
        return;
    };
    let mut tls = identity.connect(&lab.server);
    let names = ["www.plain.test.", "www.nsec.test.", "www.remote.lab."];
    let requests: Vec<_> = (0..MANY)
        .map(|index| common::question(names[index % names.len()], A))
        .collect();
    // All at once. The answers come in order, as over TCP.
    let bytes = requests.iter().flat_map(|request| {
        let bytes = request.to_vec().unwrap();
        let length = u16::try_from(bytes.len()).unwrap().to_be_bytes();
        [length.to_vec(), bytes].concat()
    });
    tls.write_all(&bytes.collect::<Vec<_>>()).unwrap();
    for request in &requests {
        let reply = parse_response(request, &read_framed(&mut tls).unwrap());
        assert_eq!(reply.answers.len(), 1, "{reply}");
    }

    // One byte in each TLS record.
    let mut slow = Vec::new();
    write_framed(&mut slow, &requests[0].to_vec().unwrap());
    for byte in slow {
        tls.write_all(&[byte]).unwrap();
        tls.flush().unwrap();
    }
    parse_response(&requests[0], &read_framed(&mut tls).unwrap());

    let big = exchange(&mut tls, &common::question("big.big.test.", TXT));
    assert!(!big.metadata.truncation);
    assert_eq!(big.answers.len(), 200);
}

#[test]
fn t04_versions_and_protocol_names() {
    let Some((identity, lab)) = encrypted(|_| {}) else {
        return;
    };
    let request = common::question("www.plain.test.", A);
    for (version, number) in [
        (&TLS12, ProtocolVersion::TLSv1_2),
        (&TLS13, ProtocolVersion::TLSv1_3),
    ] {
        for (offered, agreed) in [
            (&[&b"dot"[..]][..], Some(&b"dot"[..])),
            (&[b"h2", b"dot"], Some(b"dot")),
            // RFC 7858 does not ask clients to name a protocol.
            (&[], None),
        ] {
            let mut client = identity.client(&[version]);
            client.alpn_protocols = offered.iter().map(|name| name.to_vec()).collect();
            let mut tls = handshake(dial(&lab.server, LOCALHOST), &Arc::new(client)).unwrap();
            assert_eq!(tls.conn.protocol_version(), Some(number));
            assert_eq!(tls.conn.alpn_protocol(), agreed);
            assert_eq!(exchange(&mut tls, &request).answers.len(), 1);
        }
        let mut client = identity.client(&[version]);
        client.alpn_protocols = vec![b"h2".to_vec()];
        let refused = handshake(dial(&lab.server, LOCALHOST), &Arc::new(client));
        let error = refused.expect_err("served as HTTP/2").to_string();
        assert!(error.contains("NoApplicationProtocol"), "{error}");
    }

    // Our library cannot speak TLS 1.1, so this is a greeting by hand. The same one
    // with the number of TLS 1.2 shows that nothing else is wrong with it.
    for (minor, kind, rest) in [
        (3, 22, None),
        // A fatal alert: protocol_version.
        (2, 21, Some(&[2, 70][..])),
    ] {
        let mut stream = dial(&lab.server, LOCALHOST);
        stream.write_all(&greeting(minor)).unwrap();
        let mut head = [0; 5];
        stream.read_exact(&mut head).unwrap();
        let mut body = vec![0; u16::from_be_bytes([head[3], head[4]]).into()];
        stream.read_exact(&mut body).unwrap();
        assert_eq!(head[0], kind, "3.{minor}: {body:?}");
        assert!(rest.is_none_or(|rest| rest == body), "3.{minor}: {body:?}");
    }
}

/// The first message of a client that speaks at most TLS 1.1 (`minor` 2) or 1.2 (3).
fn greeting(minor: u8) -> Vec<u8> {
    // Signatures, groups and point formats, each with its number and lengths.
    let extensions = [
        &[0, 13, 0, 4, 0, 2, 5, 3][..],
        &[0, 10, 0, 6, 0, 4, 0, 23, 0, 29],
        &[0, 11, 0, 2, 1, 0],
    ]
    .concat();
    let body = [
        &[3, minor][..],
        // The random number, and no session.
        &[7; 32],
        &[0],
        // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, and no compression.
        &[0, 2, 0xC0, 0x2B, 1, 0],
        &[0, u8::try_from(extensions.len()).unwrap()],
        &extensions,
    ]
    .concat();
    let length = u8::try_from(body.len()).unwrap();
    [&[22, 3, 1, 0, length + 4, 1, 0, 0, length][..], &body].concat()
}

/// A client that comes back is spared the full handshake, and cannot send queries
/// before the handshake ends, because somebody else could repeat them.
#[test]
fn t05_sessions_are_resumed_without_early_data() {
    let Some((identity, lab)) = encrypted(|_| {}) else {
        return;
    };
    let request = common::question("www.plain.test.", A);
    for version in [&TLS12, &TLS13] {
        let mut client = identity.client(&[version]);
        client.enable_early_data = true;
        let client = Arc::new(client);
        for round in 0..3 {
            let name = NAME.try_into().unwrap();
            let mut session = ClientConnection::new(Arc::clone(&client), name).unwrap();
            assert!(session.early_data().is_none(), "early data is possible");
            let mut stream = dial(&lab.server, LOCALHOST);
            while session.is_handshaking() {
                session.complete_io(&mut stream).unwrap();
            }
            let resumed = session.handshake_kind() == Some(HandshakeKind::Resumed);
            assert_eq!(resumed, round > 0, "{version:?}, round {round}");
            // Reading the answer also reads the tickets of TLS 1.3.
            let mut tls = StreamOwned::new(session, stream);
            assert_eq!(exchange(&mut tls, &request).answers.len(), 1);
        }
    }
}

/// Whoever does not finish the handshake is gone after a fixed time, also if bytes
/// keep coming, and nobody else waits meanwhile.
#[test]
fn t06_unfinished_handshakes_end() {
    let Some((identity, lab)) = encrypted(|_| {}) else {
        return;
    };
    let client = Arc::new(identity.client(&[&TLS13]));
    let mut session = ClientConnection::new(client, NAME.try_into().unwrap()).unwrap();
    let mut hello = Vec::new();
    session.write_tls(&mut hello).unwrap();

    let started = Instant::now();
    let silent = dial(&lab.server, LOCALHOST);
    let mut half = dial(&lab.server, LOCALHOST);
    half.write_all(&hello[..hello.len() / 2]).unwrap();
    // Gets the server's part and never sends its own.
    let mut unfinished = dial(&lab.server, LOCALHOST);
    unfinished.write_all(&hello).unwrap();
    let slow = dial(&lab.server, LOCALHOST);
    let mut drip = slow.try_clone().unwrap();
    let dripping = std::thread::spawn(move || {
        for byte in hello {
            if drip.write_all(&[byte]).is_err() {
                break;
            }
            sleep(Duration::from_millis(100));
        }
    });
    assert_healthy(&identity, &lab.server);
    for (what, mut stream) in [
        ("silent", silent),
        ("half", half),
        ("unfinished", unfinished),
        ("slow", slow),
    ] {
        read_to_end(&mut stream);
        let took = started.elapsed();
        assert!(
            took + Duration::from_secs(1) > HANDSHAKE && took < HANDSHAKE + Duration::from_secs(3),
            "{what}: {took:?}"
        );
    }
    dripping.join().unwrap();
    assert_healthy(&identity, &lab.server);
}

#[test]
fn t07_what_is_not_tls_is_refused() {
    let Some((identity, lab)) = encrypted(|_| {}) else {
        return;
    };
    let plain = common::question("www.plain.test.", A).to_vec().unwrap();
    let mut framed = Vec::new();
    write_framed(&mut framed, &plain);
    for bytes in [
        &*framed,
        b"GET /dns-query HTTP/1.1\r\nHost: dns.test\r\n\r\n",
        // A record that claims to be longer than any may be.
        &[22, 3, 1, 0xFF, 0xFF, 1, 0xFF, 0xFF, 0xFF],
        &[0xFF; 70_000],
    ] {
        let started = Instant::now();
        let mut stream = dial(&lab.server, LOCALHOST);
        // The server may hang up before it has read everything.
        let _ = stream.write_all(bytes);
        let reply = read_to_end(&mut stream);
        // Nothing, or an alert. Never DNS.
        assert!(reply.is_empty() || reply[0] == 21, "{reply:?}");
        assert!(started.elapsed() < PROMPT, "{:?}", started.elapsed());
    }
    assert_healthy(&identity, &lab.server);
}

/// The client hears that the connection was closed on purpose: `Ok(0)`, where a
/// connection that was cut is an error.
#[test]
fn t08_idle_and_slow_connections_are_closed() {
    let Some((identity, lab)) = encrypted(|_| {}) else {
        return;
    };
    let started = Instant::now();
    let silent = identity.connect(&lab.server);
    let mut partial = identity.connect(&lab.server);
    // The most that a length can promise, and then hardly anything.
    partial.write_all(&[0xFF, 0xFF, 1, 2, 3]).unwrap();
    partial.flush().unwrap();
    for mut stream in [silent, partial] {
        let read = stream.read(&mut [0]);
        assert!(matches!(read, Ok(0)), "{read:?}");
        let took = started.elapsed();
        assert!(
            took + Duration::from_secs(1) > IDLE && took < IDLE + Duration::from_secs(4),
            "{took:?}"
        );
    }
}

#[test]
fn t09_broken_framing() {
    let Some((identity, lab)) = encrypted(|_| {}) else {
        return;
    };
    let message = common::question("www.plain.test.", A).to_vec().unwrap();
    let mut too_long = vec![0xFF, 0xFF];
    too_long.extend(&message);
    // More than a length can say, so the rest is taken for further messages.
    too_long.resize(70_000, 0);
    for bytes in [
        vec![0],
        vec![0, 0],
        [&[0, 200], &*message].concat(),
        [&[0xFF, 0xFF], &*message].concat(),
        too_long,
    ] {
        let mut tls = identity.connect(&lab.server);
        let _ = tls.write_all(&bytes);
        tls.conn.send_close_notify();
        let _ = tls.flush();
        // Whatever comes back, it must end, and soon.
        let started = Instant::now();
        let _ = tls.read_to_end(&mut Vec::new());
        assert!(started.elapsed() < PROMPT, "{:?}", started.elapsed());
        assert_healthy(&identity, &lab.server);
    }
}

/// Connections are counted from the start, apart from those of plain TCP, and come
/// free again.
#[test]
fn t10_connections_have_limits_of_their_own() {
    let Some((identity, lab)) = encrypted(|_| {}) else {
        return;
    };
    let server = &lab.server;
    let held: Vec<_> = (0..PER_CLIENT).map(|_| dial(server, LOCALHOST)).collect();
    let started = Instant::now();
    read_to_end(&mut dial(server, LOCALHOST));
    assert!(started.elapsed() < PROMPT, "{:?}", started.elapsed());
    let rejected = "binnacle_tcp_connections_rejected_total";
    let reason = r#"reason="too_many_from_client""#;
    assert_eq!(read_metric(server, rejected, reason), Some(1.0));

    // Not in the way of plain TCP, nor of another client.
    assert_eq!(server.query_tcp("www.plain.test.", A).answers.len(), 1);
    let client = Arc::new(identity.client(&[&TLS13]));
    handshake(dial(server, OTHER), &client).unwrap();
    drop(held);
    eventually("a free place", || {
        handshake(dial(server, LOCALHOST), &client).map_err(|error| error.to_string())
    });
}

#[test]
fn t11_clients_outside_the_list_get_no_handshake() {
    let identity = Identity::new();
    let settings = identity.on(Settings::new()).arg("--allow-client=127.0.0.1");
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    assert_healthy(&identity, &lab.server);
    let client = Arc::new(identity.client(&[&TLS13]));
    assert!(handshake(dial(&lab.server, OTHER), &client).is_err());
    let rejected = "binnacle_tcp_connections_rejected_total";
    let reason = r#"reason="client_not_allowed""#;
    assert_eq!(read_metric(&lab.server, rejected, reason), Some(1.0));
}

/// Queries in progress are finished, and nobody else delays the end.
#[test]
fn t12_sigterm() {
    let Some((identity, mut lab)) = encrypted(|plan| {
        plan.zone(
            "slow.test.",
            &[ip(20)],
            Denial::Unsigned,
            "www A 192.0.2.20",
        );
    }) else {
        return;
    };
    lab.net
        .behave(ip(20), net::slow(Duration::from_millis(400)));
    let mut idle = identity.connect(&lab.server);
    let _silent = dial(&lab.server, LOCALHOST);
    let mut busy = identity.connect(&lab.server);
    let request = common::question("www.slow.test.", A);
    write_framed(&mut busy, &request.to_vec().unwrap());
    eventually("the question", || {
        let asked = !lab.net.seen_by(ip(20)).is_empty();
        asked
            .then_some(())
            .ok_or_else(|| "not asked yet".to_owned())
    });
    let started = Instant::now();
    assert!(lab.server.stop().success());
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    let reply = parse_response(&request, &read_framed(&mut busy).unwrap());
    assert_eq!(reply.answers.len(), 1, "{reply}");
    for stream in [&mut idle, &mut busy] {
        let read = stream.read(&mut [0]);
        assert!(matches!(read, Ok(0)), "{read:?}");
    }
}

/// Mistakes in the settings stop the start, as everywhere.
#[test]
fn t13_no_start_with_wrong_settings() {
    let Some((identity, lab)) = encrypted(|_| {}) else {
        return;
    };
    let taken = lab.server.dot.unwrap().to_string();
    for (name, value, reason) in [
        ("BINNACLE_DOT_KEY", "", "set both BINNACLE_DOT_CERT"),
        ("BINNACLE_DOT_CERT", "", "set both BINNACLE_DOT_CERT"),
        ("BINNACLE_DOT_LISTEN", &taken, &taken),
    ] {
        let settings = identity.on(Settings::new()).env(name, value);
        let Err((status, log)) = lab.try_another(settings.launch()) else {
            panic!("started, in spite of: {reason}");
        };
        let log = log.join("\n");
        assert!(
            !status.success() && log.contains(reason),
            "{reason}:\n{log}"
        );
    }

    // Off unless asked for, and then there is nothing to watch.
    let plain = lab.another(&[], &[]);
    assert_eq!(plain.dot, None);
    assert_eq!(read_metric(&plain, "binnacle_dot_up", ""), None);
    assert_eq!(read_metric(&lab.server, "binnacle_dot_up", ""), Some(1.0));
}

/// Decision 84: a certificate that cannot be used turns off DNS over TLS, loudly, and
/// nothing else.
#[test]
fn t14_plain_dns_outlives_a_bad_certificate() {
    let Some((identity, lab)) = encrypted(|_| {}) else {
        return;
    };
    let other = Identity::new();
    // In use, so a server that opens the port all the same does not start.
    let taken = lab.server.dot.unwrap().to_string();
    for (name, value, reason) in [
        ("BINNACLE_DOT_KEY", &*other.key, "the key has to belong"),
        ("BINNACLE_DOT_KEY", "/nowhere", "cannot read /nowhere"),
        ("BINNACLE_DOT_CERT", "/nowhere", "cannot read /nowhere"),
        ("BINNACLE_DOT_KEY", "/dev/null", "holds no private key"),
        ("BINNACLE_DOT_CERT", "/dev/null", "holds no certificate"),
    ] {
        let settings = identity
            .on(Settings::new())
            .env("BINNACLE_DOT_LISTEN", &taken)
            .env(name, value);
        let server = match lab.try_another(settings.launch()) {
            Ok(server) => server,
            Err((_, log)) => panic!("{reason}: did not start:\n{}", log.join("\n")),
        };
        assert_eq!(server.dot, None);
        let request = common::question("www.plain.test.", A);
        assert_eq!(server.send_udp(&request).answers.len(), 1, "{reason}");
        assert_eq!(server.send_tcp(&request).answers.len(), 1, "{reason}");
        assert_eq!(read_metric(&server, "binnacle_dot_up", ""), Some(0.0));
        // Otherwise Kubernetes would send it no plain DNS either.
        assert!(server.http_get("/readyz").starts_with("HTTP/1.1 200"));
        let log = server.log();
        let found = log.iter().any(|line| {
            line.contains("ERROR") && line.contains("DNS over TLS is OFF") && line.contains(reason)
        });
        assert!(found, "{reason}:\n{}", log.join("\n"));
    }
}
