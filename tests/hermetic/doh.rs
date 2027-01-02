//! DNS over HTTPS behind a proxy (issue 90): who may connect, whose word about the
//! client counts, and the same answers and log as on port 53.
//!
//! The tests write HTTP by hand, because the bytes matter.

use std::{
    collections::HashMap,
    fmt::Write as _,
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    thread::sleep,
    time::{Duration, Instant},
};

use data_encoding::{BASE64URL, BASE64URL_NOPAD};
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::RecordType,
};
use socket2::{Domain, Socket, Type};

use crate::{
    common::{self, Server, parse_response},
    doors::House,
    fake::{Denial, Lab, ip, lab_with, net},
    filtering::{PROMPT, eventually},
    interface::{Settings, read_metric},
};

const A: RecordType = RecordType::A;
const TXT: RecordType = RecordType::TXT;

/// The only trusted proxy.
const PROXY: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// On the list of clients, and not a proxy.
const OUTSIDER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 9);

/// Clients behind the proxy. The last is not on the list of clients.
const CLIENT: &str = "192.168.1.50";
const OTHER: &str = "192.168.1.51";
const STRANGER: &str = "8.8.8.8";

/// The limits in `docs/reference.md`.
const MESSAGE_TIME: Duration = Duration::from_secs(10);
const QUERIES_PER_CLIENT: usize = 64;

const REJECTED: &str = "binnacle_tcp_connections_rejected_total";

fn on(settings: Settings) -> Settings {
    settings
        .env("BINNACLE_DOH_LISTEN", "127.0.0.1:0")
        .env("BINNACLE_DOH_TRUSTED_PROXIES", &PROXY.to_string())
}

/// The standard world, with DNS over HTTPS turned on.
#[track_caller]
fn proxied(build: impl FnOnce(&mut net::Plan)) -> Option<Lab> {
    if common::not_for_unbound("this is about our listener") {
        return None;
    }
    lab_with(on(Settings::new()).launch(), build)
}

fn dial(server: &Server, from: Ipv4Addr) -> TcpStream {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    socket.bind(&SocketAddr::from((from, 0)).into()).unwrap();
    let to = server.doh.expect("DNS over HTTPS is off");
    socket.connect(&to.into()).unwrap();
    let stream = TcpStream::from(socket);
    stream.set_read_timeout(Some(MESSAGE_TIME * 2)).unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

/// A POST request with the lines that say who the client is.
fn post(forwarded: &[&str], message: &[u8]) -> Vec<u8> {
    let mut head = "POST /dns-query HTTP/1.1\r\nHost: dns.test\r\n".to_owned();
    for line in forwarded {
        write!(head, "X-Forwarded-For: {line}\r\n").unwrap();
    }
    let length = message.len();
    write!(
        head,
        "Content-Type: application/dns-message\r\nContent-Length: {length}\r\n\r\n"
    )
    .unwrap();
    [head.as_bytes(), message].concat()
}

fn get(client: &str, target: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: dns.test\r\nX-Forwarded-For: {client}\r\n\r\n")
        .into_bytes()
}

/// What came back: the status, the headers in lower case, and the body.
#[derive(Debug)]
struct Reply {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_reply(stream: &mut TcpStream) -> std::io::Result<Reply> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap().to_lowercase();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    let headers: HashMap<_, _> = head
        .lines()
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    let length = headers.get("content-length");
    let mut body = vec![0; length.map_or(0, |length| length.parse().unwrap())];
    stream.read_exact(&mut body)?;
    Ok(Reply {
        status,
        headers,
        body,
    })
}

/// Sends a request on a connection of its own, as the proxy.
fn send(server: &Server, request: &[u8]) -> Reply {
    let mut stream = dial(server, PROXY);
    // The server may answer before it has read everything.
    let _ = stream.write_all(request);
    read_reply(&mut stream).expect("no response")
}

/// The DNS message in a response that has one.
#[track_caller]
fn dns(request: &Message, reply: &Reply) -> Message {
    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(reply.headers["content-type"], "application/dns-message");
    assert_eq!(reply.headers["cache-control"], "no-store");
    parse_response(request, &reply.body)
}

fn ask(server: &Server, client: &str, request: &Message) -> Message {
    let bytes = post(&[client], &request.to_vec().unwrap());
    dns(request, &send(server, &bytes))
}

#[track_caller]
fn assert_healthy(server: &Server) {
    let started = Instant::now();
    let request = common::question("www.plain.test.", A);
    assert_eq!(ask(server, OTHER, &request).answers.len(), 1);
    assert!(started.elapsed() < PROMPT, "{:?}", started.elapsed());
    let log = server.log().join("\n");
    assert!(!log.contains("panicked"), "{log}");
}

/// Everything that was looked up so far, by the metrics.
fn queries(server: &Server) -> f64 {
    read_metric(server, "binnacle_queries_total", "").unwrap_or_default()
}

/// The condition of the issue: the answers are those of port 53, and the log and the
/// events have the address that the proxy names and not the proxy's own.
#[test]
fn p01_answers_and_records_are_those_of_port_53() {
    let Some(house) = House::start(on) else {
        return;
    };
    let server = &house.lab.server;
    house.check(CLIENT, |request| ask(server, CLIENT, request));
}

/// The same for GET.
#[test]
fn p01_get_is_as_good_as_post() {
    let Some(house) = House::start(on) else {
        return;
    };
    let server = &house.lab.server;
    house.check(OTHER, |request| {
        let message = BASE64URL_NOPAD.encode(&request.to_vec().unwrap());
        let target = format!("/dns-query?dns={message}");
        dns(request, &send(server, &get(OTHER, &target)))
    });
}

/// The condition of the issue: an address that is not a proxy's gets nothing, whatever
/// it says about itself.
#[test]
fn p02_only_the_proxy_may_connect() {
    let Some(lab) = proxied(|_| {}) else { return };
    let message = common::question("www.plain.test.", A).to_vec().unwrap();
    for forwarded in [&[][..], &[CLIENT], &["127.0.0.1"]] {
        let mut stream = dial(&lab.server, OUTSIDER);
        let _ = stream.write_all(&post(forwarded, &message));
        let mut received = Vec::new();
        match stream.read_to_end(&mut received) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::ConnectionReset => {}
            Err(error) => panic!("not closed: {error}"),
        }
        assert_eq!(received, b"", "{forwarded:?}");
    }
    let refused = read_metric(&lab.server, REJECTED, r#"reason="client_not_allowed""#);
    assert_eq!(refused, Some(3.0));
    assert!((queries(&lab.server) - 0.0).abs() < f64::EPSILON);
    assert_eq!(lab.net.count("www.plain.test.", A), 0);
    assert_healthy(&lab.server);
}

/// A client can send the header too, and the proxy adds the true address at the end.
#[test]
fn p03_clients_cannot_choose_their_address() {
    let Some(lab) = proxied(|_| {}) else { return };
    let request = common::question("www.plain.test.", A);
    let message = request.to_vec().unwrap();
    for (forwarded, code) in [
        (&[CLIENT][..], ResponseCode::NoError),
        (&["8.8.8.8, 192.168.1.50"], ResponseCode::NoError),
        (&["::ffff:192.168.1.50"], ResponseCode::NoError),
        (&[STRANGER], ResponseCode::Refused),
        (&["192.168.1.50, 8.8.8.8"], ResponseCode::Refused),
        (&["192.168.1.50", "8.8.8.8"], ResponseCode::Refused),
        (&["127.0.0.1,8.8.8.8"], ResponseCode::Refused),
    ] {
        let reply = dns(&request, &send(&lab.server, &post(forwarded, &message)));
        assert_eq!(reply.metadata.response_code, code, "{forwarded:?}");
    }
    // Nobody is taken for the proxy, which would be allowed.
    let before = queries(&lab.server);
    for forwarded in [
        &[][..],
        &[""],
        &["unknown"],
        &["192.168.1.50, unknown"],
        &["192.168.1.50:4000"],
        &["192.168.1.50", ""],
    ] {
        let reply = send(&lab.server, &post(forwarded, &message));
        assert_eq!(reply.status, 400, "{forwarded:?}: {reply:?}");
    }
    assert!((queries(&lab.server) - before).abs() < f64::EPSILON);
}

#[test]
fn p04_requests_that_make_no_sense() {
    let Some(lab) = proxied(|_| {}) else { return };
    let server = &lab.server;
    let request = common::question("www.plain.test.", A);
    let message = request.to_vec().unwrap();
    let good = post(&[CLIENT], &message);
    let altered = |from: &str, to: &str| {
        let at = good
            .windows(from.len())
            .position(|it| it == from.as_bytes());
        let (before, after) = good.split_at(at.unwrap());
        [before, to.as_bytes(), &after[from.len()..]].concat()
    };
    let mut response = request.clone();
    response.metadata.message_type = MessageType::Response;
    let response = response.to_vec().unwrap();
    // The length is right this time, and too large for DNS.
    let long = post(&[CLIENT], &[0; 65_536]);
    let chunked = {
        let mut bytes = altered("Content-Length: ", "Transfer-Encoding: chunked\r\nX-Was: ");
        bytes.truncate(bytes.len() - message.len());
        bytes.extend(b"12000\r\n");
        bytes.extend([0; 0x12000]);
        bytes.extend(b"\r\n0\r\n\r\n");
        bytes
    };
    let encoded = BASE64URL_NOPAD.encode(&message);
    let padded = BASE64URL.encode(&[&*message, &[0]].concat());
    let padded = if padded.ends_with('=') {
        padded
    } else {
        format!("{encoded}=")
    };
    for (what, bytes, status) in [
        ("another path", altered("/dns-query", "/"), 404),
        ("the path of the metrics", get(CLIENT, "/metrics"), 404),
        ("another method", altered("POST", "PUT"), 405),
        ("another type", altered("dns-message", "json"), 415),
        ("no type", altered("Content-Type", "X-Type"), 415),
        ("a long body", long, 413),
        ("a long body in chunks", chunked, 413),
        ("no message", post(&[CLIENT], b""), 400),
        ("half a header", post(&[CLIENT], &message[..11]), 400),
        ("a response", post(&[CLIENT], &response), 400),
        ("no parameter", get(CLIENT, "/dns-query"), 400),
        ("an empty one", get(CLIENT, "/dns-query?dns="), 400),
        ("another one", get(CLIENT, "/dns-query?name=a.test"), 400),
        (
            "padding",
            get(CLIENT, &format!("/dns-query?dns={padded}")),
            400,
        ),
        ("no base64url", get(CLIENT, "/dns-query?dns=AA+/"), 400),
        ("no HTTP", message.clone(), 400),
    ] {
        let started = Instant::now();
        let reply = send(server, &bytes);
        assert_eq!(reply.status, status, "{what}: {reply:?}");
        assert!(started.elapsed() < PROMPT, "{what}");
    }
    // With other parameters around it, it is found.
    let target = format!("/dns-query?a=b&dns={encoded}&c");
    assert_eq!(
        dns(&request, &send(server, &get(CLIENT, &target)))
            .answers
            .len(),
        1
    );
    // A header that can be read deserves an answer in DNS.
    let broken = send(server, &post(&[CLIENT], &message[..message.len() - 3]));
    assert_eq!(broken.status, 200, "{broken:?}");
    let broken = Message::from_vec(&broken.body).unwrap();
    assert_eq!(broken.metadata.response_code, ResponseCode::FormErr);
    // The metrics are still where they were, and nothing else is there.
    assert!(server.http_get("/dns-query").starts_with("HTTP/1.1 404"));
    assert_healthy(server);
}

/// Somebody who sends a message bit by bit is not waited for, and delays nobody.
#[test]
fn p05_slow_messages_end() {
    let Some(lab) = proxied(|_| {}) else { return };
    let message = common::question("www.plain.test.", A).to_vec().unwrap();
    let request = post(&[CLIENT], &message);
    let (start, rest) = request.split_at(request.len() - 20);
    let started = Instant::now();
    let mut slow = dial(&lab.server, PROXY);
    slow.write_all(start).unwrap();
    let mut drip = slow.try_clone().unwrap();
    let rest = rest.to_vec();
    let dripping = std::thread::spawn(move || {
        for byte in rest {
            if drip.write_all(&[byte]).is_err() {
                break;
            }
            sleep(Duration::from_secs(1));
        }
    });
    assert_healthy(&lab.server);
    let reply = read_reply(&mut slow).unwrap();
    assert_eq!(reply.status, 408, "{reply:?}");
    let took = started.elapsed();
    let expected = MESSAGE_TIME..MESSAGE_TIME + Duration::from_secs(4);
    assert!(expected.contains(&took), "{took:?}");
    drop(slow);
    dripping.join().unwrap();
}

/// The limits are for the client and not for the proxy, which speaks for everybody.
#[test]
fn p06_one_client_cannot_take_every_place() {
    let Some(lab) = proxied(|plan| {
        plan.zone(
            "dead.test.",
            &[ip(20)],
            Denial::Unsigned,
            "www A 192.0.2.20",
        );
    }) else {
        return;
    };
    let server = &lab.server;
    ask(server, OTHER, &common::question("www.plain.test.", A));
    lab.net.behave(ip(20), net::silent());
    let question = |index: usize| {
        let name = format!("n{index}.dead.test.");
        common::question(&name, A).to_vec().unwrap()
    };
    let mut held: Vec<_> = (0..QUERIES_PER_CLIENT)
        .map(|index| {
            let mut stream = dial(server, PROXY);
            stream
                .write_all(&post(&[CLIENT], &question(index)))
                .unwrap();
            stream
        })
        .collect();
    // All have to be there before the next one counts as too many.
    let overloaded = || {
        let reason = r#"reason="overloaded""#;
        read_metric(server, "binnacle_requests_rejected_total", reason).unwrap()
    };
    assert!(
        overloaded() < 1.0,
        "fewer are allowed than the reference says"
    );
    eventually("the limit", || {
        let reply = send(
            server,
            &post(
                &[CLIENT],
                &common::question("localhost.", A).to_vec().unwrap(),
            ),
        );
        let status = reply.status;
        (status == 429).then_some(()).ok_or(format!("{status}"))
    });
    assert!(overloaded() >= 1.0);
    assert_healthy(server);
    // Each of those that were let in gets an answer, and then there is room again.
    for stream in &mut held {
        assert_eq!(read_reply(stream).unwrap().status, 200);
    }
    ask(server, CLIENT, &common::question("www.plain.test.", A));
}

/// Hanging up does not hide a query.
#[test]
fn p07_a_client_that_hangs_up_is_in_the_log() {
    let Some(house) = House::start(on) else {
        return;
    };
    let lab = &house.lab;
    lab.net
        .behave(crate::fake::NSEC, net::slow(Duration::from_millis(300)));
    let message = common::question("www.nsec.test.", A).to_vec().unwrap();
    let mut stream = dial(&lab.server, PROXY);
    stream.write_all(&post(&[CLIENT], &message)).unwrap();
    eventually("the question", || {
        let asked = !lab.net.seen_by(crate::fake::NSEC).is_empty();
        asked
            .then_some(())
            .ok_or_else(|| "not asked yet".to_owned())
    });
    drop(stream);
    eventually("the row", || {
        let log = house.log()?;
        let found = log.iter().any(|row| row.client == CLIENT);
        found.then_some(()).ok_or(format!("{log:#?}"))
    });
}

#[test]
fn p08_many_queries_on_one_connection() {
    let Some(lab) = proxied(|plan| {
        let text = (0..200).fold(String::new(), |mut text, n| {
            writeln!(text, "big TXT \"{n:03}{}\"", "x".repeat(200)).unwrap();
            text
        });
        plan.zone("big.test.", &[ip(20)], Denial::Unsigned, &text);
    }) else {
        return;
    };
    let mut stream = dial(&lab.server, PROXY);
    let requests: Vec<_> = (0..100)
        .map(|index| {
            let name = ["www.plain.test.", "www.nsec.test."][index % 2];
            common::question(name, A)
        })
        .collect();
    // Clients take turns on the connections of a proxy, and the list applies to each
    // request.
    let clients = [CLIENT, STRANGER, OTHER];
    for (index, request) in requests.iter().enumerate() {
        let client = clients[index % clients.len()];
        let bytes = post(&[client], &request.to_vec().unwrap());
        stream.write_all(&bytes).unwrap();
    }
    for (index, request) in requests.iter().enumerate() {
        let reply = dns(request, &read_reply(&mut stream).unwrap());
        let refused = reply.metadata.response_code == ResponseCode::Refused;
        assert_eq!(
            refused,
            clients[index % clients.len()] == STRANGER,
            "{index}"
        );
    }

    let big = ask(&lab.server, CLIENT, &common::question("big.big.test.", TXT));
    assert!(!big.metadata.truncation);
    assert_eq!(big.answers.len(), 200);
}

/// Queries in progress are finished, and nobody else delays the end.
#[test]
fn p09_sigterm() {
    let Some(mut lab) = proxied(|plan| {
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
    let _silent = dial(&lab.server, PROXY);
    let mut partial = dial(&lab.server, PROXY);
    partial
        .write_all(&post(&[CLIENT], &[0; 40])[..150])
        .unwrap();
    let mut idle = dial(&lab.server, PROXY);
    let known = common::question("www.plain.test.", A);
    idle.write_all(&post(&[CLIENT], &known.to_vec().unwrap()))
        .unwrap();
    dns(&known, &read_reply(&mut idle).unwrap());

    let request = common::question("www.slow.test.", A);
    let mut busy = dial(&lab.server, PROXY);
    busy.write_all(&post(&[CLIENT], &request.to_vec().unwrap()))
        .unwrap();
    eventually("the question", || {
        let asked = !lab.net.seen_by(ip(20)).is_empty();
        asked
            .then_some(())
            .ok_or_else(|| "not asked yet".to_owned())
    });
    let started = Instant::now();
    assert!(lab.server.stop().success());
    let took = started.elapsed();
    assert!(took < Duration::from_secs(4), "{took:?}");
    let reply = dns(&request, &read_reply(&mut busy).unwrap());
    assert_eq!(reply.answers.len(), 1, "{reply}");
    let log = lab.server.log().join("\n");
    assert!(!log.contains("took too long"), "{log}");
}
