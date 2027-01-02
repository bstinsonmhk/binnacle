//! DNS over HTTPS from a proxy that speaks HTTP/2 to us (decision 85), on the same port
//! as HTTP/1.1. What does not depend on the version of HTTP is in `doh`.
//!
//! Well-behaved proxies are played by the `h2` crate. The others write frames by hand.

use std::{
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, TcpStream},
    thread,
    time::{Duration, Instant},
};

use data_encoding::BASE64URL_NOPAD;
use h2::client::{ResponseFuture, SendRequest};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RecordType,
};
use http::{Request, header::CONTENT_TYPE};
use tokio::runtime::Runtime;

use crate::{
    common::{self, Server, parse_response},
    doh::{
        CLIENT, MESSAGE_TIME, OTHER, PROXY, QUERIES_PER_CLIENT, STRANGER, assert_healthy, dial, on,
        one_overloaded, post, proxied, queries, read_reply,
    },
    doors::House,
    fake::{Denial, ip, net},
    filtering::{PROMPT, eventually},
    interface::read_metric,
};

const A: RecordType = RecordType::A;

/// The limit in `docs/reference.md`.
const STREAMS: u32 = 100;

/// How every connection in HTTP/2 begins.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// Types of frames, a flag and an error (RFC 9113 sections 6 and 7).
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const GOAWAY: u8 = 7;
const ACK: u8 = 1;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const REFUSED_STREAM: u32 = 7;
const CANCEL: u32 = 8;
const ENHANCE_YOUR_CALM: u32 = 11;
/// A setting (section 6.5.2).
const MAX_CONCURRENT_STREAMS: u16 = 3;

/// A proxy with one connection.
struct Proxy {
    runtime: Runtime,
    connection: SendRequest<bytes::Bytes>,
}

/// A response: the status and the body.
type Answer = (u16, Vec<u8>);

impl Proxy {
    fn new(server: &Server) -> Self {
        let runtime = Runtime::new().unwrap();
        let stream = dial(server, PROXY);
        stream.set_nonblocking(true).unwrap();
        let connection = runtime.block_on(async {
            let stream = tokio::net::TcpStream::from_std(stream).unwrap();
            let (sender, connection) = h2::client::handshake(stream).await.unwrap();
            tokio::spawn(connection);
            sender
        });
        Self {
            runtime,
            connection,
        }
    }

    /// Sends a POST request. Without `message`, the body never comes.
    fn post(&mut self, client: &str, message: Option<&[u8]>) -> Waiting {
        let request = Request::post("http://dns.test/dns-query")
            .header("x-forwarded-for", client)
            .header(CONTENT_TYPE, "application/dns-message")
            .body(())
            .unwrap();
        self.runtime.block_on(async {
            let mut ready = self.connection.clone().ready().await.unwrap();
            let (response, mut body) = ready.send_request(request, false).unwrap();
            if let Some(message) = message {
                let message = bytes::Bytes::copy_from_slice(message);
                body.send_data(message, true).unwrap();
            }
            (response, body)
        })
    }

    fn get(&mut self, client: &str, message: &[u8]) -> Waiting {
        let message = BASE64URL_NOPAD.encode(message);
        let request = Request::get(format!("http://dns.test/dns-query?dns={message}"))
            .header("x-forwarded-for", client)
            .body(())
            .unwrap();
        self.runtime.block_on(async {
            let mut ready = self.connection.clone().ready().await.unwrap();
            ready.send_request(request, true).unwrap()
        })
    }

    fn wait(&self, (response, _body): Waiting) -> Result<Answer, h2::Error> {
        let response = async {
            let response = response.await?;
            let status = response.status().as_u16();
            let mut body = response.into_body();
            let mut content = Vec::new();
            while let Some(part) = body.data().await {
                let part = part?;
                content.extend_from_slice(&part);
                body.flow_control().release_capacity(part.len())?;
            }
            Ok((status, content))
        };
        self.runtime
            .block_on(async { tokio::time::timeout(MESSAGE_TIME * 2, response).await })
            .expect("no response")
    }

    #[track_caller]
    fn ask(&mut self, client: &str, request: &Message) -> Message {
        let waiting = self.post(client, Some(&request.to_vec().unwrap()));
        dns(request, &self.wait(waiting).unwrap())
    }
}

/// A request that has no response yet, and where its body goes.
type Waiting = (ResponseFuture, h2::SendStream<bytes::Bytes>);

#[track_caller]
fn dns(request: &Message, (status, body): &Answer) -> Message {
    assert_eq!(*status, 200);
    parse_response(request, body)
}

fn question(name: &str) -> Vec<u8> {
    common::question(name, A).to_vec().unwrap()
}

/// Also for both versions in turn on the same port.
#[test]
fn p10_answers_and_records_are_those_of_port_53() {
    let Some(house) = House::start(on) else {
        return;
    };
    let server = &house.lab.server;
    let mut proxy = Proxy::new(server);
    let mut post_next = false;
    house.check(CLIENT, "doh", |request| {
        post_next = !post_next;
        if post_next {
            return proxy.ask(CLIENT, request);
        }
        let waiting = proxy.get(CLIENT, &request.to_vec().unwrap());
        dns(request, &proxy.wait(waiting).unwrap())
    });
    assert_healthy(server);
}

/// Everybody's queries share one connection, and each counts for its own client.
#[test]
fn p11_clients_share_a_connection_and_not_their_limits() {
    let Some(lab) = proxied(|_| {}) else { return };
    let server = &lab.server;
    let mut proxy = Proxy::new(server);
    let known = common::question("www.plain.test.", A);
    assert_eq!(proxy.ask(OTHER, &known).answers.len(), 1);
    let refused = proxy.ask(STRANGER, &known);
    assert_eq!(refused.metadata.response_code, ResponseCode::Refused);

    // One more than allowed. Which of them is too many depends on the server.
    let held: Vec<_> = (0..=QUERIES_PER_CLIENT)
        .map(|_| proxy.post(CLIENT, None))
        .collect();
    eventually("the limit", || one_overloaded(server));
    // On the same connection, past all of those.
    let started = Instant::now();
    assert_eq!(proxy.ask(OTHER, &known).answers.len(), 1);
    assert!(started.elapsed() < PROMPT, "{:?}", started.elapsed());
    let message = bytes::Bytes::from(known.to_vec().unwrap());
    let mut refused = 0;
    for (response, mut body) in held {
        // Fails for the one that is closed already.
        let _ = body.send_data(message.clone(), true);
        match proxy.wait((response, body)).unwrap() {
            (429, _) => refused += 1,
            answer => drop(dns(&known, &answer)),
        }
    }
    assert_eq!(refused, 1);
    assert_eq!(proxy.ask(CLIENT, &known).answers.len(), 1);
}

/// Somebody who opens as many streams as possible and never sends a message gets rid of
/// none of the other connections, and loses each stream after the usual time.
#[test]
fn p12_streams_that_never_send() {
    let Some(lab) = proxied(|_| {}) else { return };
    let server = &lab.server;
    let mut proxy = Proxy::new(server);
    // So that the limit for one client is not what ends them.
    let clients = [CLIENT, OTHER];
    let started = Instant::now();
    let open: Vec<_> = (0..STREAMS as usize)
        .map(|index| proxy.post(clients[index % 2], None))
        .collect();
    assert_healthy(server);
    for waiting in open {
        let (status, _) = proxy.wait(waiting).unwrap();
        assert_eq!(status, 408);
    }
    let took = started.elapsed();
    let expected = MESSAGE_TIME..MESSAGE_TIME + Duration::from_secs(4);
    assert!(expected.contains(&took), "{took:?}");
    // The places are free again, also on this connection.
    let known = common::question("www.plain.test.", A);
    assert_eq!(proxy.ask(CLIENT, &known).answers.len(), 1);
}

fn frame(kind: u8, flags: u8, stream: u32, content: &[u8]) -> Vec<u8> {
    let length = u32::try_from(content.len()).unwrap().to_be_bytes();
    let mut bytes = length[1..].to_vec();
    bytes.extend([kind, flags]);
    bytes.extend(stream.to_be_bytes());
    bytes.extend(content);
    bytes
}

/// The headers of a request, each spelled out (RFC 7541 section 6.2.2).
fn headers(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (name, value) in fields {
        bytes.push(0);
        for text in [name, value] {
            // Longer ones take more than one byte.
            assert!(text.len() < 127);
            bytes.push(u8::try_from(text.len()).unwrap());
            bytes.extend(text.as_bytes());
        }
    }
    bytes
}

/// A whole GET request for a name.
fn get(stream: u32, client: &str, name: &str) -> Vec<u8> {
    let path = format!("/dns-query?dns={}", BASE64URL_NOPAD.encode(&question(name)));
    let fields = headers(&[
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "dns.test"),
        (":path", &path),
        ("x-forwarded-for", client),
    ]);
    frame(HEADERS, END_HEADERS | END_STREAM, stream, &fields)
}

/// The first part of a POST request.
fn unfinished(stream: u32, client: &str) -> Vec<u8> {
    let fields = headers(&[
        (":method", "POST"),
        (":scheme", "http"),
        (":authority", "dns.test"),
        (":path", "/dns-query"),
        ("content-type", "application/dns-message"),
        ("x-forwarded-for", client),
    ]);
    frame(HEADERS, END_HEADERS, stream, &fields)
}

fn reset(stream: u32) -> Vec<u8> {
    frame(RST_STREAM, 0, stream, &CANCEL.to_be_bytes())
}

/// Opens a connection and says hello. Comes back with the server's settings.
fn hello(server: &Server) -> (TcpStream, Vec<u8>) {
    let mut stream = dial(server, PROXY);
    stream.write_all(PREFACE).unwrap();
    stream.write_all(&frame(SETTINGS, 0, 0, &[])).unwrap();
    let settings = next(&mut stream, SETTINGS).unwrap();
    stream.write_all(&frame(SETTINGS, ACK, 0, &[])).unwrap();
    (stream, settings.content)
}

struct Frame {
    stream: u32,
    content: Vec<u8>,
}

/// Skips to the next frame of this kind. `None` if the connection ends before that.
fn next(stream: &mut TcpStream, wanted: u8) -> Option<Frame> {
    loop {
        let mut head = [0; 9];
        match stream.read_exact(&mut head) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => panic!("no frame {wanted}"),
            Err(_) => return None,
        }
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        let mut content = vec![0; length as usize];
        stream.read_exact(&mut content).ok()?;
        if head[3] == wanted {
            let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
            return Some(Frame { stream, content });
        }
    }
}

fn number(content: &[u8]) -> u32 {
    u32::from_be_bytes(content.try_into().unwrap())
}

/// The limit is announced, and holds for those who do not care.
#[test]
fn p13_streams_over_the_limit_are_refused() {
    let Some(lab) = proxied(|_| {}) else { return };
    let (mut stream, settings) = hello(&lab.server);
    let limit = settings
        .chunks(6)
        .find(|setting| setting[..2] == MAX_CONCURRENT_STREAMS.to_be_bytes())
        .map(|setting| number(&setting[2..]));
    assert_eq!(limit, Some(STREAMS));
    let clients = [CLIENT, OTHER];
    for index in 0..=STREAMS {
        let client = clients[index as usize % 2];
        stream
            .write_all(&unfinished(2 * index + 1, client))
            .unwrap();
    }
    let refused = next(&mut stream, RST_STREAM).unwrap();
    assert_eq!(refused.stream, 2 * STREAMS + 1);
    assert_eq!(number(&refused.content), REFUSED_STREAM);
    assert_healthy(&lab.server);
}

/// "Rapid reset" (CVE-2023-44487): requests that are taken back at once, so that they
/// never count as open. The connection ends.
#[test]
fn p14_a_flood_of_resets_ends_the_connection() {
    let Some(lab) = proxied(|_| {}) else { return };
    let server = &lab.server;
    for make in [
        |stream| get(stream, CLIENT, "www.plain.test."),
        |stream| unfinished(stream, CLIENT),
    ] {
        let (mut stream, _) = hello(server);
        let flood: Vec<u8> = (0..50_000)
            .flat_map(|index| [make(2 * index + 1), reset(2 * index + 1)].concat())
            .collect();
        let mut writer = stream.try_clone().unwrap();
        let writing = thread::spawn(move || writer.write_all(&flood).is_err());
        assert_healthy(server);
        // The reason can get lost, because the server closes with our data unread.
        if let Some(farewell) = next(&mut stream, GOAWAY) {
            assert_eq!(number(&farewell.content[4..8]), ENHANCE_YOUR_CALM);
        }
        assert!(writing.join().unwrap(), "all of it was accepted");
        assert_healthy(server);
    }
}

/// The same, slow enough to look innocent. Each request is at work when it is taken
/// back, and goes on counting until that work is done.
#[test]
fn p15_resets_do_not_get_around_the_limit_for_a_client() {
    let Some(lab) = proxied(|plan| {
        plan.zone(
            "slow.test.",
            &[ip(20)],
            Denial::Unsigned,
            "www A 192.0.2.20",
        );
    }) else {
        return;
    };
    let server = &lab.server;
    lab.net
        .behave(ip(20), net::slow(Duration::from_millis(500)));
    let (mut stream, _) = hello(server);
    let overloaded = || {
        let reason = r#"reason="overloaded""#;
        read_metric(server, "binnacle_requests_rejected_total", reason).unwrap()
    };
    let started = Instant::now();
    let mut index = 0;
    while overloaded() < 1.0 {
        assert!(started.elapsed() < MESSAGE_TIME, "no limit after {index}");
        for _ in 0..50 {
            let name = format!("n{index}.slow.test.");
            stream
                .write_all(&get(2 * index + 1, CLIENT, &name))
                .unwrap();
            thread::sleep(Duration::from_millis(1));
            stream.write_all(&reset(2 * index + 1)).unwrap();
            index += 1;
        }
    }
    assert_healthy(server);
}

#[test]
fn p16_sigterm() {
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
    let _idle = hello(&lab.server);
    let mut proxy = Proxy::new(&lab.server);
    let never = proxy.post(OTHER, None);
    let request = common::question("www.slow.test.", A);
    let waiting = proxy.post(CLIENT, Some(&request.to_vec().unwrap()));
    eventually("the question", || {
        let asked = !lab.net.seen_by(ip(20)).is_empty();
        asked
            .then_some(())
            .ok_or_else(|| "not asked yet".to_owned())
    });
    let started = Instant::now();
    assert!(lab.server.stop().success());
    assert!(started.elapsed() < Duration::from_secs(4));
    let reply = dns(&request, &proxy.wait(waiting).unwrap());
    assert_eq!(reply.answers.len(), 1, "{reply}");
    assert_eq!(proxy.wait(never).unwrap().0, 503);
    let log = lab.server.log().join("\n");
    assert!(!log.contains("took too long"), "{log}");
}

/// What begins like HTTP/2 and is not, and who may not speak it.
#[test]
fn p17_only_proxies_and_only_this_port() {
    let Some(lab) = proxied(|_| {}) else { return };
    let server = &lab.server;
    let before = queries(server);
    // Not a proxy. It does not even get the settings.
    let mut outsider = dial(server, Ipv4Addr::new(127, 0, 0, 9));
    let _ = outsider.write_all(PREFACE);
    assert!(next(&mut outsider, SETTINGS).is_none());
    // Gibberish after the greeting, and an impossible length.
    for garbage in [
        &[0xff; 64][..],
        &frame(HEADERS, END_HEADERS, 1, &[0xff; 30]),
    ] {
        let (mut stream, _) = hello(server);
        stream.write_all(garbage).unwrap();
        // Ends, and does not hang.
        while next(&mut stream, GOAWAY).is_some() {}
    }
    // Half a greeting, and then the other version after all.
    let mut stream = dial(server, PROXY);
    let request = post(&[CLIENT], &question("www.plain.test."));
    let (start, rest) = request.split_at(1);
    stream.write_all(start).unwrap();
    thread::sleep(Duration::from_millis(50));
    stream.write_all(rest).unwrap();
    assert_eq!(read_reply(&mut stream).unwrap().status, 200);
    assert!((queries(server) - before - 1.0).abs() < f64::EPSILON);

    // The port for metrics stays with HTTP/1.1.
    let mut metrics = TcpStream::connect(server.http).unwrap();
    metrics.write_all(PREFACE).unwrap();
    metrics.write_all(&frame(SETTINGS, 0, 0, &[])).unwrap();
    let mut answer = Vec::new();
    let _ = metrics.read_to_end(&mut answer);
    assert!(
        answer.is_empty() || answer.starts_with(b"HTTP/1.1 4"),
        "{answer:?}"
    );
    assert_healthy(server);
}
