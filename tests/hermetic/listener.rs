//! What clients can send, and what the wire looks like. Written against sockets
//! rather than a DNS library where the bytes matter.

use std::{
    fmt::Write as _,
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener},
    thread::sleep,
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Edns, Message, Query, ResponseCode},
    rr::{
        DNSClass, RecordType,
        rdata::opt::{EdnsCode, EdnsOption},
    },
};

use crate::{
    ask::Want,
    common::{self, Server, parse_response, read_framed, write_framed},
    fake::{Denial, Lab, ip, lab, name, net},
};

const A: RecordType = RecordType::A;
const TXT: RecordType = RecordType::TXT;
const PLAIN_WWW: Want = Want::Insecure(&["192.0.2.6"]);

/// Our UDP response limit.
const MAX_UDP: usize = 1232;

/// The server still answers, promptly, and has not panicked.
#[track_caller]
fn assert_healthy(lab: &Lab) {
    // The kernel may drop a datagram after a flood, so try again as clients do.
    let request = common::question("www.plain.test.", A).to_vec().unwrap();
    let reply = (0..3).find_map(|_| lab.server.exchange(&request, Duration::from_secs(1)));
    let reply = Message::from_vec(&reply.expect("no answer in three attempts")).unwrap();
    assert_eq!(reply.answers.len(), 1, "{reply}");
    let log = lab.server.log().join("\n");
    assert!(!log.contains("panicked"), "{log}");
}

#[test]
fn l01_udp_and_tcp_agree() {
    let Some(lab) = lab(|_| {}) else { return };
    for question in ["www.nsec.test.", "missing.nsec.test.", "alias.plain.test."] {
        let udp = lab.server.query(question, A);
        let tcp = lab.server.query_tcp(question, A);
        assert_ne!(udp.metadata.response_code, ResponseCode::ServFail, "{udp}");
        assert_eq!(udp.metadata.response_code, tcp.metadata.response_code);
        let data = |m: &Message| m.answers.iter().map(|r| r.data.clone()).collect::<Vec<_>>();
        assert_eq!(data(&udp), data(&tcp));
    }
}

#[test]
fn l02_several_queries_on_one_connection() {
    let Some(lab) = lab(|_| {}) else { return };
    let mut stream = lab.server.connect();
    let requests: Vec<_> = ["www.plain.test.", "www.nsec.test.", "www.remote.lab."]
        .map(|question| common::question(question, A))
        .into();

    for request in &requests {
        write_framed(&mut stream, &request.to_vec().unwrap());
        let response = parse_response(request, &read_framed(&mut stream).unwrap());
        assert_eq!(response.answers.len(), 1, "{response}");
    }

    // All at once. Answers may come in any order.
    for request in &requests {
        write_framed(&mut stream, &request.to_vec().unwrap());
    }
    for _ in &requests {
        let bytes = read_framed(&mut stream).unwrap();
        let id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let request = requests.iter().find(|r| r.metadata.id == id).unwrap();
        assert_eq!(parse_response(request, &bytes).answers.len(), 1);
    }

    // One byte at a time.
    let bytes = requests[0].to_vec().unwrap();
    let length = u16::try_from(bytes.len()).unwrap().to_be_bytes();
    for byte in length.iter().chain(&bytes) {
        stream.write_all(&[*byte]).unwrap();
        sleep(Duration::from_millis(1));
    }
    let response = parse_response(&requests[0], &read_framed(&mut stream).unwrap());
    assert_eq!(response.answers.len(), 1, "{response}");
}

#[test]
fn l03_broken_tcp_framing() {
    let Some(lab) = lab(|_| {}) else { return };
    let message = common::question("www.plain.test.", A).to_vec().unwrap();
    for bytes in [
        vec![0, 0],
        [&[0xFF, 0xFF], &*message].concat(),
        [&[0, 200], &*message].concat(),
        vec![0],
    ] {
        let mut stream = lab.server.connect();
        stream.write_all(&bytes).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        // Whatever comes back, it must end.
        let _ = stream.read_to_end(&mut Vec::new());
        assert_healthy(&lab);
    }
}

#[test]
fn l03_idle_connections_are_closed() {
    let Some(lab) = lab(|_| {}) else { return };
    if common::not_for_unbound("its timeout is 30 s") {
        return;
    }
    let mut stream = lab.server.connect();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let start = Instant::now();
    let read = stream.read(&mut [0; 1]);
    assert!(
        matches!(read, Ok(0)),
        "{read:?} after {:?}",
        start.elapsed()
    );
    assert!(
        start.elapsed() > Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn l04_large_answers_over_udp() {
    let Some(lab) = lab(|plan| {
        let text = (0..30).fold(String::new(), |mut text, n| {
            writeln!(text, "big TXT \"{n:02}{}\"", "x".repeat(130)).unwrap();
            text
        });
        plan.zone("big.test.", &[ip(20)], Denial::Unsigned, &text);
    }) else {
        return;
    };
    for advertised in [None, Some(512), Some(1232), Some(4096), Some(65_535)] {
        let mut request = common::question("big.big.test.", TXT);
        if let Some(size) = advertised {
            let mut edns = Edns::new();
            edns.set_max_payload(size);
            request.set_edns(edns);
        }
        let reply = lab
            .server
            .exchange(&request.to_vec().unwrap(), Duration::from_secs(8))
            .unwrap();
        let limit = usize::from(advertised.unwrap_or(512)).min(MAX_UDP);
        assert!(reply.len() <= limit, "{} for {advertised:?}", reply.len());
        let reply = parse_response(&request, &reply);
        assert!(reply.metadata.truncation, "{advertised:?}: {reply}");
        let whole = lab.server.send_tcp(&request);
        assert_eq!(whole.answers.len(), 30, "{advertised:?}");
    }
}

#[test]
fn l05_no_opt_unless_the_client_sent_one() {
    let Some(lab) = lab(|_| {}) else { return };
    for question in ["www.plain.test.", "missing.plain.test."] {
        assert!(lab.server.query(question, A).edns.is_none());
        assert!(lab.ask(question, A).message.edns.is_some());
    }
}

#[test]
fn l06_unknown_edns_version() {
    let Some(lab) = lab(|_| {}) else { return };
    let mut request = common::question("www.plain.test.", A);
    let mut edns = Edns::new();
    edns.set_version(1);
    request.set_edns(edns);
    let reply = lab.server.send_udp(&request);
    // Code 16 is BADVERS here, though the decoder calls it BADSIG.
    assert_eq!(u16::from(reply.metadata.response_code), 16, "{reply}");
    assert_eq!(reply.edns.unwrap().version(), 0);
}

#[test]
fn l07_odd_edns() {
    let Some(lab) = lab(|_| {}) else { return };
    let mut request = common::question("www.plain.test.", A);
    let mut edns = Edns::new();
    let unknown = EdnsOption::Unknown(65_001, vec![1, 2, 3]);
    edns.options_mut().insert(unknown);
    request.set_edns(edns);
    let reply = lab.server.send_udp(&request);
    assert_eq!(reply.answers.len(), 1, "{reply}");
    let options = reply.edns.unwrap();
    assert!(options.option(EdnsCode::Unknown(65_001)).is_none());

    if common::not_for_unbound("it ignores the second record") {
        return;
    }
    let mut bytes = common::question("www.plain.test.", A).to_vec().unwrap();
    bytes[11] = 2;
    bytes.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0].repeat(2));
    if let Some(reply) = lab.server.exchange(&bytes, Duration::from_secs(1)) {
        assert_eq!(reply[3] & 0x0F, 1, "two OPT records deserve FORMERR");
    }
}

#[test]
fn l10_other_opcodes_and_question_counts() {
    let Some(lab) = lab(|_| {}) else { return };
    let request = common::question("www.plain.test.", A);
    for (opcode, code) in [(4_u8, "NOTIFY"), (5, "UPDATE"), (2, "STATUS")] {
        let mut bytes = request.to_vec().unwrap();
        bytes[2] = opcode << 3;
        if let Some(reply) = lab.server.exchange(&bytes, Duration::from_secs(1)) {
            assert!(reply[2] & 0x80 != 0, "{code}");
            assert_ne!(reply[3] & 0x0F, 0, "{code} was accepted");
            let answers = u16::from_be_bytes([reply[6], reply[7]]);
            assert_eq!(answers, 0, "{code}");
        }
    }
    let mut none = request.clone();
    none.queries.clear();
    let mut two = request.clone();
    two.add_query(Query::query(name("www.nsec.test."), A));
    for bytes in [none.to_vec().unwrap(), two.to_vec().unwrap()] {
        if let Some(reply) = lab.server.exchange(&bytes, Duration::from_secs(1)) {
            assert_eq!(reply[3] & 0x0F, 1, "FORMERR for {bytes:?}");
        }
    }
    assert_healthy(&lab);
}

/// Security requirement M8 settles what each of these gets.
#[test]
fn l11_odd_classes_and_types() {
    if common::not_for_unbound("these policies are ours") {
        return;
    }
    let Some(lab) = lab(|_| {}) else { return };
    let mut chaos = common::question("version.bind.", TXT);
    chaos.queries[0].set_query_class(DNSClass::CH);
    let mut refused = vec![chaos];
    for kind in [RecordType::AXFR, RecordType::IXFR] {
        refused.push(common::question("plain.test.", kind));
    }
    let mut no_recursion = common::question("www.plain.test.", A);
    no_recursion.metadata.recursion_desired = false;
    refused.push(no_recursion);
    for request in refused {
        let reply = lab.server.send_udp(&request);
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::Refused,
            "{reply}"
        );
        assert!(reply.answers.is_empty(), "{reply}");
    }

    let before = lab.net.total();
    let any = lab.server.query("www.plain.test.", RecordType::ANY);
    assert_eq!(any.metadata.response_code, ResponseCode::NoError);
    let kinds: Vec<_> = any.answers.iter().map(|r| r.record_type()).collect();
    assert_eq!(kinds, [RecordType::HINFO], "RFC 8482: {any}");
    assert_eq!(lab.net.total(), before, "ANY must not be resolved");

    let unknown = RecordType::Unknown(65_280);
    lab.check("www.plain.test.", unknown, Want::NoData(false));
}

/// Pseudorandom bytes that are the same for the same seed (xorshift).
fn noise(seed: u64) -> impl Iterator<Item = u8> {
    let mut state = seed | 1;
    std::iter::repeat_with(move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.to_le_bytes()[3]
    })
}

fn malformed() -> Vec<Vec<u8>> {
    let valid = common::dnssec_question("www.plain.test.", A)
        .to_vec()
        .unwrap();
    let header = |questions: u16, extra: u16| {
        let mut bytes = vec![0x12, 0x34, 1, 0];
        for count in [questions, 0, 0, extra] {
            bytes.extend(count.to_be_bytes());
        }
        bytes
    };
    let question = |name: &[u8]| [&header(1, 0), name, &[0, 1, 0, 1]].concat();
    let mut corpus = vec![
        header(0, 0),
        header(65_535, 0),
        question(&[60, b'a']),
        question(&[0xC0, 12]),
        question(&[0xC0, 40]),
        question(&[0xC0, 14, 0xC0, 12]),
        question(&[&[64][..], &[b'a'; 64], &[0]].concat()),
        question(&[[&[63][..], &[b'a'; 63]].concat().repeat(5), vec![0]].concat()),
        [&header(1, 0), &[1, b'a', 0, 0][..]].concat(),
        // An OPT record that claims more data than there is, and one that has a name.
        [&question(&[0])[..], &[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 99]].concat(),
        [
            &question(&[0])[..],
            &[1, b'a', 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0],
        ]
        .concat(),
    ];
    corpus[9][11] = 1;
    corpus[10][11] = 1;
    corpus.extend((0..valid.len()).map(|length| valid[..length].to_vec()));
    for at in 0..valid.len() {
        for value in [0, 0xFF] {
            let mut bytes = valid.clone();
            bytes[at] = value;
            corpus.push(bytes);
        }
    }
    corpus
}

/// Sending faster than the server reads would only test the kernel's buffer.
fn pause_every(count: usize, sent: usize) {
    if sent.is_multiple_of(count) {
        sleep(Duration::from_millis(1));
    }
}

/// Also security requirement M11.
#[test]
fn l12_malformed_messages() {
    let Some(lab) = lab(|_| {}) else { return };
    let corpus = malformed();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(lab.server.dns).unwrap();
    for (index, bytes) in corpus.iter().enumerate() {
        socket.send(bytes).unwrap();
        pause_every(20, index);
    }
    assert_healthy(&lab);

    // Several connections, since the server may close one on the first error.
    for bytes in &corpus {
        let mut stream = lab.server.connect();
        write_framed(&mut stream, bytes);
    }
    let mut stream = lab.server.connect();
    write_framed(&mut stream, &vec![0xAA; 65_535]);
    drop(stream);
    assert_healthy(&lab);

    let seed = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            & u128::from(u64::MAX),
    )
    .unwrap();
    eprintln!("seed {seed}");
    let mut noise = noise(seed);
    for round in 0..10_000 {
        let length = usize::from(noise.next().unwrap());
        let mut bytes: Vec<u8> = noise.by_ref().take(length).collect();
        if round % 2 == 0 && length > 12 {
            // A plausible header gets more of the parser involved.
            bytes[2..12].copy_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
        }
        socket.send(&bytes).unwrap();
        pause_every(20, round);
        if round % 1_000 == 0 {
            assert_healthy(&lab);
        }
    }
    assert_healthy(&lab);
}

/// Two servers could otherwise be made to answer each other for ever.
#[test]
fn l13_responses_get_no_reply() {
    let Some(lab) = lab(|_| {}) else { return };
    let mut bytes = common::question("www.plain.test.", A).to_vec().unwrap();
    bytes[2] |= 0x80;
    let wait = Duration::from_millis(500);
    assert_eq!(lab.server.exchange(&bytes, wait), None);
    assert_healthy(&lab);
}

#[test]
fn l14_many_idle_connections() {
    let Some(lab) = lab(|_| {}) else { return };
    let idle: Vec<_> = (0..500).map(|_| lab.server.connect()).collect();
    assert_healthy(&lab);
    drop(idle);
}

#[track_caller]
fn assert_stops(server: Server) {
    let start = Instant::now();
    let status = server.terminate();
    assert!(status.success(), "{status}");
    assert!(
        start.elapsed() < Duration::from_secs(6),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn l16_sigterm() {
    if common::not_for_unbound("this is about our shutdown") {
        return;
    }
    let Some(idle) = lab(|_| {}) else { return };
    idle.check("www.plain.test.", A, PLAIN_WWW);
    assert_stops(idle.server);

    let Some(connected) = lab(|_| {}) else { return };
    let mut streams: Vec<_> = (0..5).map(|_| connected.server.connect()).collect();
    write_framed(
        &mut streams[0],
        &common::question("www.plain.test.", A).to_vec().unwrap(),
    );
    read_framed(&mut streams[0]).unwrap();
    assert_stops(connected.server);

    let Some(busy) = lab(|plan| {
        plan.zone(
            "dead.test.",
            &[ip(20)],
            Denial::Unsigned,
            "www A 192.0.2.20",
        );
    }) else {
        return;
    };
    busy.net.behave(ip(20), net::silent());
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let request = common::question("www.dead.test.", A).to_vec().unwrap();
    socket.send_to(&request, busy.server.dns).unwrap();
    let start = Instant::now();
    while busy.net.seen_by(ip(20)).is_empty() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "never asked upstream"
        );
        sleep(Duration::from_millis(5));
    }
    assert_stops(busy.server);
}

#[test]
fn l18_a_port_in_use_is_a_clear_error() {
    if common::not_for_unbound("this is about our error message") {
        return;
    }
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    for variable in ["BINNACLE_DNS_LISTEN", "BINNACLE_HTTP_LISTEN"] {
        let Err((status, log)) = Server::try_start(&[], &[(variable, &address)]) else {
            panic!("started on a port that is taken");
        };
        assert!(!status.success());
        assert!(log.iter().any(|line| line.contains(&address)), "{log:?}");
    }
}

#[test]
fn l19_ipv4_and_ipv6_listeners() {
    if common::not_for_unbound("this is about our listeners") {
        return;
    }
    if let Err(error) = TcpListener::bind("[::1]:0") {
        common::skip(&format!("no IPv6 loopback: {error}"));
        return;
    }
    let Some(lab) = lab(|_| {}) else { return };
    let both = [("BINNACLE_DNS_LISTEN", "127.0.0.1:0,[::1]:0")];
    let mut server = lab.another(&[], &both);
    let listening: Vec<SocketAddr> = server
        .log()
        .iter()
        .filter(|line| line.contains("service=\"dns\""))
        .filter_map(|line| line.split("address=").nth(1)?.trim().parse().ok())
        .collect();
    assert_eq!(listening.len(), 2, "{:?}", server.log());
    for address in listening {
        server.dns = address;
        for reply in [
            server.query("www.plain.test.", A),
            server.query_tcp("www.plain.test.", A),
        ] {
            assert_eq!(reply.answers.len(), 1, "{address}: {reply}");
        }
    }
}
