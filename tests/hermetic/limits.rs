//! What one client, or one hostile zone, can cost us.

use std::{
    collections::BTreeSet,
    io::Write,
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{Record, RecordType},
};

use socket2::{Domain, Socket, Type};

use crate::{
    ask::{PATIENCE, Want},
    common,
    fake::{Denial, Lab, PLAIN, ip, lab, name, net},
    recursion::{QUERY_BUDGET, forged},
};

const A: RecordType = RecordType::A;

/// Resolutions allowed at the same time.
const IN_FLIGHT: usize = 256;

/// Resolutions that one client may have started at the same time.
const IN_FLIGHT_PER_CLIENT: usize = 64;

/// TCP connections allowed in total.
const CONNECTIONS: usize = 128;

/// TCP connections allowed per client address.
const CONNECTIONS_PER_CLIENT: usize = 16;

/// Hickory asks at least once per unsigned RRset in a reply, wherever it is.
#[test]
fn m5_padding_does_not_multiply_queries() {
    for padding in [100, 1_000, 2_000] {
        let Some(lab) = lab(|plan| {
            plan.zone(
                "evil.test.",
                &[ip(20)],
                Denial::Unsigned,
                "www A 192.0.2.20",
            );
        }) else {
            return;
        };
        lab.net.behave(
            ip(20),
            net::altered(move |seen, reply| {
                if seen.kind != A || !seen.name.starts_with("www.") {
                    return;
                }
                reply.additionals = (0..padding)
                    .map(|n| {
                        let owner = name(&format!("p{n}.evil.test."));
                        Record::from_rdata(owner, 300, forged())
                    })
                    .collect();
            }),
        );
        let got = lab.ask("www.evil.test.", A);
        assert!(!lab.net.seen_by(ip(20)).is_empty(), "nothing was asked");
        let queries = lab.net.total();
        assert!(
            queries <= QUERY_BUDGET,
            "{padding} extra records: {queries} queries"
        );
        assert!(got.took < PATIENCE, "{:?}", got.took);
        if padding == 100 {
            // Well-formed and within limits: extras must not spoil the answer.
            got.judge(Want::Insecure(&["192.0.2.20"])).unwrap();
        }
    }
}

/// 1,000 questions for a zone that never answers. Also plan id L-15.
/// Asks for `count` different names below `dead.test.` from one address, and
/// returns how many were refused within a second.
fn flood(lab: &Lab, client: Ipv4Addr, count: usize) -> usize {
    let socket = UdpSocket::bind((client, 0)).unwrap();
    socket.connect(lab.server.dns).unwrap();
    // Read while sending, or the refusals overflow our own receive buffer.
    let reader = socket.try_clone().unwrap();
    reader
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let refusals = std::thread::spawn(move || {
        let start = Instant::now();
        let mut buffer = [0; 512];
        let mut refused = 0;
        while start.elapsed() < Duration::from_secs(1) {
            let Ok(length) = reader.recv(&mut buffer) else {
                break;
            };
            let reply = Message::from_vec(&buffer[..length]).unwrap();
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
            refused += 1;
        }
        refused
    });
    let host = client.octets()[3];
    for n in 0..count {
        let question = common::question(&format!("n{n}-{host}.dead.test."), A);
        socket.send(&question.to_vec().unwrap()).unwrap();
        if n % 50 == 49 {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    refusals.join().unwrap()
}

/// How many different names one server was asked for.
fn names_asked(lab: &Lab, server: Ipv4Addr) -> usize {
    let seen = lab.net.seen_by(server);
    let names: BTreeSet<_> = seen.into_iter().map(|seen| seen.name).collect();
    names.len()
}

/// Ledger id K2. One client that asks for many slow names must leave room for
/// what others ask, cached or not.
#[test]
fn k2_one_client_cannot_take_every_resolution() {
    if common::not_for_unbound("its limits are its own") {
        return;
    }
    let Some(lab) = lab(|plan| {
        plan.zone(
            "dead.test.",
            &[ip(20)],
            Denial::Unsigned,
            "www A 192.0.2.20",
        );
    }) else {
        return;
    };
    lab.check("www.plain.test.", A, Want::Insecure(&["192.0.2.6"]));
    lab.net.behave(ip(20), net::silent());
    flood(&lab, Ipv4Addr::new(127, 0, 0, 2), 400);
    let asked = names_asked(&lab, ip(20));
    assert!(asked > 0, "nothing was asked");
    // The flood's resolutions are still running. This client's are not affected.
    lab.check("www.nsec.test.", A, Want::Secure(&["192.0.2.1"]));
    lab.check("www.nsec3.test.", A, Want::Secure(&["192.0.2.1"]));
    // One more for the zone's own name.
    assert!(
        asked <= IN_FLIGHT_PER_CLIENT + 1,
        "{asked} resolutions at once for one client"
    );
}

#[test]
fn m6_a_flood_of_slow_questions_is_shed() {
    if common::not_for_unbound("its limits are its own") {
        return;
    }
    let Some(lab) = lab(|plan| {
        plan.zone(
            "dead.test.",
            &[ip(20)],
            Denial::Unsigned,
            "www A 192.0.2.20",
        );
    }) else {
        return;
    };
    let cached = Want::Insecure(&["192.0.2.6"]);
    lab.check("www.plain.test.", A, cached);
    lab.net.behave(ip(20), net::silent());

    // More clients than can each hold a fair share.
    let clients: Vec<_> = (2..10).collect();
    let shed: usize = std::thread::scope(|scope| {
        let floods: Vec<_> = clients
            .iter()
            .map(|n| scope.spawn(|| flood(&lab, Ipv4Addr::new(127, 0, 0, *n), 125)))
            .collect();
        let got = lab.check("www.plain.test.", A, cached);
        assert!(got.took < Duration::from_secs(1), "{:?}", got.took);
        floods.into_iter().map(|f| f.join().unwrap()).sum()
    });
    let asked = names_asked(&lab, ip(20));
    assert!(asked > 0, "nothing was asked");
    // One more for the zone's own name.
    assert!(asked <= IN_FLIGHT + 1, "{asked} resolutions at once");
    // Some datagrams may be lost in the flood.
    assert!(shed >= 500, "only {shed} questions were refused at once");
}

#[test]
fn m6_connections_per_client_are_limited() {
    if common::not_for_unbound("its limits are its own") {
        return;
    }
    let Some(lab) = lab(|_| {}) else { return };
    let mut open: Vec<_> = (0..3 * CONNECTIONS_PER_CLIENT)
        .map(|_| lab.server.connect())
        .collect();
    let request = common::question("www.plain.test.", A).to_vec().unwrap();
    let length = u16::try_from(request.len()).unwrap().to_be_bytes();
    let framed = [&length, &*request].concat();
    let served = |stream: &mut TcpStream| {
        stream.write_all(&framed).is_ok() && common::read_framed(stream).is_ok()
    };
    let answered = open
        .iter_mut()
        .filter_map(|s| served(s).then_some(()))
        .count();
    assert!(
        (1..=CONNECTIONS_PER_CLIENT).contains(&answered),
        "{answered} served"
    );
    drop(open);
    // The slots are free again as soon as the server notices.
    let start = Instant::now();
    loop {
        if served(&mut lab.server.connect()) {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "no slot came free"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Several clients within their own limits share the total.
#[test]
fn m6_connections_are_limited_in_total() {
    if common::not_for_unbound("its limits are its own") {
        return;
    }
    let Some(lab) = lab(|_| {}) else { return };
    let request = common::question("www.plain.test.", A).to_vec().unwrap();
    // Cached first, so that every connection is served well before it is idle
    // for too long.
    lab.check("www.plain.test.", A, Want::Insecure(&["192.0.2.6"]));
    let mut open = Vec::new();
    for client in 2..12 {
        for _ in 0..CONNECTIONS_PER_CLIENT {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            let from = SocketAddr::from((Ipv4Addr::new(127, 0, 0, client), 0));
            socket.bind(&from.into()).unwrap();
            socket.connect(&lab.server.dns.into()).unwrap();
            let stream = TcpStream::from(socket);
            let patience = Some(Duration::from_secs(5));
            stream.set_read_timeout(patience).unwrap();
            open.push(stream);
        }
    }
    let length = u16::try_from(request.len()).unwrap().to_be_bytes();
    let framed = [&length, &*request].concat();
    let answered = open
        .iter_mut()
        .filter_map(|stream| {
            stream.write_all(&framed).ok()?;
            common::read_framed(stream).ok()
        })
        .count();
    assert_eq!(answered, CONNECTIONS, "of {} served", open.len());
    // UDP is not affected.
    lab.check("www.plain.test.", A, Want::Insecure(&["192.0.2.6"]));
}

/// Security requirement M4. Dropping the datagram is allowed too.
#[test]
fn m4_clients_outside_the_list_get_nothing() {
    if common::not_for_unbound("these are our flags") {
        return;
    }
    let Some(lab) = lab(|_| {}) else { return };
    let closed = lab.another(&["--allow-client=10.0.0.0/8"], &[]);
    let before = lab.net.seen_by(PLAIN).len();
    let request = common::question("www.plain.test.", A).to_vec().unwrap();
    if let Some(reply) = closed.exchange(&request, Duration::from_secs(1)) {
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
        assert!(reply.answers.is_empty());
    }
    assert_eq!(
        lab.net.seen_by(PLAIN).len(),
        before,
        "it was resolved anyway"
    );

    let open = lab.another(&["--allow-client=127.0.0.0/8"], &[]);
    let reply = open.query("www.plain.test.", A);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
}

/// Security requirement M13, with the log level users get by default.
#[test]
fn m13_names_and_clients_stay_out_of_logs_and_metrics() {
    if common::not_for_unbound("this is about our log") {
        return;
    }
    let Some(lab) = lab(|_| {}) else { return };
    let server = lab.another(&[], &[("RUST_LOG", "")]);
    let answered = server.query("www.plain.test.", A);
    assert_eq!(answered.metadata.response_code, ResponseCode::NoError);
    lab.net
        .behave(PLAIN, net::fails_with(ResponseCode::Refused));
    server.query("private-name.plain.test.", A);
    server.query("alias.plain.test.", RecordType::TXT);

    let metrics = server.metrics();
    assert!(metrics.contains("binnacle_queries_total"), "{metrics}");
    for private in ["plain.test", "private-name", "127.0.0.1"] {
        assert!(!metrics.contains(private), "{private} in:\n{metrics}");
    }
    for line in server.log() {
        // Its own addresses are announced at startup.
        if line.contains(binnacle_dns::app::LISTENING) || line.contains("overrides") {
            continue;
        }
        for private in ["plain.test", "private-name", "127.0.0.1"] {
            assert!(!line.contains(private), "{private} in {line:?}");
        }
    }
}

/// A cold name costs a sensible number of queries, and a repeat none.
#[test]
fn perf_queries_per_cold_name() {
    let Some(lab) = lab(|_| {}) else { return };
    let want = Want::Secure(&["192.0.2.1"]);
    lab.check("www.nsec.test.", A, want);
    let cold = lab.net.total();
    assert!((3..=20).contains(&cold), "{}", lab.net.log());
    lab.check("www.nsec.test.", A, want);
    assert_eq!(lab.net.total(), cold, "{}", lab.net.log());
}
