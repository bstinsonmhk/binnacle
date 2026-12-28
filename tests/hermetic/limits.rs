//! What one client, or one hostile zone, can cost us.

use std::{
    collections::BTreeSet,
    io::Write,
    net::{TcpStream, UdpSocket},
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{Record, RecordType},
};

use crate::{
    ask::{PATIENCE, Want},
    common,
    fake::{Denial, PLAIN, ip, lab, name, net},
    recursion::{QUERY_BUDGET, forged},
};

const A: RecordType = RecordType::A;

/// Resolutions allowed at the same time.
const IN_FLIGHT: usize = 256;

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

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(lab.server.dns).unwrap();
    // Read while sending, or the refusals overflow our own receive buffer.
    let reader = socket.try_clone().unwrap();
    reader
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let refusals = std::thread::spawn(move || {
        let start = Instant::now();
        let mut buffer = [0; 512];
        let mut count = 0;
        while start.elapsed() < Duration::from_secs(1) {
            let Ok(length) = reader.recv(&mut buffer) else {
                break;
            };
            let reply = Message::from_vec(&buffer[..length]).unwrap();
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
            count += 1;
        }
        count
    });
    for n in 0..1_000 {
        let question = common::question(&format!("n{n}.dead.test."), A);
        socket.send(&question.to_vec().unwrap()).unwrap();
        if n % 50 == 49 {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    let got = lab.check("www.plain.test.", A, cached);
    assert!(got.took < Duration::from_secs(1), "{:?}", got.took);
    let shed = refusals.join().unwrap();
    let asked: BTreeSet<_> = lab
        .net
        .seen_by(ip(20))
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert!(!asked.is_empty(), "nothing was asked");
    assert!(
        asked.len() <= IN_FLIGHT,
        "{} resolutions at once",
        asked.len()
    );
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
