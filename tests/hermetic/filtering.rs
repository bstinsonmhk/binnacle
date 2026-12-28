//! Asking about blocked names, and judging the answers.

use std::{
    net::{IpAddr, Ipv4Addr, UdpSocket},
    thread::sleep,
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{
        DNSClass, Name, RData, RecordType,
        rdata::opt::{EdnsCode, EdnsOption},
    },
};

use crate::{
    ask::at_once,
    common::{self, Launch, Server},
    fake::{Lab, lab_with},
};

/// Extended DNS Error "Blocked", RFC 8914.
const BLOCKED: u16 = 15;

/// The longest an answer from memory may take while something else is in
/// trouble. Generous for a busy machine, and far below the seconds that a write
/// or a download can hang.
pub const PROMPT: Duration = Duration::from_secs(1);

/// The longest to wait for work in the background, such as a refresh or a batch
/// of log rows.
pub const EVENTUALLY: Duration = Duration::from_secs(20);

/// Starts the standard world with settings. `None` means not to run the test.
#[track_caller]
pub fn start(launch: Launch) -> Option<Lab> {
    if common::not_for_unbound("it has no such feature") {
        return None;
    }
    lab_with(launch, |_| {})
}

/// The shape of a blocked answer.
#[derive(Clone, Copy, Debug)]
pub struct Shape {
    pub nxdomain: bool,
    pub ttl: u32,
}

pub const DEFAULT: Shape = Shape {
    nxdomain: false,
    ttl: 2,
};

/// The Extended DNS Error codes in a reply.
pub fn extended_errors(reply: &Message) -> Vec<u16> {
    let Some(edns) = &reply.edns else {
        return Vec::new();
    };
    let options = edns.options().as_ref().iter();
    options
        .filter(|(code, _)| *code == EdnsCode::Unknown(15))
        .map(|(_, option)| match option {
            EdnsOption::Unknown(_, data) => u16::from_be_bytes([data[0], data[1]]),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// Whether a reply is exactly what a blocked name must get.
pub fn judge(request: &Message, reply: &Message, shape: Shape) -> Result<(), String> {
    let question = &request.queries[0];
    let check = |good: bool, what: &str| good.then_some(()).ok_or(format!("{what}\n{reply}"));
    let code = if shape.nxdomain {
        ResponseCode::NXDomain
    } else {
        ResponseCode::NoError
    };
    check(reply.metadata.response_code == code, "wrong code")?;
    check(reply.metadata.recursion_available, "RA is clear")?;
    check(!reply.metadata.authentic_data, "AD on an invented answer")?;
    check(!reply.metadata.truncation, "truncated")?;
    let errors = extended_errors(reply);
    let expected: &[u16] = if request.edns.is_some() {
        &[BLOCKED]
    } else {
        check(reply.edns.is_none(), "EDNS that nobody asked for")?;
        &[]
    };
    check(errors == expected, &format!("extended errors {errors:?}"))?;

    let null = match question.query_type() {
        _ if shape.nxdomain => None,
        RecordType::A => Some("0.0.0.0"),
        RecordType::AAAA => Some("::"),
        _ => None,
    };
    let answers: Vec<_> = reply.answers.iter().map(|r| r.data.to_string()).collect();
    let expected: Vec<_> = null.into_iter().collect();
    check(answers == expected, &format!("wanted {expected:?}"))?;
    for record in &reply.answers {
        check(record.name == *question.name(), "wrong name")?;
        check(record.dns_class == DNSClass::IN, "wrong class")?;
        check(record.ttl == shape.ttl, "wrong TTL")?;
    }
    // Ruling 13. Clients remember a negative answer for the smaller of the two
    // times in its SOA record.
    let soas: Vec<_> = reply
        .authorities
        .iter()
        .filter_map(|record| match &record.data {
            RData::SOA(soa) => Some((record, record.ttl.min(soa.minimum))),
            _ => None,
        })
        .collect();
    check(
        soas.len() == reply.authorities.len(),
        "something other than an SOA in the authority section",
    )?;
    let wanted = usize::from(null.is_none());
    check(soas.len() == wanted, &format!("wanted {wanted} SOA"))?;
    for (record, ttl) in soas {
        check(ttl == shape.ttl, "the SOA gives another TTL")?;
        // RFC 2308: the SOA is that of the zone, so at or above the name.
        check(
            record.name.zone_of(question.name()),
            "the SOA is of an unrelated zone",
        )?;
    }
    check(reply.additionals.is_empty(), "additional records")
}

/// Whether a reply came from the blocklist, by its extended error alone. The
/// request must have used EDNS.
pub fn is_blocked(reply: &Message) -> bool {
    extended_errors(reply).contains(&BLOCKED)
}

/// Asks and expects the default blocked answer.
#[track_caller]
pub fn check_blocked(server: &Server, name: &str, kind: RecordType) {
    let request = common::dnssec_question(name, kind);
    let reply = server.send_udp(&request);
    if let Err(error) = judge(&request, &reply, DEFAULT) {
        panic!("{name} {kind} should be blocked: {error}");
    }
}

/// Asks for an address and expects the real one.
#[track_caller]
pub fn check_resolves(server: &Server, name: &str, address: &str) {
    let reply = server.send_udp(&common::dnssec_question(name, RecordType::A));
    let found = reply.answers.iter().any(|r| r.data.to_string() == address);
    assert!(
        found && !is_blocked(&reply),
        "{name} should be {address}:\n{reply}"
    );
}

/// Asks for a name, which need not exist, and expects the truth about it.
#[track_caller]
pub fn check_not_blocked(server: &Server, name: &str) {
    let reply = server.send_udp(&common::dnssec_question(name, RecordType::A));
    assert!(
        !is_blocked(&reply),
        "{name} should not be blocked:\n{reply}"
    );
    let code = reply.metadata.response_code;
    let real = [ResponseCode::NoError, ResponseCode::NXDomain].contains(&code);
    assert!(real, "{name} does not resolve at all:\n{reply}");
}

/// Waits until a name is blocked. Every version of a list in these tests has a
/// name of its own, below `invalid.`, that serves only this purpose: once it is
/// blocked, that version is in use.
#[track_caller]
pub fn wait_blocked(server: &Server, name: &str) -> Duration {
    wait_blocked_for(server, name, EVENTUALLY)
}

#[track_caller]
pub fn wait_blocked_for(server: &Server, name: &str, limit: Duration) -> Duration {
    let start = Instant::now();
    loop {
        let reply = server.send_udp(&common::dnssec_question(name, RecordType::A));
        if is_blocked(&reply) {
            return start.elapsed();
        }
        assert!(
            start.elapsed() < limit,
            "{name} is still not blocked after {limit:?}, so the list is not in use"
        );
        sleep(Duration::from_millis(20));
    }
}

/// Waits until something holds, trying again and again.
#[track_caller]
pub fn eventually<T>(what: &str, check: impl FnMut() -> Result<T, String>) -> T {
    eventually_within(EVENTUALLY, what, check)
}

/// The same with another limit.
#[track_caller]
pub fn eventually_within<T>(
    limit: Duration,
    what: &str,
    mut check: impl FnMut() -> Result<T, String>,
) -> T {
    let start = Instant::now();
    loop {
        match check() {
            Ok(value) => return value,
            Err(error) => assert!(
                start.elapsed() < limit,
                "{what}: still wrong after {limit:?}: {error}"
            ),
        }
        sleep(Duration::from_millis(50));
    }
}

/// Asks once and returns the answer, which has to come promptly.
#[track_caller]
pub fn ask_promptly(server: &Server, name: &str) -> Message {
    let request = common::dnssec_question(name, RecordType::A);
    let reply = server.exchange(&request.to_vec().unwrap(), PROMPT);
    let reply = reply.unwrap_or_else(|| panic!("{name}: no answer within {PROMPT:?}"));
    common::parse_response(&request, &reply)
}

/// Asks `count` questions as fast as eight clients that wait for each answer can,
/// and returns how long the slowest took. Every one must be answered promptly.
#[track_caller]
pub fn burst(server: &Server, count: usize, name: impl Fn(usize) -> String + Sync) -> Duration {
    const CLIENTS: usize = 8;
    let clients: Vec<_> = (0..CLIENTS).collect();
    let slowest = at_once(&clients, |client| {
        let mut slowest = Duration::ZERO;
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.connect(server.dns).unwrap();
        socket.set_read_timeout(Some(PROMPT)).unwrap();
        let mut buffer = [0; 1500];
        for n in (*client..count).step_by(CLIENTS) {
            let name = name(n);
            let request = common::question(&name, RecordType::A).to_vec().unwrap();
            let start = Instant::now();
            socket.send(&request).unwrap();
            let received = socket.recv(&mut buffer);
            assert!(received.is_ok(), "{name}: no answer within {PROMPT:?}");
            assert_eq!(buffer[..2], request[..2], "an answer to another question");
            slowest = slowest.max(start.elapsed());
        }
        slowest
    });
    slowest.into_iter().max().unwrap()
}

/// A question whose name has these labels, which may hold any bytes.
pub fn raw_question(labels: &[&[u8]], kind: RecordType) -> Message {
    let mut name = Name::from_labels(labels.iter().copied()).unwrap();
    name.set_fqdn(true);
    let mut request = common::dnssec_question("placeholder.", kind);
    request.queries[0].set_name(name);
    request
}

/// Asks as a client with another address.
#[track_caller]
pub fn ask_from(server: &Server, client: IpAddr, name: &str) {
    let request = common::question(name, RecordType::A).to_vec().unwrap();
    let reply = server.exchange_from(client, &request, PROMPT);
    assert!(reply.is_some(), "no answer to {client}");
}
