use std::sync::Mutex;

use async_trait::async_trait;
use hickory_proto::{
    op::Query,
    rr::{
        Name,
        rdata::{A, NULL, SOA, TXT},
    },
};

use super::*;
use crate::{
    cache::CachingResolver,
    pipeline::{Filter, Stages},
    resolve::{ResolveError, ResolveStats, Resolver},
};

const CLIENT: &str = "192.168.1.7:40000";
const STRANGER: &str = "8.8.8.8:40000";

/// Resolves everything to the same result.
struct Fixed(Result<Reply, ResolveError>);

#[async_trait]
impl Resolver for Fixed {
    async fn resolve(&self, _: &Question, _: &Arc<ResolveStats>) -> Result<Reply, ResolveError> {
        self.0.clone()
    }
}

fn edge(result: Result<Reply, ResolveError>) -> Edge {
    edge_with(result, Notes::default())
}

fn edge_with(result: Result<Reply, ResolveError>, notes: Notes) -> Edge {
    let answers = CachingResolver::new(Arc::new(Fixed(result)));
    let pipeline = Pipeline::new(answers.clone());
    pipeline.replace(Stages {
        local_zone: Box::new(notes),
        ..Stages::default()
    });
    Edge::new(
        AccessList::new(vec!["192.168.0.0/16".parse().unwrap()]),
        Arc::new(pipeline),
        Arc::new(Metrics::new(answers)),
    )
}

/// The first stage of the pipeline: passes every query on, and notes what the
/// edge made of it.
#[derive(Clone, Default)]
struct Notes(Arc<Mutex<Vec<Note>>>);

type Note = (IpAddr, Transport, Question, QueryFlags);

impl Filter for Notes {
    fn check(&self, context: &mut QueryContext) -> Option<Reply> {
        let question = context.question.clone();
        let note = (context.client, context.transport, question, context.flags);
        self.0.lock().unwrap().push(note);
        None
    }
}

fn name() -> Name {
    "www.Example.com.".parse().unwrap()
}

fn record(data: RData) -> Record {
    Record::from_rdata(name(), 300, data)
}

/// A DNSSEC record with contents that parse, which is all that matters here.
fn dnssec_record(code: RecordType) -> Record {
    let rdata = match code {
        // Covers A, algorithm 13, two labels, three times, key tag, root, signature.
        RecordType::RRSIG => [&[0, 1, 13, 2][..], &[0; 14], &[0], &[7; 64]].concat(),
        // Root as the next name, then a type bitmap with A.
        RecordType::NSEC => vec![0, 0, 1, 0x40],
        // SHA-1, no flags, no iterations, no salt, a 20-byte hash, a bitmap.
        RecordType::NSEC3 => [&[1, 0, 0, 0, 0, 20][..], &[9; 20], &[0, 1, 0x40]].concat(),
        other => panic!("no example of {other}"),
    };
    record(RData::Unknown {
        code,
        rdata: NULL::with(rdata),
    })
}

fn signed_reply(dnssec: DnssecStatus) -> Reply {
    Reply {
        answers: vec![
            record(RData::A(A::new(192, 0, 2, 1))),
            dnssec_record(RecordType::RRSIG),
        ],
        authorities: vec![
            dnssec_record(RecordType::NSEC),
            dnssec_record(RecordType::NSEC3),
        ],
        dnssec,
        ..Reply::empty(ResponseCode::NoError)
    }
}

/// Always with the same id: `Message::query` chooses one at random, and then the
/// seed of the fuzz test would not say which packets it sent.
fn query(record_type: RecordType) -> Message {
    let mut request = Message::new(0x1234, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(name(), record_type));
    request
}

fn with_edns(mut request: Message, configure: impl FnOnce(&mut Edns)) -> Message {
    let mut edns = Edns::new();
    configure(&mut edns);
    request.edns = Some(edns);
    request
}

async fn send(edge: &Edge, request: &Message, peer: &str, transport: Transport) -> Vec<u8> {
    edge.respond(&request.to_vec().unwrap(), peer.parse().unwrap(), transport)
        .await
        .expect("no response")
}

async fn ask(edge: &Edge, request: &Message) -> Message {
    let bytes = send(edge, request, CLIENT, Transport::Udp).await;
    Message::from_vec(&bytes).unwrap()
}

fn extended_error(response: &Message) -> Option<Vec<u8>> {
    let options = response.edns.as_ref()?.options();
    options
        .as_ref()
        .iter()
        .find_map(|(_, option)| match option {
            EdnsOption::Unknown(EXTENDED_ERROR_OPTION, data) => Some(data.clone()),
            _ => None,
        })
}

fn types(records: &[Record]) -> Vec<RecordType> {
    records.iter().map(Record::record_type).collect()
}

/// The value of one line of the metrics.
fn metric(edge: &Edge, line: &str) -> u64 {
    let text = edge.metrics.render().unwrap();
    text.lines()
        .find_map(|l| l.strip_prefix(line)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or_default()
}

fn rejected(edge: &Edge, reason: &str) -> u64 {
    metric(
        edge,
        &format!("binnacle_requests_rejected_total{{reason=\"{reason}\"}}"),
    )
}

#[tokio::test]
async fn dnssec_records_are_for_clients_that_ask() {
    let edge = edge(Ok(signed_reply(DnssecStatus::Secure)));

    let plain = ask(&edge, &query(RecordType::A)).await;
    assert_eq!(types(&plain.answers), [RecordType::A]);
    assert!(plain.authorities.is_empty());
    assert!(plain.edns.is_none());

    let without_do = ask(&edge, &with_edns(query(RecordType::A), |_| {})).await;
    assert_eq!(types(&without_do.answers), [RecordType::A]);
    assert!(!without_do.edns.unwrap().flags().dnssec_ok);

    let request = with_edns(query(RecordType::A), |edns| {
        edns.set_dnssec_ok(true);
    });
    let with_do = ask(&edge, &request).await;
    assert_eq!(types(&with_do.answers), [RecordType::A, RecordType::RRSIG]);
    assert_eq!(
        types(&with_do.authorities),
        [RecordType::NSEC, RecordType::NSEC3]
    );
    assert!(with_do.edns.unwrap().flags().dnssec_ok);

    // Asking for the type itself is asking, too.
    let rrsig = ask(&edge, &query(RecordType::RRSIG)).await;
    assert_eq!(types(&rrsig.answers), [RecordType::A, RecordType::RRSIG]);
}

#[tokio::test]
async fn ad_is_set_for_secure_answers_to_clients_that_understand_it() {
    for status in [
        DnssecStatus::Secure,
        DnssecStatus::Insecure,
        DnssecStatus::Bogus,
        DnssecStatus::Unchecked,
    ] {
        let edge = edge(Ok(signed_reply(status)));
        for (dnssec_ok, authentic_data, checking_disabled) in [
            (false, false, false),
            (false, true, false),
            (true, false, false),
            (true, true, false),
            (true, true, true),
        ] {
            let mut request = with_edns(query(RecordType::A), |edns| {
                edns.set_dnssec_ok(dnssec_ok);
            });
            request.metadata.authentic_data = authentic_data;
            request.metadata.checking_disabled = checking_disabled;
            let response = ask(&edge, &request).await;
            assert_eq!(
                response.metadata.authentic_data,
                status == DnssecStatus::Secure && (dnssec_ok || authentic_data),
                "{status:?} DO={dnssec_ok} AD={authentic_data} CD={checking_disabled}"
            );
            assert_eq!(response.metadata.checking_disabled, checking_disabled);
        }
    }
}

#[tokio::test]
async fn bogus_data_reaches_only_clients_that_validate() {
    let edge = edge(Ok(signed_reply(DnssecStatus::Bogus)));
    let mut request = with_edns(query(RecordType::A), |_| {});
    let withheld = ask(&edge, &request).await;
    assert_eq!(withheld.metadata.response_code, ResponseCode::ServFail);
    assert!(withheld.answers.is_empty() && withheld.authorities.is_empty());
    assert_eq!(extended_error(&withheld), Some(vec![0, 6]));

    request.metadata.checking_disabled = true;
    let shown = ask(&edge, &request).await;
    assert_eq!(shown.metadata.response_code, ResponseCode::NoError);
    assert_eq!(shown.answers.len(), 1);
    // The answer is in the cache now, and still withheld from the others.
    request.metadata.checking_disabled = false;
    let bytes = send(&edge, &request, CLIENT, Transport::Tcp).await;
    let withheld = Message::from_vec(&bytes).unwrap();
    assert_eq!(withheld.metadata.response_code, ResponseCode::ServFail);
    assert!(withheld.answers.is_empty() && withheld.authorities.is_empty());
}

#[tokio::test]
async fn a_withheld_answer_keeps_its_specific_reason() {
    let reply = signed_reply(DnssecStatus::Bogus).with_error(ExtendedError::SignatureExpired);
    let edge = edge(Ok(reply));
    let response = ask(&edge, &with_edns(query(RecordType::A), |_| {})).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(extended_error(&response), Some(vec![0, 7]));
}

#[tokio::test]
async fn failures_are_explained_to_clients_that_use_edns() {
    let edge = edge(Err(ResolveError::Timeout));
    let response = ask(&edge, &with_edns(query(RecordType::A), |_| {})).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(extended_error(&response), Some(vec![0, 22]));

    let response = ask(&edge, &query(RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert!(response.edns.is_none());
}

#[tokio::test]
async fn requests_we_do_not_look_up() {
    // An answer here would mean that the pipeline ran.
    let edge = edge(Ok(signed_reply(DnssecStatus::Secure)));
    let plain = || query(RecordType::A);
    let of_type = |code: u16| query(RecordType::from(code));
    let mut notify = plain();
    notify.metadata.op_code = OpCode::Notify;
    let mut chaos = Message::new(0x1234, MessageType::Query, OpCode::Query);
    chaos.metadata.recursion_desired = true;
    let mut version_bind = Query::query("version.bind.".parse().unwrap(), RecordType::TXT);
    version_bind.set_query_class(DNSClass::CH);
    chaos.add_query(version_bind);
    let mut nothing = plain();
    nothing.queries.clear();
    let mut two = plain();
    two.add_query(Query::query(name(), RecordType::AAAA));
    let mut iterative = plain();
    iterative.metadata.recursion_desired = false;
    let version_1 = with_edns(plain(), |edns| {
        edns.set_version(1);
    });

    for (request, code, reason, error) in [
        (notify, ResponseCode::NotImp, "opcode", None),
        (nothing, ResponseCode::FormErr, "malformed", None),
        (two, ResponseCode::FormErr, "malformed", None),
        (chaos, ResponseCode::Refused, "class", Some(21)),
        (of_type(251), ResponseCode::Refused, "type", Some(21)),
        (of_type(252), ResponseCode::Refused, "type", Some(21)),
        (of_type(250), ResponseCode::Refused, "type", Some(21)),
        (of_type(41), ResponseCode::Refused, "type", Some(21)),
        (of_type(0), ResponseCode::Refused, "type", Some(21)),
        (iterative, ResponseCode::Refused, "no_recursion", Some(20)),
        (version_1, ResponseCode::BADVERS, "edns_version", None),
    ] {
        let before = rejected(&edge, reason);
        let request = match request.edns {
            Some(_) => request,
            None => with_edns(request, |_| {}),
        };
        let response = ask(&edge, &request).await;
        // As numbers, because 16 has two names.
        assert_eq!(
            u16::from(response.metadata.response_code),
            u16::from(code),
            "{request}"
        );
        assert_eq!(response.metadata.op_code, request.metadata.op_code);
        assert_eq!(response.queries, request.queries);
        assert!(response.answers.is_empty(), "{response}");
        assert_eq!(response.edns.as_ref().unwrap().version(), 0);
        assert_eq!(extended_error(&response), error.map(|code| vec![0, code]));
        assert_eq!(rejected(&edge, reason), before + 1, "{reason}");
    }

    // Types we have never heard of are ordinary data.
    let unknown = ask(&edge, &of_type(65_280)).await;
    assert_eq!(unknown.metadata.response_code, ResponseCode::NoError);
}

#[tokio::test]
async fn any_gets_a_minimal_answer() {
    let edge = edge(Ok(signed_reply(DnssecStatus::Secure)));
    let mut request = query(RecordType::ANY);
    request.metadata.authentic_data = true;
    let response = ask(&edge, &request).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(!response.metadata.authentic_data);
    let [answer] = response.answers.as_slice() else {
        panic!("{response}");
    };
    assert_eq!(answer.name, name());
    // Long enough that clients do not ask again and again.
    assert_eq!(answer.ttl, ANY_TTL);
    const { assert!(ANY_TTL >= 60) };
    assert!(matches!(&answer.data, RData::HINFO(hinfo) if *hinfo.cpu == *b"RFC8482"));
    assert_eq!(rejected(&edge, "any"), 1);
}

#[tokio::test]
async fn strangers_are_refused_before_the_pipeline() {
    let edge = edge(Ok(signed_reply(DnssecStatus::Secure)));
    let request = with_edns(query(RecordType::A), |_| {});
    let bytes = send(&edge, &request, STRANGER, Transport::Udp).await;
    assert!(bytes.len() <= request.to_vec().unwrap().len() + 6);
    let response = Message::from_vec(&bytes).unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);
    assert!(!response.metadata.recursion_available);
    assert_eq!(extended_error(&response), Some(vec![0, 18]));
    assert_eq!(rejected(&edge, "client_not_allowed"), 1);

    // The same client seen through an IPv6 socket, and one that is allowed.
    let mapped = send(&edge, &request, "[::ffff:8.8.8.8]:9", Transport::Udp).await;
    let mapped = Message::from_vec(&mapped).unwrap();
    assert_eq!(mapped.metadata.response_code, ResponseCode::Refused);
    let allowed = send(&edge, &request, "[::ffff:192.168.1.7]:9", Transport::Udp).await;
    let allowed = Message::from_vec(&allowed).unwrap();
    assert_eq!(allowed.metadata.response_code, ResponseCode::NoError);

    // Nothing else a stranger sends gets a response.
    let malformed = &request.to_vec().unwrap()[..15];
    let peer = STRANGER.parse().unwrap();
    assert_eq!(edge.respond(malformed, peer, Transport::Udp).await, None);
    let mut two = request.clone();
    two.add_query(Query::query(name(), RecordType::AAAA));
    let two = two.to_vec().unwrap();
    assert_eq!(edge.respond(&two, peer, Transport::Udp).await, None);
}

/// The last label of a name can be a pointer to somewhere earlier in the message,
/// and for the first name that is the header. Written out, it is longer.
#[tokio::test]
async fn a_refusal_cannot_amplify_a_crafted_name() {
    let edge = edge(Ok(signed_reply(DnssecStatus::Secure)));
    let peer = STRANGER.parse().unwrap();
    let mut longest = 0;
    for with_edns in [false, true] {
        for id_length in 1..=9 {
            for pointer in 0..12 {
                // An id that reads as a label of `id_length` bytes.
                let additionals = u8::from(with_edns);
                let mut request = vec![id_length, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, additionals];
                request.extend([1, b'x', 0xc0, pointer, 0, 1, 0, 1]);
                if with_edns {
                    request.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
                }
                let Ok(parsed) = Message::from_vec(&request) else {
                    continue;
                };
                longest = longest.max(parsed.queries[0].name().len());
                let response = edge.respond(&request, peer, Transport::Udp).await.unwrap();
                assert!(
                    response.len() <= request.len() + REFUSAL_GROWTH * usize::from(with_edns),
                    "{} bytes for {request:02x?}",
                    response.len()
                );
                let response = Message::from_vec(&response).unwrap();
                assert_eq!(response.metadata.response_code, ResponseCode::Refused);
                assert!(!response.metadata.recursion_available);
            }
        }
    }
    // As written, the name takes 4 bytes. Otherwise nothing has been tested.
    assert!(longest > 4 + REFUSAL_GROWTH, "{longest}");

    // The worst case is the shortest question with EDNS: 34 bytes for 28.
    let mut root = Message::new(0, MessageType::Query, OpCode::Query);
    root.add_query(Query::query(Name::root(), RecordType::A));
    let root = with_edns(root, |_| {}).to_vec().unwrap();
    let response = edge.respond(&root, peer, Transport::Udp).await.unwrap();
    assert_eq!((response.len(), root.len()), (34, 28));
}

/// One bit at a time, so that two that are mixed up cannot cancel out.
#[tokio::test]
async fn the_pipeline_learns_what_the_request_says() {
    let notes = Notes::default();
    let edge = edge_with(Ok(signed_reply(DnssecStatus::Insecure)), notes.clone());
    for (bit, transport, peer) in [
        (0, Transport::Udp, CLIENT),
        (1, Transport::Tcp, "192.168.9.9:1"),
        (2, Transport::Udp, "[::ffff:192.168.1.7]:40000"),
        (3, Transport::Udp, CLIENT),
    ] {
        let flags = QueryFlags {
            dnssec_ok: bit == 1,
            checking_disabled: bit == 2,
            authentic_data: bit == 3,
            recursion_desired: true,
        };
        let mut request = with_edns(query(RecordType::MX), |edns| {
            edns.set_dnssec_ok(flags.dnssec_ok);
        });
        request.metadata.checking_disabled = flags.checking_disabled;
        request.metadata.authentic_data = flags.authentic_data;
        send(&edge, &request, peer, transport).await;

        let question = Question {
            name: "www.example.com.".parse().unwrap(),
            record_type: RecordType::MX,
            class: DNSClass::IN,
        };
        let client = peer.parse::<SocketAddr>().unwrap().ip().to_canonical();
        let noted = notes.0.lock().unwrap().pop();
        assert_eq!(noted, Some((client, transport, question, flags)));
    }
}

#[tokio::test]
async fn a_negative_answer_keeps_its_soa_in_the_authority_section() {
    let root = Name::root();
    let soa = SOA::new(root.clone(), root.clone(), 1, 1, 1, 1, 60);
    let edge = edge(Ok(Reply {
        authorities: vec![Record::from_rdata(root, 60, RData::SOA(soa))],
        ..Reply::empty(ResponseCode::NXDomain)
    }));
    let response = ask(&edge, &query(RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert!(response.metadata.recursion_available);
    assert!(!response.metadata.authoritative);
    assert!(response.answers.is_empty());
    assert_eq!(types(&response.authorities), [RecordType::SOA]);
}

#[tokio::test]
async fn a_response_says_what_we_accept_and_whether_the_data_is_ours() {
    for authoritative in [false, true] {
        let edge = edge(Ok(Reply {
            authoritative,
            ..signed_reply(DnssecStatus::Insecure)
        }));
        let response = ask(&edge, &with_edns(query(RecordType::A), |_| {})).await;
        assert_eq!(response.metadata.authoritative, authoritative);
        assert_eq!(response.edns.unwrap().max_payload(), 1232);
    }
}

#[tokio::test]
async fn packets_that_get_no_response() {
    let edge = edge(Ok(signed_reply(DnssecStatus::Secure)));
    let mut response = query(RecordType::A);
    response.metadata.message_type = MessageType::Response;
    let response = response.to_vec().unwrap();
    let peer = CLIENT.parse().unwrap();
    for (packet, reason) in [
        (&[][..], "malformed"),
        (&[0; 11], "malformed"),
        (&response, "not_a_query"),
        (&[0xff; 12], "not_a_query"),
    ] {
        let before = rejected(&edge, reason);
        assert_eq!(edge.respond(packet, peer, Transport::Udp).await, None);
        assert_eq!(rejected(&edge, reason), before + 1);
    }
}

#[tokio::test]
async fn udp_responses_fit_what_the_client_can_take() {
    let mut reply = signed_reply(DnssecStatus::Secure);
    let text = "x".repeat(100);
    reply.answers = (0..40)
        .map(|_| record(RData::TXT(TXT::try_from(text.clone()).unwrap())))
        .collect();
    let edge = edge(Ok(reply));

    let advertising = |size| {
        with_edns(query(RecordType::TXT), |edns| {
            edns.set_max_payload(size).set_dnssec_ok(true);
        })
    };
    for (request, limit) in [
        (query(RecordType::TXT), 512),
        (advertising(512), 512),
        (advertising(1000), 1000),
        (advertising(1232), 1232),
        (advertising(4096), 1232),
        (advertising(65_535), 1232),
    ] {
        let bytes = send(&edge, &request, CLIENT, Transport::Udp).await;
        assert!(bytes.len() <= limit, "{} > {limit}", bytes.len());
        let response = Message::from_vec(&bytes).unwrap();
        assert!(response.metadata.truncation);
        // Part of a record set is not authentic data.
        assert!(!response.metadata.authentic_data);
        // What fits is sent, and EDNS always fits.
        assert!(!response.answers.is_empty());
        assert_eq!(response.edns.is_some(), request.edns.is_some());

        let bytes = send(&edge, &request, CLIENT, Transport::Tcp).await;
        let response = Message::from_vec(&bytes).unwrap();
        assert!(!response.metadata.truncation);
        assert_eq!(response.metadata.authentic_data, request.edns.is_some());
        assert_eq!(response.answers.len(), 40);
    }
}

#[tokio::test]
async fn an_edns_size_below_512_means_512() {
    let edge = edge(Ok(signed_reply(DnssecStatus::Secure)));
    let request = with_edns(query(RecordType::A), |edns| {
        edns.set_dnssec_ok(true);
    });
    let mut bytes = request.to_vec().unwrap();
    // The payload size follows the OPT record's root name and type.
    let size = bytes.len() - 8;
    assert_eq!(bytes[size..size + 2], [2, 0]);
    bytes[size..size + 2].copy_from_slice(&[0, 0]);
    let response = edge
        .respond(&bytes, CLIENT.parse().unwrap(), Transport::Udp)
        .await
        .unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert!(!response.metadata.truncation, "{response}");
}

/// SplitMix64: enough randomness for a test, and the same everywhere.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit.max(1) as u64) as usize
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next() as u8).collect()
    }
}

/// Requests that take different paths, as starting points for mutation.
fn seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<_> = [
        query(RecordType::A),
        query(RecordType::ANY),
        query(RecordType::AXFR),
        with_edns(query(RecordType::TXT), |edns| {
            edns.set_max_payload(4096).set_dnssec_ok(true);
            for (code, data) in [(3, vec![]), (10, vec![7; 8]), (12, vec![0; 30])] {
                edns.options_mut().insert(EdnsOption::Unknown(code, data));
            }
        }),
    ]
    .iter()
    .map(|request| request.to_vec().unwrap())
    .collect();
    // Has records in every section.
    let mut full = query(RecordType::A);
    full.answers = signed_reply(DnssecStatus::Secure).answers;
    full.authorities = signed_reply(DnssecStatus::Secure).authorities;
    full.additionals = full.answers.clone();
    seeds.push(full.to_vec().unwrap());
    // Two names that point at each other, and one that points at itself.
    let header = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    seeds.push([&header[..], &[0xc0, 14, 0xc0, 12, 0, 1, 0, 1]].concat());
    seeds.push([&header[..], &[0xc0, 12, 0, 1, 0, 1]].concat());
    seeds
}

/// Whatever arrives, the edge must not panic, and what it says must be a
/// readable response to that request of an acceptable size.
#[tokio::test]
async fn no_packet_breaks_the_edge() {
    const ROUNDS: usize = 60_000;
    let seed = std::env::var("BINNACLE_FUZZ_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or(1);
    eprintln!("BINNACLE_FUZZ_SEED={seed}");
    let mut random = Random(seed);
    let mut reply = signed_reply(DnssecStatus::Secure);
    reply.answers = vec![reply.answers; 8].concat();
    let edge = edge(Ok(reply));
    let seeds = seeds();

    let mut packets: Vec<Vec<u8>> = Vec::new();
    for seed in &seeds {
        for index in 0..=seed.len() {
            packets.push(seed[..index].to_vec());
        }
        for index in 0..seed.len() {
            for value in [0, 1, 0x3f, 0x40, 0x80, 0xc0, 0xff] {
                let mut packet = seed.clone();
                packet[index] = value;
                packets.push(packet);
            }
        }
    }
    let systematic = packets.len();
    for round in 0..ROUNDS {
        packets.push(if round % 4 == 0 {
            let length = random.below(600);
            random.bytes(length)
        } else {
            let mut packet = seeds[random.below(seeds.len())].clone();
            for _ in 0..=random.below(4) {
                let index = random.below(packet.len());
                match random.below(4) {
                    0 => packet[index] = random.next() as u8,
                    1 => packet[index] ^= 1 << random.below(8),
                    2 => packet.insert(index, random.next() as u8),
                    _ => drop(packet.remove(index)),
                }
            }
            packet
        });
    }

    let (mut responses, mut count) = (0, 0);
    for (index, packet) in packets.iter().enumerate() {
        for (peer, transport) in [
            (CLIENT, Transport::Udp),
            (CLIENT, Transport::Tcp),
            (STRANGER, Transport::Udp),
        ] {
            count += 1;
            let peer = peer.parse().unwrap();
            let Some(bytes) = edge.respond(packet, peer, transport).await else {
                continue;
            };
            responses += 1;
            let context = format!("packet {index}, {transport:?} from {peer}: {packet:02x?}");
            let response = Message::from_vec(&bytes)
                .unwrap_or_else(|error| panic!("unreadable response ({error}) to {context}"));
            assert_eq!(bytes[..2], packet[..2], "id for {context}");
            assert_eq!(
                response.metadata.message_type,
                MessageType::Response,
                "{context}"
            );
            assert_eq!(packet[2] & 0x80, 0, "a response to a response: {context}");
            if transport == Transport::Udp {
                assert!(bytes.len() <= 1232, "{} bytes for {context}", bytes.len());
            }
            if peer.to_string() == STRANGER {
                assert_eq!(response.metadata.response_code, ResponseCode::Refused);
                // Hardly larger than the request, or it could be used in attacks.
                assert!(
                    bytes.len() <= packet.len() + REFUSAL_GROWTH,
                    "{} bytes for {context}",
                    bytes.len()
                );
            }
        }
    }
    // Otherwise the mutations are too wild to test anything but the parser.
    assert!(responses > count / 4, "{responses} responses to {count}");
    eprintln!("{systematic} systematic and {ROUNDS} random packets, {responses} responses");

    // Each request was counted exactly once.
    let text = edge.metrics.render().unwrap();
    let counted: usize = text
        .lines()
        .filter(|line| {
            line.starts_with("binnacle_queries_total")
                || line.starts_with("binnacle_requests_rejected_total")
        })
        .filter_map(|line| line.rsplit(' ').next()?.parse::<usize>().ok())
        .sum();
    assert_eq!(counted, count);
}
