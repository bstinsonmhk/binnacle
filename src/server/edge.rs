//! From the bytes of a request to the bytes of its response.
//!
//! Every transport uses [`Edge::respond`], so the rules here hold for all of
//! them, and one test can feed it whatever a network might.

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use hickory_proto::{
    ProtoError,
    op::{
        Edns, Header, HeaderCounts, Message, MessageType, Metadata, OpCode, ResponseCode,
        emit_message_parts,
    },
    rr::{
        DNSClass, LowerName, RData, Record, RecordType,
        rdata::{HINFO, opt::EdnsOption},
    },
    serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder},
};

use super::AccessList;
use crate::{
    dns::{DnssecStatus, ExtendedError, QueryFlags, Question, Reply},
    metrics::{Metrics, Rejection},
    pipeline::{Pipeline, QueryContext, Transport},
    querylog::{NoSink, QuerySink},
};

/// The largest UDP message we send, and what we tell clients we can receive.
/// Avoids IP fragmentation (DNS Flag Day 2020).
const MAX_UDP_PAYLOAD: u16 = 1232;

/// The largest UDP message for a client that does not say what it can take
/// (RFC 1035 section 4.2.1), and the least anybody can say (RFC 6891).
const MIN_UDP_PAYLOAD: u16 = 512;

/// Where the AD bit is in a message (RFC 4035 section 3).
const AD_BYTE: usize = 3;
const AD_BIT: u8 = 0b0010_0000;

/// The option code of Extended DNS Errors (RFC 8914).
const EXTENDED_ERROR_OPTION: u16 = 15;

/// How much larger than a request with EDNS its refusal may be: the size of an
/// Extended DNS Error. Without EDNS it may not be larger at all.
const REFUSAL_GROWTH: usize = 6;

/// How long clients may keep our answer to an ANY query, in seconds.
const ANY_TTL: u32 = 3600;

/// Decides what a request deserves and writes the response.
pub struct Edge {
    access: AccessList,
    pipeline: Arc<Pipeline>,
    metrics: Arc<Metrics>,
    log: Arc<dyn QuerySink>,
    refusal_logged: AtomicBool,
}

impl Edge {
    /// Creates the edge in front of `pipeline`.
    pub fn new(access: AccessList, pipeline: Arc<Pipeline>, metrics: Arc<Metrics>) -> Self {
        Self {
            access,
            pipeline,
            metrics,
            log: Arc::new(NoSink),
            refusal_logged: AtomicBool::new(false),
        }
    }

    /// Hands every finished query to `log` as well.
    pub fn with_query_sink(mut self, log: Arc<dyn QuerySink>) -> Self {
        self.log = log;
        self
    }

    /// The metrics that rejected requests are counted in.
    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    /// Whether this client may use the server. Says so once in the log if not,
    /// because "DNS does not work" has many causes and this one is ours.
    pub fn allows(&self, client: IpAddr) -> bool {
        let allowed = self.access.allows(client);
        if !allowed {
            tracing::debug!(%client, "refused: not in an allowed network");
            if !self.refusal_logged.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "refused a client that is not in an allowed network; if it is one of \
                     yours, add its network with --allow-client. Refusals are counted in the \
                     metrics, and logged with the address at debug level"
                );
            }
        }
        allowed
    }

    /// Answers one request from the client at the other end of the socket.
    /// `None` means that nothing should be sent.
    pub async fn respond(
        &self,
        request: &[u8],
        peer: SocketAddr,
        transport: Transport,
    ) -> Option<Vec<u8>> {
        self.respond_to(request, peer.ip(), peer.ip(), transport)
            .await
    }

    /// The same for a client whose request somebody else passes on. `peer` is who did,
    /// and has to be trusted to tell the truth about `client`.
    ///
    /// Every request is counted once in the metrics: as a query if it reached the
    /// pipeline, as rejected if not.
    pub async fn respond_to(
        &self,
        request: &[u8],
        client: IpAddr,
        peer: IpAddr,
        transport: Transport,
    ) -> Option<Vec<u8>> {
        // Shorter than a header: there is not even an id to reply to.
        let request_size = request.len();
        let Ok(header) = Header::read(&mut BinDecoder::new(request)) else {
            self.metrics.reject(Rejection::Malformed);
            return None;
        };
        // Replying to responses would let two servers talk to each other forever.
        if header.metadata.message_type == MessageType::Response {
            self.metrics.reject(Rejection::NotAQuery);
            return None;
        }
        let allowed = self.allows(client);
        let request = match Message::from_vec(request) {
            Ok(request) if allowed => request,
            // Refusing out loud is safe, because a refusal is hardly larger than
            // the request and so is useless for amplification. Silence would cost
            // a misconfigured device a timeout per query and leave its owner
            // without a clue.
            Ok(request) if request.queries.len() == 1 => {
                self.metrics.reject(Rejection::ClientNotAllowed);
                let reply =
                    Reply::empty(ResponseCode::Refused).with_error(ExtendedError::Prohibited);
                // A name can end in a pointer into the header, and is longer once
                // it is written out. No real client does that, so it can do
                // without its question.
                let growth = if request.edns.is_some() {
                    REFUSAL_GROWTH
                } else {
                    0
                };
                return write(&request, &reply, transport, Recursion::Denied)
                    .filter(|response| response.len() <= request_size + growth)
                    .or_else(|| {
                        let denied = Recursion::Denied;
                        header_only(&header.metadata, ResponseCode::Refused, denied)
                    });
            }
            Ok(_) => {
                self.metrics.reject(Rejection::ClientNotAllowed);
                return None;
            }
            Err(error) => {
                self.metrics.reject(Rejection::Malformed);
                tracing::debug!(%client, %error, "malformed request");
                return allowed
                    .then(|| {
                        header_only(
                            &header.metadata,
                            ResponseCode::FormErr,
                            Recursion::Available,
                        )
                    })
                    .flatten();
            }
        };

        let answered = match screen(&request) {
            Ok(question) => {
                let flags = query_flags(&request);
                let context =
                    QueryContext::new(client, transport, question, flags).passed_on_by(peer);
                if flags.recursion_desired {
                    Ok(self.pipeline.run(context).await)
                } else {
                    self.pipeline.run_local(context).ok_or_else(no_recursion)
                }
            }
            Err(rejected) => Err(rejected),
        };
        let reply = match answered {
            Ok((reply, record)) => {
                // Before sending, so that a client holding an answer can rely on
                // the metrics including it.
                self.metrics.observe(&record);
                self.log.record(record);
                reply
            }
            Err((rejection, reply)) => {
                self.metrics.reject(rejection);
                reply
            }
        };
        write(&request, &reply, transport, Recursion::Available)
    }
}

/// Finds the question, or the reason not to look at it any further.
fn screen(request: &Message) -> Result<Question, (Rejection, Reply)> {
    let refuse = |rejection, error| {
        let reply = Reply::empty(ResponseCode::Refused).with_error(error);
        Err((rejection, reply))
    };

    if request.metadata.op_code != OpCode::Query {
        return Err((Rejection::OpCode, Reply::empty(ResponseCode::NotImp)));
    }
    if request.edns.as_ref().is_some_and(|edns| edns.version() > 0) {
        return Err((Rejection::EdnsVersion, Reply::empty(ResponseCode::BADVERS)));
    }
    let [query] = request.queries.as_slice() else {
        return Err((Rejection::Malformed, Reply::empty(ResponseCode::FormErr)));
    };
    if query.query_class() != DNSClass::IN {
        return refuse(Rejection::Class, ExtendedError::NotSupported);
    }
    if is_meta_type(query.query_type()) {
        return refuse(Rejection::RecordType, ExtendedError::NotSupported);
    }
    // The same for every name, so a local one is no reason to look closer.
    if query.query_type() == RecordType::ANY && !request.metadata.recursion_desired {
        return Err(no_recursion());
    }
    if query.query_type() == RecordType::ANY {
        // RFC 8482 section 4.2: one made-up record that no other query returns.
        let hinfo = HINFO::new("RFC8482".to_owned(), String::new());
        let mut reply = Reply::empty(ResponseCode::NoError);
        reply.answers.push(Record::from_rdata(
            query.name().clone(),
            ANY_TTL,
            RData::HINFO(hinfo),
        ));
        return Err((Rejection::Any, reply));
    }
    Ok(Question {
        name: LowerName::new(query.name()),
        record_type: query.query_type(),
        class: query.query_class(),
    })
}

/// For other names than the local ones we only recurse, and what is in the cache is
/// nobody's business.
fn no_recursion() -> (Rejection, Reply) {
    let reply = Reply::empty(ResponseCode::Refused).with_error(ExtendedError::NotAuthoritative);
    (Rejection::NoRecursion, reply)
}

/// Types that are not data in a zone but requests to do something, such as a zone
/// transfer (RFC 6895 section 3.1). ANY is one, and is handled separately.
fn is_meta_type(record_type: RecordType) -> bool {
    record_type != RecordType::ANY && matches!(u16::from(record_type), 0 | 41 | 128..=255)
}

fn query_flags(request: &Message) -> QueryFlags {
    QueryFlags {
        dnssec_ok: wants_dnssec(request),
        checking_disabled: request.metadata.checking_disabled,
        authentic_data: request.metadata.authentic_data,
        recursion_desired: request.metadata.recursion_desired,
    }
}

/// Whether the client set DO.
fn wants_dnssec(request: &Message) -> bool {
    request
        .edns
        .as_ref()
        .is_some_and(|edns| edns.flags().dnssec_ok)
}

/// Whether to tell the client that we recurse. Refused clients are told that we
/// do not, which is true for them and what scans for open resolvers look at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Recursion {
    Available,
    Denied,
}

/// Writes the response to a request that could be read.
fn write(
    request: &Message,
    reply: &Reply,
    transport: Transport,
    recursion: Recursion,
) -> Option<Vec<u8>> {
    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.response_code = reply.response_code;
    metadata.authoritative = reply.authoritative;
    metadata.recursion_available = recursion == Recursion::Available;
    // RFC 6840 section 5.8.
    metadata.authentic_data = reply.dnssec == DnssecStatus::Secure
        && matches!(
            reply.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        )
        && (wants_dnssec(request) || request.metadata.authentic_data);

    // A response has EDNS exactly when the request does (RFC 6891 section 6.1.1).
    let edns = request.edns.as_ref().map(|_| {
        let mut edns = Edns::new();
        edns.set_max_payload(MAX_UDP_PAYLOAD);
        edns.set_dnssec_ok(wants_dnssec(request));
        if let Some(error) = reply.extended_error {
            let code = (error as u16).to_be_bytes().to_vec();
            edns.options_mut()
                .insert(EdnsOption::Unknown(EXTENDED_ERROR_OPTION, code));
        }
        edns
    });
    let limit = match (transport, &request.edns) {
        (Transport::Tcp | Transport::Dot | Transport::Doh, _) => u16::MAX,
        (Transport::Udp, None) => MIN_UDP_PAYLOAD,
        (Transport::Udp, Some(edns)) => edns.max_payload().clamp(MIN_UDP_PAYLOAD, MAX_UDP_PAYLOAD),
    };

    // The type asked for is never hidden (RFC 4035 section 3.2.1).
    let asked = request.queries.first().map(|query| query.query_type());
    let wanted = |record: &&Record| {
        wants_dnssec(request)
            || !is_dnssec_type(record.record_type())
            || Some(record.record_type()) == asked
    };

    let mut bytes = Vec::with_capacity(MIN_UDP_PAYLOAD.into());
    let mut encoder = BinEncoder::new(&mut bytes);
    encoder.set_max_size(limit);
    // Leaves out records that do not fit and sets TC. Room for EDNS is kept. The
    // records that do fit stay in, because some old clients (musl before 1.2.4)
    // never retry over TCP and make do with them.
    let result = emit_message_parts(
        &metadata,
        &mut request.queries.iter(),
        &mut reply.answers.iter().filter(wanted),
        &mut reply.authorities.iter().filter(wanted),
        &mut std::iter::empty::<&Record>(),
        edns.as_ref(),
        None,
        &mut encoder,
    );
    match result {
        Ok(header) => {
            // AD vouches for whole record sets, and what was cut off may leave
            // part of one. Clients that care ask again over TCP and get it there.
            if header.metadata.truncation
                && let Some(flags) = bytes.get_mut(AD_BYTE)
            {
                *flags &= !AD_BIT;
            }
            Some(bytes)
        }
        Err(error) => {
            tracing::debug!(%error, "cannot encode a response");
            header_only(
                &request.metadata,
                match reply.response_code {
                    ResponseCode::NoError | ResponseCode::NXDomain | ResponseCode::BADVERS => {
                        ResponseCode::ServFail
                    }
                    code => code,
                },
                recursion,
            )
        }
    }
}

/// Records that exist only for validation.
fn is_dnssec_type(record_type: RecordType) -> bool {
    matches!(
        record_type,
        RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
    )
}

/// Writes a response with nothing but a header.
fn header_only(
    request: &Metadata,
    response_code: ResponseCode,
    recursion: Recursion,
) -> Option<Vec<u8>> {
    let mut metadata = Metadata::response_from_request(request);
    metadata.response_code = response_code;
    metadata.recursion_available = recursion == Recursion::Available;
    let header = Header {
        metadata,
        counts: HeaderCounts::default(),
    };
    let encoded: Result<Vec<u8>, ProtoError> = header.to_bytes();
    encoded.ok()
}

#[cfg(test)]
mod tests;
