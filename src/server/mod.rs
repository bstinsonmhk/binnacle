//! The DNS listeners, and the edge between wire messages and the pipeline.
//!
//! `hickory-server` owns the sockets and parses requests. [`DnsHandler`] turns a
//! request into a [`QueryContext`], runs the pipeline, and turns the [`Reply`]
//! into a response.
//!
//! # Still to do at this edge
//!
//! The rest of the code relies on this module for these, and none is done yet:
//!
//! - Remove DNSSEC records the client did not ask for: a [`Reply`] carries them
//!   regardless of DO.
//! - Set AD when the reply is [`Secure`](crate::dns::DnssecStatus::Secure) and
//!   the client set DO or AD (RFC 6840 section 5.8).
//! - Decide on questions with a class other than IN, and types that should not
//!   be recursed (AXFR, IXFR, ANY).
//! - Reject EDNS versions above 0 with BADVERS (RFC 6891 section 6.1.3).
//! - Count requests rejected before the pipeline. Those Hickory rejects while
//!   parsing never reach [`DnsHandler`] at all.
//! - Bound the work: Hickory spawns a task per UDP packet and per TCP connection
//!   with no upper limit.
//! - Finish queries in flight at shutdown: Hickory aborts them.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use hickory_proto::op::{Edns, Metadata, OpCode, ResponseCode};
use hickory_server::{
    Server,
    net::{NetError, runtime::Time, xfer::Protocol},
    server::{Request, RequestHandler, ResponseHandler, ResponseInfo},
    zone_handler::MessageResponseBuilder,
};
use tokio::net::{TcpListener, UdpSocket};

use crate::{
    dns::{QueryFlags, Question, Reply},
    metrics::Metrics,
    pipeline::{Pipeline, QueryContext, Transport},
};

/// How long an idle TCP connection is kept open.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// How many responses may queue on one TCP connection.
const TCP_RESPONSE_BUFFER: usize = 32;

/// The largest UDP response we send and advertise, chosen to avoid IP
/// fragmentation (DNS Flag Day 2020).
const MAX_UDP_PAYLOAD: u16 = 1232;

/// How many times to look for a port that is free on both UDP and TCP when the
/// configuration asks for any port.
const PORT_ATTEMPTS: usize = 16;

/// One listen address, bound on both transports.
#[derive(Debug)]
pub struct DnsSockets {
    udp: UdpSocket,
    tcp: TcpListener,
    address: SocketAddr,
}

impl DnsSockets {
    /// Binds UDP and TCP to the same address and port.
    ///
    /// Port 0 picks one port that is free on both, because clients retry a
    /// truncated UDP answer over TCP on the same port.
    pub async fn bind(address: SocketAddr) -> io::Result<Self> {
        let attempts = if address.port() == 0 {
            PORT_ATTEMPTS
        } else {
            1
        };
        let mut attempt = 1;
        loop {
            let tcp = TcpListener::bind(address).await?;
            let bound = tcp.local_addr()?;
            match UdpSocket::bind(bound).await {
                Ok(udp) => {
                    return Ok(Self {
                        udp,
                        tcp,
                        address: bound,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse && attempt < attempts => {
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// The address actually bound.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

/// The running DNS listeners.
pub struct DnsServer {
    server: Server<DnsHandler>,
}

impl DnsServer {
    /// Starts answering on the given sockets.
    pub fn start(sockets: Vec<DnsSockets>, handler: DnsHandler) -> Self {
        let mut server = Server::new(handler);
        for DnsSockets { udp, tcp, .. } in sockets {
            server.register_socket(udp);
            server.register_listener(tcp, TCP_IDLE_TIMEOUT, TCP_RESPONSE_BUFFER);
        }
        Self { server }
    }

    /// Waits until every listener has stopped. Without a call to
    /// [`stop`](Self::stop) that means they failed.
    pub async fn wait(&mut self) -> Result<(), NetError> {
        self.server.block_until_done().await
    }

    /// Stops accepting queries and waits for the listeners to end.
    pub async fn stop(&mut self) -> Result<(), NetError> {
        self.server.shutdown_gracefully().await
    }
}

/// Answers parsed requests from the pipeline.
pub struct DnsHandler {
    pipeline: Arc<Pipeline>,
    metrics: Arc<Metrics>,
}

impl DnsHandler {
    /// Creates a handler that answers from `pipeline` and reports to `metrics`.
    pub fn new(pipeline: Arc<Pipeline>, metrics: Arc<Metrics>) -> Self {
        Self { pipeline, metrics }
    }

    async fn answer(&self, request: &Request) -> Reply {
        if request.metadata.op_code != OpCode::Query {
            return Reply::empty(ResponseCode::NotImp);
        }
        let [query] = request.queries.queries() else {
            return Reply::empty(ResponseCode::FormErr);
        };
        let context = QueryContext::new(
            request.src().ip(),
            match request.protocol() {
                Protocol::Udp => Transport::Udp,
                _ => Transport::Tcp,
            },
            Question {
                name: query.name().clone(),
                record_type: query.query_type(),
                class: query.query_class(),
            },
            QueryFlags {
                dnssec_ok: request
                    .edns
                    .as_ref()
                    .is_some_and(|edns| edns.flags().dnssec_ok),
                checking_disabled: request.metadata.checking_disabled,
                authentic_data: request.metadata.authentic_data,
                recursion_desired: request.metadata.recursion_desired,
            },
        );
        let (reply, record) = self.pipeline.run(context).await;
        // Before sending, so that a client holding an answer can rely on the
        // metrics including it.
        self.metrics.observe(&record);
        reply
    }
}

#[async_trait::async_trait]
impl RequestHandler for DnsHandler {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let reply = self.answer(request).await;

        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.response_code = reply.response_code;
        metadata.authoritative = reply.authoritative;
        metadata.recursion_available = true;

        // Hickory truncates a UDP response to the payload size in the response's
        // own EDNS record, so this must not exceed what the client can take.
        let edns = request.edns.as_ref().map(|request_edns| {
            let mut edns = Edns::new();
            edns.set_max_payload(request.max_payload().min(MAX_UDP_PAYLOAD));
            edns.set_dnssec_ok(request_edns.flags().dnssec_ok);
            edns
        });

        let response = MessageResponseBuilder::new(&request.queries, edns.as_ref()).build(
            metadata,
            &reply.answers,
            &reply.authorities,
            [],
            [],
        );
        match response_handle.send_response(response).await {
            Ok(info) => info,
            Err(error) => {
                tracing::debug!(%error, client = %request.src(), "cannot send response");
                hickory_proto::op::Header {
                    metadata,
                    counts: Default::default(),
                }
                .into()
            }
        }
    }
}
