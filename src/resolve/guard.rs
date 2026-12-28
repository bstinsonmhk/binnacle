//! Limits on what one client query may make us send, and failover between the
//! servers of a zone.
//!
//! Hickory's own limits do not hold when it validates, and none of its timeouts
//! can be configured. Every upstream request passes through the connection
//! handle, though, so [`Guard`] wraps that:
//!
//! - It counts requests against [`MAX_UPSTREAM_QUERIES`].
//! - It gives each server [`SERVER_TIMEOUT`] instead of 5 seconds. Hickory allows
//!   5 seconds for *all* servers of a zone, so one silent server would use up the
//!   whole allowance and the healthy one would never be asked.
//! - It passes over servers that were silent a moment ago, unless there is no
//!   other. Hickory ranks servers by speed but books every NXDOMAIN and NODATA as
//!   a failure, so a healthy server soon ranks no better than a dead one.
//! - It reports a server that refuses or fails as unreachable. Hickory ends the
//!   lookup on REFUSED and similar codes even if other servers are left.
//! - It drops replies with more than [`MAX_REPLY_RECORDS`] records.
//!
//! It also notes what went wrong in [`Usage`], because Hickory flattens most
//! errors to text before we see them.

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::IpAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use futures_util::{
    FutureExt, StreamExt,
    future::BoxFuture,
    stream::{self, BoxStream},
};
use hickory_proto::{
    op::{DnsRequest, DnsResponse, ResponseCode},
    rr::{Name, RecordType},
};
use hickory_resolver::{
    ConnectionProvider, PoolContext,
    config::ConnectionConfig,
    net::{NetError, xfer::DnsHandle},
};
use tokio::time::timeout;

/// Requests to name servers that one client query may cause.
///
/// A request is what Hickory sends to one server over one transport. Over UDP it
/// is retransmitted at most twice if there is no reply.
pub(super) const MAX_UPSTREAM_QUERIES: u32 = 128;

/// Records in one upstream reply, over all sections. Validation work grows with
/// this number and is not interruptible, so a deadline alone does not bound it.
pub(super) const MAX_REPLY_RECORDS: usize = 500;

/// How long one server may take to accept a connection, and again to answer.
pub(super) const SERVER_TIMEOUT: Duration = Duration::from_millis(1500);

/// How long to pass over a server that did not answer.
const SUSPICION: Duration = Duration::from_secs(60);

/// Silent servers to remember.
const MAX_SUSPECTS: usize = 1_024;

/// Servers that recently did not answer, and when.
#[derive(Debug, Default)]
struct Suspects(Mutex<HashMap<IpAddr, Instant>>);

impl Suspects {
    fn contains(&self, server: IpAddr) -> bool {
        let suspects = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let silent = suspects.get(&server);
        silent.is_some_and(|silent| silent.elapsed() < SUSPICION)
    }

    /// The first silence counts, so that suspicion ends even if the server is
    /// asked all the time.
    fn silent(&self, server: IpAddr) {
        let mut suspects = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        suspects.retain(|_, silent| silent.elapsed() < SUSPICION);
        if suspects.len() < MAX_SUSPECTS {
            suspects.entry(server).or_insert_with(Instant::now);
        }
    }

    fn answered(&self, server: IpAddr) {
        let mut suspects = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        suspects.remove(&server);
    }
}

tokio::task_local! {
    /// The client query on whose behalf the current task sends.
    static CURRENT: Arc<Usage>;
}

/// What one client query has cost, and what went wrong along the way.
///
/// Hickory lets two client queries share one identical upstream request. It is
/// charged to whichever sent it, and only that one sees the trouble noted here.
#[derive(Debug, Default)]
pub(super) struct Usage {
    queries: AtomicU32,
    over_budget: AtomicBool,
    oversized: AtomicBool,
    timed_out: AtomicBool,
    /// Whether a silent server was passed over.
    skipped: AtomicBool,
    /// Whether to ask silent servers all the same.
    patient: AtomicBool,
    /// The last failure code a server returned. 0 (NOERROR) means none.
    failure_code: AtomicU16,
    /// Names that a server answered with a CNAME.
    aliases: Mutex<Vec<Name>>,
}

impl Usage {
    /// Runs `resolution`, charging what it sends to `self`.
    pub(super) async fn track<F: Future>(self: &Arc<Self>, resolution: F) -> F::Output {
        CURRENT.scope(self.clone(), resolution).await
    }

    /// Requests sent so far.
    pub(super) fn queries(&self) -> u32 {
        self.queries.load(Relaxed).min(MAX_UPSTREAM_QUERIES)
    }

    /// Whether a request was refused because the budget was spent.
    pub(super) fn over_budget(&self) -> bool {
        self.over_budget.load(Relaxed)
    }

    /// Whether a reply was dropped for having too many records.
    pub(super) fn oversized(&self) -> bool {
        self.oversized.load(Relaxed)
    }

    /// Whether a server did not answer in time.
    pub(super) fn timed_out(&self) -> bool {
        self.timed_out.load(Relaxed)
    }

    /// Whether a silent server was passed over. If so, it is asked from now on.
    pub(super) fn insist(&self) -> bool {
        self.patient.store(true, Relaxed);
        self.skipped.swap(false, Relaxed)
    }

    fn passes_over(&self, server: IpAddr, suspects: &Suspects) -> bool {
        let skip = !self.patient.load(Relaxed) && suspects.contains(server);
        if skip {
            self.skipped.store(true, Relaxed);
        }
        skip
    }

    /// The last failure code a server returned.
    pub(super) fn failure_code(&self) -> Option<ResponseCode> {
        match self.failure_code.load(Relaxed) {
            0 => None,
            code => Some(code.into()),
        }
    }

    /// Whether a server answered a question about `name` with a CNAME.
    pub(super) fn saw_alias(&self, name: &Name) -> bool {
        let aliases = self.aliases.lock().unwrap_or_else(PoisonError::into_inner);
        aliases.contains(name)
    }

    fn charge(&self) -> bool {
        let charged = self.queries.fetch_add(1, Relaxed) < MAX_UPSTREAM_QUERIES;
        if !charged {
            self.over_budget.store(true, Relaxed);
        }
        charged
    }

    /// Decides whether a server's reply is usable.
    ///
    /// The kind of error matters. The pool tries the next server only after a
    /// transport error, and then also ranks this one lower.
    fn inspect(&self, response: DnsResponse) -> Result<DnsResponse, NetError> {
        let code = response.response_code;
        if !matches!(code, ResponseCode::NoError | ResponseCode::NXDomain) {
            self.failure_code.store(code.into(), Relaxed);
            return Err(unusable(format!("name server returned {code}")));
        }
        // A server that does not serve the zone may refer us back to the root.
        // The root servers themselves only ever refer downwards.
        let refers_to_root = code == ResponseCode::NoError
            && response.answers.is_empty()
            && response
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::NS && record.name.is_root());
        if refers_to_root {
            return Err(unusable("name server refers back to the root".to_owned()));
        }
        // Another server would send the same data, so this error ends the lookup.
        let records =
            response.answers.len() + response.authorities.len() + response.additionals.len();
        if records > MAX_REPLY_RECORDS {
            self.oversized.store(true, Relaxed);
            return Err(NetError::Message("upstream reply has too many records"));
        }
        if let Some(query) = response.queries.first() {
            let is_alias = response.answers.iter().any(|record| {
                record.record_type() == RecordType::CNAME && record.name == *query.name()
            });
            if is_alias {
                let mut aliases = self.aliases.lock().unwrap_or_else(PoisonError::into_inner);
                aliases.push(query.name().clone());
            }
        }
        Ok(response)
    }
}

/// A transport error, so that the pool moves on to the next server.
fn unusable(reason: String) -> NetError {
    NetError::from(io::Error::other(reason))
}

/// Applies the limits to every connection that `P` makes.
#[derive(Clone)]
pub(super) struct Guard<P> {
    provider: P,
    suspects: Arc<Suspects>,
}

impl<P> Guard<P> {
    pub(super) fn new(provider: P) -> Self {
        Self {
            provider,
            suspects: Arc::default(),
        }
    }
}

impl<P: ConnectionProvider> ConnectionProvider for Guard<P> {
    type Conn = GuardedConnection<P::Conn>;
    type FutureConn = BoxFuture<'static, Result<Self::Conn, NetError>>;
    type RuntimeProvider = P::RuntimeProvider;

    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        context: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        let connecting = self.provider.new_connection(ip, config, context)?;
        let suspects = self.suspects.clone();
        Ok(async move {
            // Checked here too, because a connection may be all there is to wait for.
            let skip = |usage: &Arc<Usage>| usage.passes_over(ip, &suspects);
            if CURRENT.try_with(skip).unwrap_or(false) {
                return Err(NetError::Timeout);
            }
            match timeout(SERVER_TIMEOUT, connecting).await {
                Ok(connection) => Ok(GuardedConnection {
                    connection: connection?,
                    server: ip,
                    suspects,
                }),
                Err(_) => {
                    suspects.silent(ip);
                    let _ = CURRENT.try_with(|usage| usage.timed_out.store(true, Relaxed));
                    Err(NetError::Timeout)
                }
            }
        }
        .boxed())
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        self.provider.runtime_provider()
    }
}

/// A connection whose requests are counted, timed and inspected.
#[derive(Clone)]
pub(super) struct GuardedConnection<H> {
    connection: H,
    server: IpAddr,
    suspects: Arc<Suspects>,
}

impl<H: DnsHandle> DnsHandle for GuardedConnection<H> {
    type Response = BoxStream<'static, Result<DnsResponse, NetError>>;
    type Runtime = H::Runtime;

    fn send(&self, request: DnsRequest) -> Self::Response {
        // Not transport errors: trying more servers cannot help, and they are
        // not to blame.
        let Ok(usage) = CURRENT.try_with(Arc::clone) else {
            return fail("upstream request outside a client query");
        };
        // As if it had timed out again: the pool moves on to the next server.
        if usage.passes_over(self.server, &self.suspects) {
            return stream::once(async { Err(NetError::Timeout) }).boxed();
        }
        if !usage.charge() {
            return fail("upstream query budget is spent");
        }
        let mut replies = self.connection.send(request);
        let (server, suspects) = (self.server, self.suspects.clone());
        stream::once(async move {
            match timeout(SERVER_TIMEOUT, replies.next()).await {
                Ok(Some(Ok(response))) => {
                    suspects.answered(server);
                    usage.inspect(response)
                }
                Ok(Some(Err(NetError::Timeout))) | Err(_) => {
                    suspects.silent(server);
                    usage.timed_out.store(true, Relaxed);
                    Err(NetError::Timeout)
                }
                Ok(Some(Err(error))) => Err(error),
                Ok(None) => Err(NetError::ConnectionClosed),
            }
        })
        .boxed()
    }
}

fn fail(reason: &'static str) -> BoxStream<'static, Result<DnsResponse, NetError>> {
    stream::once(async move { Err(NetError::Message(reason)) }).boxed()
}
