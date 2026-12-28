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
//! - It ends the question at replies with more than [`MAX_REPLY_RECORDS`] records,
//!   and at names with more than [`MAX_ZONE_DEPTH`] zones above them.
//! - It removes records that would send validation astray, see [`prune`].
//! - It asks about long names in fewer steps than Hickory, see [`super::walk`].
//! - It accepts odd replies only if nothing better is to be had, see
//!   [`Usage::try_again`].
//!
//! It also notes what went wrong in [`Usage`], because Hickory flattens most
//! errors to text before we see them.

use std::{
    collections::HashMap,
    fmt,
    future::Future,
    io,
    net::IpAddr,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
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
    op::{DnsRequest, DnsResponse, Message, Query, ResponseCode},
    rr::{Name, Record, RecordType},
};
use hickory_resolver::{
    ConnectionProvider, PoolContext,
    config::ConnectionConfig,
    net::{NetError, xfer::DnsHandle},
};
use tokio::{sync::Notify, time::timeout};

use super::{
    denial::signature,
    walk::{Settled, Walk},
};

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

/// Zones on the way to one name whose DS or DNSKEY records one question may fetch.
///
/// Hickory validates by calling itself: from a zone's key to its DS record, to the
/// parent's key, and so on up. Each zone adds two levels, all on the stack at once.
/// It stops at 26, but reports that as a failed lookup, which it does not remember
/// and so runs into again for every record on every level: exponential work from a
/// few replies. This limit ends the question before that. Names on the internet
/// have up to seven signed zones above them (IPv6 reverse names).
const MAX_ZONE_DEPTH: usize = 10;

/// Servers and zones to remember. Bounds memory.
const MAX_REMEMBERED: usize = 1_024;

/// Records in a referral worth remembering.
const MAX_REFERRAL_RECORDS: usize = 40;

/// What we learned about name servers, over all questions.
#[derive(Debug, Default)]
struct Memory {
    /// Servers that did not answer, and when they were first silent.
    silent: Mutex<HashMap<IpAddr, Instant>>,
    /// What the parent said about a zone's name servers, and when.
    referrals: Mutex<HashMap<Name, (Instant, DnsResponse)>>,
}

impl Memory {
    fn is_silent(&self, server: IpAddr) -> bool {
        let since = locked(&self.silent).get(&server).copied();
        since.is_some_and(|since| since.elapsed() < SUSPICION)
    }

    /// The first silence counts, so that suspicion ends even if the server is
    /// asked all the time.
    fn silent(&self, server: IpAddr) {
        let mut silent = locked(&self.silent);
        silent.retain(|_, since| since.elapsed() < SUSPICION);
        if silent.len() < MAX_REMEMBERED {
            silent.entry(server).or_insert_with(Instant::now);
        }
    }

    fn answered(&self, server: IpAddr) {
        locked(&self.silent).remove(&server);
    }

    /// Remembers a referral to `zone`, if `response` is one.
    ///
    /// `zone` must be the name that was asked for, or on the way from there to a
    /// longer one: a server is asked for a zone's name servers only if it is
    /// responsible for the parent or the zone itself.
    fn learn(&self, zone: &Name, response: &DnsResponse) {
        let is_referral = !response.authoritative
            && count(response) <= MAX_REFERRAL_RECORDS
            && (response.authorities.iter()).any(|record| is_ns_of(record, zone));
        if !is_referral {
            return;
        }
        let mut referrals = locked(&self.referrals);
        let zone = zone.to_lowercase();
        if referrals.len() >= MAX_REMEMBERED && !referrals.contains_key(&zone) {
            referrals.retain(|_, (since, referral)| remaining_ttl(*since, referral) > 0);
            if let Some(any) = referrals.keys().next().cloned()
                && referrals.len() >= MAX_REMEMBERED
            {
                referrals.remove(&any);
            }
        }
        referrals.insert(zone, (Instant::now(), response.clone()));
    }

    /// The parent's answer to a question about a zone's name servers.
    fn referral(&self, question: &Query) -> Option<DnsResponse> {
        if question.query_type() != RecordType::NS {
            return None;
        }
        let referrals = locked(&self.referrals);
        let (since, referral) = referrals.get(&question.name().to_lowercase())?;
        let ttl = remaining_ttl(*since, referral);
        if ttl == 0 {
            return None;
        }
        let mut referral = referral.clone();
        referral.queries = vec![question.clone()];
        let message: &mut Message = &mut referral;
        for section in [&mut message.authorities, &mut message.additionals] {
            for record in section {
                record.ttl = record.ttl.min(ttl);
            }
        }
        Some(referral)
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Seconds for which the name servers in a referral are still valid.
fn remaining_ttl(since: Instant, referral: &DnsResponse) -> u32 {
    let servers = referral.authorities.iter();
    let servers = servers.filter(|record| record.record_type() == RecordType::NS);
    let ttl = servers.map(|record| record.ttl).min().unwrap_or(0);
    let age = u32::try_from(since.elapsed().as_secs()).unwrap_or(u32::MAX);
    ttl.saturating_sub(age)
}

fn is_ns_of(record: &Record, zone: &Name) -> bool {
    record.record_type() == RecordType::NS && record.name == *zone
}

fn count(response: &DnsResponse) -> usize {
    response.answers.len() + response.authorities.len() + response.additionals.len()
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
    /// The limit that ended this query.
    exceeded: OnceLock<&'static str>,
    stop: Notify,
    timed_out: AtomicBool,
    /// Whether something was refused that the second attempt accepts.
    held_back: AtomicBool,
    second_attempt: AtomicBool,
    /// The last failure code a server returned. 0 (NOERROR) means none.
    failure_code: AtomicU16,
    /// Names that a server answered with a CNAME.
    aliases: Mutex<Vec<Name>>,
    /// Zones whose DS or DNSKEY records were asked for.
    secured: Mutex<Vec<Name>>,
    walk: Mutex<Walk>,
}

impl Usage {
    /// Runs `resolution`, charging what it sends to `self`. `None` if it hit a
    /// limit, which ends it at once: Hickory by itself would carry on.
    pub(super) async fn track<F: Future>(self: &Arc<Self>, resolution: F) -> Option<F::Output> {
        if self.exceeded().is_some() {
            return None;
        }
        CURRENT
            .scope(self.clone(), async {
                tokio::select! {
                    biased;
                    () = self.stop.notified() => None,
                    output = resolution => Some(output),
                }
            })
            .await
    }

    /// Requests sent so far.
    pub(super) fn queries(&self) -> u32 {
        self.queries.load(Relaxed).min(MAX_UPSTREAM_QUERIES)
    }

    /// The limit that ended this query, if one did.
    pub(super) fn exceeded(&self) -> Option<&'static str> {
        self.exceeded.get().copied()
    }

    /// Whether a server did not answer in time.
    pub(super) fn timed_out(&self) -> bool {
        self.timed_out.load(Relaxed)
    }

    /// Starts a second attempt after a failure, if it could go better.
    ///
    /// The first attempt goes to another server whenever something is odd. The
    /// second makes the best of what the servers have to offer:
    ///
    /// - Servers that were silent recently are asked all the same.
    /// - A server that rejects EDNS is asked again without it.
    /// - An empty reply that claims no authority counts as "no such records".
    /// - So does refusing to list name servers or DS records. Servers may have a
    ///   zone but not its parent, and refuse questions about what is in between.
    ///
    /// None of this weakens validation, which sees the result as it would any
    /// other reply.
    pub(super) fn try_again(&self) -> bool {
        self.exceeded().is_none()
            && self.held_back.load(Relaxed)
            && !self.second_attempt.swap(true, Relaxed)
    }

    /// Whether to put up with something odd. If not, notes that it was an option.
    fn tolerates(&self) -> bool {
        let tolerates = self.second_attempt.load(Relaxed);
        if !tolerates {
            self.held_back.store(true, Relaxed);
        }
        tolerates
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
        locked(&self.aliases).contains(name)
    }

    /// Notes which name is about to be asked for.
    pub(super) fn head_for(&self, name: &Name) {
        locked(&self.walk).head_for(name);
    }

    /// The reply to a question about a zone's name servers, if we can tell without
    /// asking.
    fn settled(&self, question: &Query, memory: &Memory) -> Option<DnsResponse> {
        if question.query_type() != RecordType::NS {
            return None;
        }
        let settled = locked(&self.walk).settled(question.name())?;
        match settled {
            Settled::Cut => memory.referral(question),
            Settled::NoCut => {
                let mut nothing = Message::query().into_response();
                nothing.queries = vec![question.clone()];
                DnsResponse::from_message(nothing).ok()
            }
        }
    }

    /// Counts a request against the limits.
    fn charge(&self, question: &Query) -> Result<(), &'static str> {
        if self.queries.fetch_add(1, Relaxed) >= MAX_UPSTREAM_QUERIES {
            return Err("upstream queries");
        }
        if matches!(question.query_type(), RecordType::DS | RecordType::DNSKEY) {
            let zone = question.name();
            let mut secured = locked(&self.secured);
            if !secured.contains(zone) {
                secured.push(zone.clone());
            }
            let on_the_way = secured.iter();
            let on_the_way = on_the_way.filter(|other| other.zone_of(zone) || zone.zone_of(other));
            if on_the_way.count() > MAX_ZONE_DEPTH {
                return Err("nested zones");
            }
        }
        Ok(())
    }

    /// Ends the client query because of `limit`.
    async fn exceed(&self, limit: &'static str) -> NetError {
        let _ = self.exceeded.set(limit);
        self.stop.notify_one();
        // Control has to get back to `track`. Others who share this request go on
        // with the error, which is not a transport error: asking more servers
        // cannot help, and they are not to blame.
        tokio::task::yield_now().await;
        NetError::Message("a limit was exceeded")
    }

    /// Decides whether a server's reply is usable.
    ///
    /// The kind of error matters. The pool tries the next server only after a
    /// transport error, and then also ranks this one lower.
    async fn inspect(
        &self,
        question: &Query,
        mut response: DnsResponse,
        memory: &Memory,
    ) -> Result<DnsResponse, NetError> {
        // Another server would send the same data.
        if count(&response) > MAX_REPLY_RECORDS {
            return Err(self.exceed("records per reply").await);
        }
        if let Some(objection) = self.objection(&response) {
            if let Some(referral) = memory.referral(question) {
                return Ok(referral);
            }
            let is_about_cuts = matches!(question.query_type(), RecordType::NS | RecordType::DS);
            let is_bearable = is_about_cuts || matches!(objection, Objection::SaysNothing);
            if !is_bearable || !self.tolerates() {
                return Err(NetError::from(io::Error::other(objection.to_string())));
            }
            response.metadata.response_code = ResponseCode::NoError;
            response.authorities.clear();
            response.additionals.clear();
            return Ok(response);
        }
        if question.query_type() == RecordType::NS {
            memory.learn(question.name(), &response);
        }
        let is_alias = |record: &Record| {
            record.record_type() == RecordType::CNAME && record.name == *question.name()
        };
        if response.answers.iter().any(is_alias) {
            locked(&self.aliases).push(question.name().clone());
        }
        prune(question, &mut response);
        Ok(response)
    }

    /// What is wrong with a reply that a better server might not send.
    fn objection(&self, response: &DnsResponse) -> Option<Objection> {
        let code = response.response_code;
        if !matches!(code, ResponseCode::NoError | ResponseCode::NXDomain) {
            self.failure_code.store(code.into(), Relaxed);
            return Some(Objection::Fails(code));
        }
        if code == ResponseCode::NXDomain || !response.answers.is_empty() {
            return None;
        }
        // A server that does not serve the zone may refer us back to the root, or
        // say nothing. The root servers themselves only ever refer downwards.
        let refers_to_root = |record: &Record| is_ns_of(record, &Name::root());
        if response.authorities.iter().any(refers_to_root) {
            return Some(Objection::RefersToRoot);
        }
        let is_empty = response.authorities.is_empty() && !response.authoritative;
        (is_empty && !response.truncation).then_some(Objection::SaysNothing)
    }
}

/// Removes the random case that we put into the question (`case_randomization`).
///
/// The question is compared before we get here. But other names in a reply may be
/// compressed to a pointer into the question, also those inside of record data, and
/// so take on its case. Correcting the question in the raw message corrects just
/// those. Names that a server spells out keep the case that they have in the zone.
fn undo_random_case(response: DnsResponse) -> DnsResponse {
    const HEADER: usize = 12;

    let mut buffer = response.as_buffer().to_vec();
    let mut start = HEADER;
    let mut changed = false;
    while let Some(&length @ 1..=63) = buffer.get(start) {
        let end = start + 1 + usize::from(length);
        let Some(label) = buffer.get_mut(start + 1..end) else {
            break;
        };
        changed |= label.iter().any(u8::is_ascii_uppercase);
        label.make_ascii_lowercase();
        start = end;
    }
    if !changed {
        return response;
    }
    DnsResponse::from_buffer(buffer).unwrap_or(response)
}

/// Why another server might do better.
#[derive(Debug)]
enum Objection {
    /// An error code.
    Fails(ResponseCode),
    /// A referral to where we came from.
    RefersToRoot,
    /// Neither records nor a claim to know that there are none.
    SaysNothing,
}

impl fmt::Display for Objection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fails(code) => write!(formatter, "name server returned {code}"),
            Self::RefersToRoot => formatter.write_str("name server refers back to the root"),
            Self::SaysNothing => formatter.write_str("name server says nothing"),
        }
    }
}

/// Removes records that nobody needs but that Hickory would validate, each at the
/// price of further queries or of recursion.
///
/// Hickory validates whatever a reply contains by looking up more keys, and does
/// the same for the replies to those lookups. For that to end, each step has to
/// lead upwards. A DS record belongs to the parent zone, so only a zone above can
/// have signed the reply. A child zone's signature in there leads back to the
/// child's key, whose validation needs the same DS record, and so on in a circle.
fn prune(question: &Query, response: &mut DnsResponse) {
    let (name, kind) = (question.name(), question.query_type());
    let is_proof = |kind| matches!(kind, RecordType::NSEC | RecordType::NSEC3);
    if kind != RecordType::NS {
        // Only a referral needs addresses.
        response.additionals.clear();
        if !response.answers.is_empty() {
            response.authorities.retain(|record| {
                let kind = signature(record)
                    .map_or(record.record_type(), |signature| signature.type_covered);
                is_proof(kind) || kind == RecordType::SOA
            });
        }
    }
    if !matches!(kind, RecordType::DS | RecordType::DNSKEY) {
        return;
    }
    let may_sign = |signer: &Name| {
        signer.zone_of(name) && (kind == RecordType::DNSKEY || signer != name || name.is_root())
    };
    let message: &mut Message = response;
    for section in [&mut message.answers, &mut message.authorities] {
        section.retain(|record| {
            signature(record).is_none_or(|signature| may_sign(&signature.signer_name))
        });
        let signed: Vec<(Name, RecordType)> = section
            .iter()
            .filter_map(|record| Some((record.name.clone(), signature(record)?.type_covered)))
            .collect();
        // Unsigned records elsewhere would send Hickory looking for zones there.
        section.retain(|record| {
            let kind = record.record_type();
            let is_signed = || {
                signed
                    .iter()
                    .any(|(name, of)| *name == record.name && *of == kind)
            };
            kind == RecordType::RRSIG
                || record.name.zone_of(name)
                || (is_proof(kind) && is_signed())
        });
    }
}

/// Applies the limits to every connection that `P` makes.
#[derive(Clone)]
pub(super) struct Guard<P> {
    provider: P,
    memory: Arc<Memory>,
}

impl<P> Guard<P> {
    pub(super) fn new(provider: P) -> Self {
        Self {
            provider,
            memory: Arc::default(),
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
        let memory = self.memory.clone();
        Ok(async move {
            // Checked here too, because a connection may be all there is to wait for.
            let tolerates = CURRENT.try_with(|usage| !memory.is_silent(ip) || usage.tolerates());
            if tolerates == Ok(false) {
                return Err(NetError::Timeout);
            }
            match timeout(SERVER_TIMEOUT, connecting).await {
                Ok(connection) => Ok(GuardedConnection {
                    connection: connection?,
                    server: ip,
                    memory,
                }),
                Err(_) => {
                    memory.silent(ip);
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
    memory: Arc<Memory>,
}

impl<H: DnsHandle> DnsHandle for GuardedConnection<H> {
    type Response = BoxStream<'static, Result<DnsResponse, NetError>>;
    type Runtime = H::Runtime;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let connection = self.clone();
        let usage = CURRENT.try_with(Arc::clone);
        stream::once(async move {
            let (Ok(usage), Some(question)) = (usage, request.queries.first().cloned()) else {
                return Err(NetError::Message("upstream request outside a client query"));
            };
            if let Some(settled) = usage.settled(&question, &connection.memory) {
                return Ok(settled);
            }
            // As if it had timed out again: the pool moves on to the next server.
            if connection.memory.is_silent(connection.server) && !usage.tolerates() {
                return Err(NetError::Timeout);
            }
            if connection.look_ahead(&usage, &question, &request).await?
                && let Some(settled) = usage.settled(&question, &connection.memory)
            {
                return Ok(settled);
            }
            let mut response = connection
                .exchange(&usage, &question, request.clone())
                .await?;
            // How servers reject EDNS (RFC 6891 section 7), or anything else.
            if matches!(
                response.response_code,
                ResponseCode::FormErr | ResponseCode::NotImp
            ) && usage.tolerates()
            {
                let mut request = request;
                request.edns = None;
                response = connection.exchange(&usage, &question, request).await?;
            }
            usage.inspect(&question, response, &connection.memory).await
        })
        .boxed()
    }
}

impl<H: DnsHandle> GuardedConnection<H> {
    /// Asks about a longer name than `question` does, if [`Walk`] recommends it.
    /// Returns whether it did.
    async fn look_ahead(
        &self,
        usage: &Usage,
        question: &Query,
        request: &DnsRequest,
    ) -> Result<bool, NetError> {
        if question.query_type() != RecordType::NS {
            return Ok(false);
        }
        let Some(further) = locked(&usage.walk).probe(question.name()) else {
            return Ok(false);
        };
        let probe = Query::query(further.clone(), RecordType::NS);
        let request = DnsRequest::from_query(probe.clone(), *request.options());
        let response = self.exchange(usage, &probe, request).await?;
        // Whatever is wrong with it, `learn` finds nothing of use in it then.
        let cut = locked(&usage.walk).learn(question.name(), &further, &response);
        if let Some(cut) = cut {
            self.memory.learn(&cut, &response);
        }
        Ok(true)
    }

    async fn exchange(
        &self,
        usage: &Usage,
        question: &Query,
        request: DnsRequest,
    ) -> Result<DnsResponse, NetError> {
        if let Err(limit) = usage.charge(question) {
            return Err(usage.exceed(limit).await);
        }
        let mut replies = self.connection.send(request);
        match timeout(SERVER_TIMEOUT, replies.next()).await {
            Ok(Some(Ok(response))) => {
                self.memory.answered(self.server);
                Ok(undo_random_case(response))
            }
            Ok(Some(Err(NetError::Timeout))) | Err(_) => {
                self.memory.silent(self.server);
                usage.timed_out.store(true, Relaxed);
                Err(NetError::Timeout)
            }
            Ok(Some(Err(error))) => Err(error),
            Ok(None) => Err(NetError::ConnectionClosed),
        }
    }
}
