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
    collections::{HashMap, HashSet, VecDeque},
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use futures_util::{
    FutureExt, StreamExt,
    future::BoxFuture,
    stream::{self, BoxStream},
};
use hickory_proto::{
    op::{DnsRequest, DnsResponse, Message, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType},
};
use hickory_resolver::{
    ConnectionProvider, PoolContext,
    config::{ConnectionConfig, ProtocolConfig},
    net::{NetError, runtime::RuntimeProvider, xfer::DnsHandle},
};
use tokio::{
    sync::Notify,
    time::{sleep, timeout},
};

use super::{
    ResolveStats,
    chase::MAX_ALIASES,
    denial::{signature, signature_over},
    walk::{Settled, Walk},
};
use crate::cache::weigh_records;

/// Requests to name servers that one client query may cause.
///
/// A request is what Hickory sends to one server over one transport. Over UDP it
/// is retransmitted at most twice if there is no reply.
pub(super) const MAX_UPSTREAM_QUERIES: u32 = 128;

/// Records in one upstream reply, over all sections. Validation work grows with
/// this number and is not interruptible, so a deadline alone does not bound it.
pub(super) const MAX_REPLY_RECORDS: usize = 500;

/// Bytes that one upstream reply may take in memory, by estimate. The largest that
/// make sense, a full message of long strings or 500 addresses, take about 100,000.
/// But small parts can take 24 times the memory that they have on the wire, and
/// several copies exist while a reply is looked at.
pub(super) const MAX_REPLY_BYTES: usize = 256 * 1024;

/// The same for a reply that goes to the recursor for small replies.
///
/// Hickory's caches count entries, whatever their size, and there is no way to take
/// something out. So there are two recursors: one with room for many small replies,
/// and one with room for a few large ones.
///
/// The referrals that every lookup goes through have to fit in here, as the other
/// recursor asks for them again each time. The one to `root-servers.net`, with two
/// addresses for each of 13 servers and the proof that it is not signed, takes about
/// 16,700 bytes. With less room than that, the root's own name servers cost more
/// queries than a lookup may send.
pub(super) const SMALL_REPLY_BYTES: usize = 20 * 1024;

/// How long one server may take to accept a connection, and again to answer.
pub(super) const SERVER_TIMEOUT: Duration = Duration::from_millis(1500);

/// How long to wait for a reply over UDP before trying TCP as well.
const UDP_PATIENCE: Duration = Duration::from_millis(750);

/// How long to wait before asking again a server that has more to say than it sends
/// over UDP, but cannot be reached over TCP.
///
/// Servers that limit their rate of replies do this: they drop most of what is
/// above the limit, and truncate the rest to make genuine clients use TCP.
const PAUSES: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_millis(100),
    Duration::from_millis(200),
];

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

/// Seconds to keep a reply with a signature that has expired or is not valid yet.
/// Long enough not to bother the servers, short enough for a zone to be back soon
/// after somebody has signed it again.
const OUTDATED_TTL: u32 = 30;

/// Name servers of one zone that the recursor for small replies takes. The root and
/// the large top-level domains have 13. A zone with more is not cut short, but goes
/// to the other recursor.
pub(super) const MAX_SERVERS: usize = 13;

/// Addresses of one name and type that the recursor for small replies takes. The
/// other one takes more only for a name that a client wants to know about, not for a
/// name server.
pub(super) const MAX_ADDRESSES: usize = 8;

/// Addresses to take from the reply to a question about name servers. Those of 13
/// servers are 26.
pub(super) const MAX_GLUE: usize = 64;

/// How long to keep replies about keys for the recursor for large replies. It has no
/// cache for responses, and the servers of the zones above have to be spared.
const KEYS_FOR: Duration = Duration::from_secs(300);

/// How many of them.
const MAX_KEYS: usize = 256;

/// How long to use the recursor for large replies right away where there was one.
/// Longer than Hickory remembers that it could not validate something: it may see
/// it that way if a reply that it waits for goes to the other recursor.
const LARGE_FOR: Duration = Duration::from_secs(120);

/// Records in a referral worth remembering.
const MAX_REFERRAL_RECORDS: usize = 40;

/// What we learned about name servers, over all questions.
#[derive(Debug, Default)]
struct Memory {
    /// Servers that did not answer, and when they were first silent.
    silent: Mutex<HashMap<IpAddr, Instant>>,
    /// Whether servers accept TCP connections, and when that was found out.
    tcp: Mutex<HashMap<IpAddr, (Instant, bool)>>,
    /// What the parent said about a zone's name servers, and when.
    referrals: Mutex<HashMap<Name, (Instant, DnsResponse)>>,
    /// Replies about keys. See [`KEYS_FOR`].
    keys: Mutex<HashMap<(Name, RecordType), (Instant, DnsResponse)>>,
    /// Names with a reply that takes more than [`SMALL_REPLY_BYTES`], and when that
    /// was seen.
    large: Mutex<HashMap<Name, Instant>>,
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

    fn accepts_tcp(&self, server: IpAddr) -> Option<bool> {
        let (since, accepts) = locked(&self.tcp).get(&server).copied()?;
        (since.elapsed() < SUSPICION).then_some(accepts)
    }

    fn remember_tcp(&self, server: IpAddr, accepts: bool) {
        let mut tcp = locked(&self.tcp);
        tcp.retain(|_, (since, _)| since.elapsed() < SUSPICION);
        if tcp.len() < MAX_REMEMBERED {
            tcp.insert(server, (Instant::now(), accepts));
        }
    }

    /// Remembers a referral to `zone`, if `response` is one.
    ///
    /// `zone` must be the name that was asked for, or on the way from there to a
    /// longer one: a server is asked for a zone's name servers only if it is
    /// responsible for the parent or the zone itself.
    fn learn(&self, zone: &Name, response: &DnsResponse) {
        // What was cut off may list a part of the servers, and the whole one is not
        // remembered if it has too many. Then the part would stand in for it.
        let is_referral = !response.truncation
            && !response.authoritative
            && count(response) <= MAX_REFERRAL_RECORDS
            && (response.authorities.iter()).any(|record| is_ns_of(record, zone));
        if !is_referral {
            return;
        }
        let mut response = response.clone();
        if limit_servers(zone, &mut response) > MAX_SERVERS || size(&response) > SMALL_REPLY_BYTES {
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
        referrals.insert(zone, (Instant::now(), response));
    }

    fn remember_keys(&self, question: &Query, response: &DnsResponse) {
        // What does not fit into UDP is asked for again over TCP, and this must not
        // be the answer to that.
        if response.truncation || size(response) > SMALL_REPLY_BYTES {
            return;
        }
        let mut keys = locked(&self.keys);
        if keys.len() >= MAX_KEYS {
            keys.retain(|_, (since, _)| since.elapsed() < KEYS_FOR);
            if let Some(any) = keys.keys().next().cloned()
                && keys.len() >= MAX_KEYS
            {
                keys.remove(&any);
            }
        }
        let of = (question.name().to_lowercase(), question.query_type());
        keys.insert(of, (Instant::now(), response.clone()));
    }

    fn keys(&self, question: &Query) -> Option<DnsResponse> {
        let of = (question.name().to_lowercase(), question.query_type());
        let (since, mut response) = locked(&self.keys).get(&of).cloned()?;
        let ttl = (response.all_sections().map(|record| record.ttl)).min()?;
        let age = u32::try_from(since.elapsed().as_secs()).ok()?;
        let ttl = ttl.saturating_sub(age);
        if ttl == 0 || since.elapsed() >= KEYS_FOR {
            return None;
        }
        response.queries = vec![question.clone()];
        limit_ttl(&mut response, ttl);
        Some(response)
    }

    /// Notes that there is a large reply for `name`.
    fn remember_large(&self, name: &Name) {
        let mut large = locked(&self.large);
        large.retain(|_, since| since.elapsed() < LARGE_FOR);
        if large.len() < MAX_REMEMBERED {
            large.insert(name.to_lowercase(), Instant::now());
        }
    }

    /// Whether there was a large reply for `name` or a zone that it may be in.
    fn expects_large(&self, name: &Name) -> bool {
        let large = locked(&self.large);
        let mut zone = name.to_lowercase();
        loop {
            if large
                .get(&zone)
                .is_some_and(|since| since.elapsed() < LARGE_FOR)
            {
                return true;
            }
            if zone.is_root() {
                return false;
            }
            zone = zone.base_name();
        }
    }

    /// Keeps a zone's own list of its name servers for no longer than its parent's.
    ///
    /// Hickory has one place for both. It asks the parent again when that expires,
    /// but if a client asks for the list just before that, the zone's own takes the
    /// place, with any TTL it likes. So a domain could outlive its delegation.
    ///
    /// Once the parent's has expired, the zone's own is good for one use. Any longer
    /// than that, and asking all the time could still keep the domain alive.
    fn limit_own_word(&self, zone: &Name, response: &mut DnsResponse) {
        let left = locked(&self.referrals)
            .get(&zone.to_lowercase())
            .map(|(since, referral)| remaining_ttl(*since, referral));
        // Unknown if one server is responsible for both, as then nobody refers.
        let Some(left) = left.filter(|_| response.authoritative) else {
            return;
        };
        limit_ttl(response, left);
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
        limit_ttl(&mut referral, ttl);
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

/// Makes Hickory forget a reply soon that cannot be valid because of its dates.
///
/// Hickory keeps what validates as bogus only briefly, but keeps the reply that it
/// came from as well, for as long as its TTL says. With an outdated signature over
/// a DS or DNSKEY record in there, the whole zone would stay bogus for that long
/// after it was repaired.
fn limit_outdated(response: &mut DnsResponse) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |time| time.as_secs());
    // Dates wrap around in 2106 (RFC 4034 section 3.1.5).
    let is_past = |date: u32| {
        #[allow(clippy::cast_possible_truncation)]
        let ahead = date.wrapping_sub(now as u32);
        ahead > u32::MAX / 2
    };
    let is_outdated = response.all_sections().filter_map(signature).any(|input| {
        is_past(input.sig_expiration.get()) || !is_past(input.sig_inception.get().wrapping_sub(1))
    });
    if is_outdated {
        limit_ttl(response, OUTDATED_TTL);
    }
}

/// Lowers the TTLs of all records to `ttl` if they are longer.
fn limit_ttl(message: &mut Message, ttl: u32) {
    for section in [
        &mut message.answers,
        &mut message.authorities,
        &mut message.additionals,
    ] {
        for record in section {
            record.ttl = record.ttl.min(ttl);
        }
    }
}

/// Bytes that a reply takes in memory, by estimate, including the entry in a cache.
fn size(response: &DnsResponse) -> usize {
    const PER_REPLY: usize = 1_024;
    weigh_records(response.all_sections())
        .saturating_add(response.as_buffer().len())
        .saturating_add(PER_REPLY)
}

/// A reply that says nothing.
fn nothing(question: &Query) -> Message {
    let mut message = Message::query().into_response();
    message.queries = vec![question.clone()];
    message
}

fn is_ns_of(record: &Record, zone: &Name) -> bool {
    record.record_type() == RecordType::NS && record.name == *zone
}

fn is_address(record: &Record) -> bool {
    record.record_type().is_ip_addr()
}

/// Leaves one record per name server of `zone` in a reply about them, and no more
/// than [`MAX_GLUE`] addresses. Returns the number of servers.
///
/// Nothing else in there is of any use. The set itself is never cut short, as it may be signed, and somebody may have
/// asked for it. Repeated records do not belong to it (RFC 2181 section 5).
fn limit_servers(zone: &Name, response: &mut DnsResponse) -> usize {
    let is_about_servers = |record: &Record| {
        let kind = signature(record).map_or(record.record_type(), |sig| sig.type_covered);
        kind == RecordType::NS
    };
    if !response.all_sections().any(|record| is_ns_of(record, zone)) {
        // Nothing that Hickory would go by, such as an alias and where it leads.
        return 0;
    }
    let message: &mut Message = response;
    let mut addresses = std::mem::take(&mut message.additionals);
    let in_answers = message.answers.iter().any(|record| is_ns_of(record, zone));
    let mut servers = HashSet::new();
    for (section, is_theirs) in [
        (&mut message.answers, in_answers),
        (&mut message.authorities, !in_answers),
    ] {
        section.retain(|record| {
            if is_address(record) {
                return false;
            }
            if !is_about_servers(record) {
                return true;
            }
            is_theirs
                && record.name == *zone
                && match &record.data {
                    RData::NS(server) => servers.insert(server.0.to_lowercase()),
                    _ => true,
                }
        });
    }
    addresses.retain(|record| is_address(record) && servers.contains(&record.name.to_lowercase()));
    addresses.truncate(MAX_GLUE);
    message.additionals = addresses;
    // A copy has room for what is left and no more, and so has its encoded form. Both
    // are measured and kept. If this fails, the reply counts with its former size.
    if let Ok(shorter) = DnsResponse::from_message(message.clone()) {
        *response = shorter;
    }
    servers.len()
}

/// Whether questions for this type are about where zones begin.
fn is_about_cuts(kind: RecordType) -> bool {
    matches!(kind, RecordType::NS | RecordType::DS)
}

/// Whether questions for this type are about how to validate something else.
fn is_about_keys(kind: RecordType) -> bool {
    matches!(kind, RecordType::DS | RecordType::DNSKEY)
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
    stats: Arc<ResolveStats>,
    queries: AtomicU32,
    /// The limit that ended this query.
    exceeded: OnceLock<&'static str>,
    stop: Notify,
    timed_out: AtomicBool,
    /// Whether something was refused that the second attempt accepts.
    held_back: AtomicBool,
    second_attempt: AtomicBool,
    /// Whether to go on with the recursor for large replies.
    is_large: AtomicBool,
    /// Tells [`Usage::outgrown`] that this has changed.
    outgrown: Notify,
    /// The reply that was too large, for when the other recursor asks the same.
    kept: Mutex<Option<(Query, DnsResponse)>>,
    /// The last failure code a server returned. 0 (NOERROR) means none.
    failure_code: AtomicU16,
    /// Names that a server answered with a CNAME.
    aliases: Mutex<Vec<Name>>,
    /// Those of them where that was the reply to a question about name servers. So
    /// no zone begins there.
    plain_aliases: Mutex<Vec<Name>>,
    /// Zones whose DS or DNSKEY records were asked for.
    secured: Mutex<Vec<Name>>,
    walk: Mutex<Walk>,
    foresight: Mutex<Foresight>,
    /// Tells [`Usage::next_foreseen`] that there is something new.
    foreseen: Notify,
}

/// What is going to be needed, noted while Hickory is still busy with something else.
#[derive(Debug, Default)]
struct Foresight {
    /// Questions that nobody has taken yet.
    questions: VecDeque<Query>,
    /// The name that was asked for, and those that it is an alias of.
    names: Vec<Name>,
    /// The type that they are asked for.
    kind: Option<RecordType>,
    /// The zones on the way to one of them that were met so far.
    zones: Vec<Name>,
    /// Zones without a DS record. Below them, nothing is validated.
    insecure: Vec<Name>,
}

/// Counts one more, for metrics.
fn count_one(counter: &AtomicU64) {
    counter.fetch_add(1, Relaxed);
}

impl Usage {
    /// Also counts in `stats`.
    pub(super) fn new(stats: Arc<ResolveStats>) -> Self {
        Self {
            stats,
            ..Self::default()
        }
    }

    /// Runs `resolution`, charging what it sends to `self`. `None` if it hit a
    /// limit, which ends it at once: Hickory by itself would carry on.
    pub(super) async fn track<F: Future>(self: &Arc<Self>, resolution: F) -> Option<F::Output> {
        // Before looking at the limit, so as not to miss one hit in between.
        let stopped = self.stop.notified();
        if self.exceeded().is_some() {
            return None;
        }
        CURRENT
            .scope(self.clone(), async {
                tokio::select! {
                    biased;
                    () = stopped => None,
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
        let tries = self.exceeded().is_none()
            && self.held_back.load(Relaxed)
            && !self.second_attempt.swap(true, Relaxed);
        if tries {
            *locked(&self.foresight) = Foresight::default();
            count_one(&self.stats.second_attempts);
        }
        tries
    }

    /// Whether to use the recursor for large replies.
    pub(super) fn is_large(&self) -> bool {
        self.is_large.load(Relaxed)
    }

    /// Waits until the recursor for small replies will not do any more.
    pub(super) async fn outgrown(&self) {
        // Before looking, so as not to miss a change in between.
        let changed = self.outgrown.notified();
        if !self.is_large() {
            changed.await;
        }
    }

    /// Goes on with the recursor for large replies. There is no way back, so this
    /// happens once at most. What was sent so far still counts.
    fn outgrow(&self) {
        self.is_large.store(true, Relaxed);
        self.outgrown.notify_waiters();
    }

    /// Notes that a server did not answer in time.
    fn time_out(&self) {
        self.timed_out.store(true, Relaxed);
        count_one(&self.stats.timeouts);
    }

    /// Whether to pass over a server that was silent recently.
    fn skips(&self, server: IpAddr, memory: &Memory) -> bool {
        let skips = memory.is_silent(server) && !self.tolerates();
        if skips {
            count_one(&self.stats.servers_skipped);
        }
        skips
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

    /// Whether this is what the client wants to know, and not just a step on the way.
    fn is_asked(&self, question: &Query) -> bool {
        let foresight = locked(&self.foresight);
        foresight.kind == Some(question.query_type()) && foresight.names.contains(question.name())
    }

    /// The reply that the recursor for small replies got to the same question.
    fn take_kept(&self, question: &Query) -> Option<DnsResponse> {
        let (_, reply) = locked(&self.kept).take_if(|(of, _)| self.is_large() && of == question)?;
        Some(reply)
    }

    /// The name that was asked for, and those that it is an alias of.
    fn names(&self) -> Vec<Name> {
        locked(&self.foresight).names.clone()
    }

    /// Whether a server answered a question about `name` with a CNAME.
    pub(super) fn saw_alias(&self, name: &Name) -> bool {
        locked(&self.aliases).contains(name)
    }

    /// Notes which name is about to be asked for.
    pub(super) fn head_for(&self, name: &Name, kind: RecordType) {
        locked(&self.walk).head_for(name);
        let mut foresight = locked(&self.foresight);
        foresight.kind = Some(kind);
        let names = &mut foresight.names;
        if !names.contains(name) {
            names.push(name.clone());
        }
    }

    /// Notes what validation needs from `zone`, now that its name servers are known.
    fn foresee_proof(&self, zone: &Name, response: &Message) {
        let mut foresight = locked(&self.foresight);
        let is_above = |zones: &[Name]| zones.iter().any(|above| above.zone_of(zone));
        // Zones elsewhere are only of interest for the addresses of name servers,
        // which nobody validates.
        let is_on_the_way = foresight.names.iter().any(|name| zone.zone_of(name));
        if zone.is_root()
            || !is_on_the_way
            || is_above(&foresight.insecure)
            || foresight.zones.contains(zone)
        {
            return;
        }
        let zone = zone.to_lowercase();
        // A server that has the zone as well as its parent does not mention the DS
        // record, but signs the zone's records.
        let is_signed = response
            .answers
            .iter()
            .chain(&response.authorities)
            .any(|record| {
                record.name == zone
                    && (record.record_type() == RecordType::DS
                        || response.authoritative
                            && signature_over(record, RecordType::NS).is_some())
            });
        // Without a DS record, the proof of that is needed.
        let ds = Query::query(zone.clone(), RecordType::DS);
        foresight.questions.push_back(ds);
        if is_signed {
            let key = Query::query(zone.clone(), RecordType::DNSKEY);
            foresight.questions.push_back(key);
        } else {
            foresight.insecure.push(zone.clone());
        }
        foresight.zones.push(zone);
        self.foreseen.notify_one();
    }

    /// Notes that `question` was answered with a CNAME. That is asked for by itself
    /// later on, and then where it leads.
    fn foresee_alias(&self, question: &Query, target: &Name) {
        let mut foresight = locked(&self.foresight);
        let names = &mut foresight.names;
        if !names.contains(question.name()) || names.contains(target) || names.len() > MAX_ALIASES {
            return;
        }
        names.push(target.to_lowercase());
        if question.query_type() != RecordType::CNAME {
            let name = question.name().to_lowercase();
            let alias = Query::query(name, RecordType::CNAME);
            foresight.questions.push_back(alias);
            self.foreseen.notify_one();
        }
    }

    /// Waits for the next question that is going to be asked anyway.
    pub(super) async fn next_foreseen(&self) -> Query {
        loop {
            let next = locked(&self.foresight).questions.pop_front();
            if let Some(question) = next {
                return question;
            }
            self.foreseen.notified().await;
        }
    }

    /// The reply to a question about a zone's name servers, if we can tell without
    /// asking.
    fn settled(&self, question: &Query, memory: &Memory) -> Option<DnsResponse> {
        if question.query_type() != RecordType::NS {
            return None;
        }
        if locked(&self.plain_aliases).contains(question.name()) {
            return DnsResponse::from_message(nothing(question)).ok();
        }
        let settled = locked(&self.walk).settled(question.name())?;
        match settled {
            Settled::Cut => memory.referral(question),
            Settled::NoCut => DnsResponse::from_message(nothing(question)).ok(),
        }
    }

    /// Counts a request against the limits.
    fn charge(&self, question: &Query) -> Result<(), &'static str> {
        if self.queries.fetch_add(1, Relaxed) >= MAX_UPSTREAM_QUERIES {
            return Err("upstream queries");
        }
        count_one(&self.stats.queries);
        if is_about_keys(question.query_type()) {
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
        if self.exceeded.set(limit).is_ok() {
            count_one(&self.stats.limits_reached);
        }
        self.stop.notify_waiters();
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
        room: usize,
    ) -> Result<DnsResponse, NetError> {
        // Another server would send the same data.
        if count(&response) > MAX_REPLY_RECORDS {
            return Err(self.exceed("records per reply").await);
        }
        if size(&response) > MAX_REPLY_BYTES {
            return Err(self.exceed("bytes per reply").await);
        }
        let kind = question.query_type();
        let is_crowded = if kind == RecordType::NS {
            limit_servers(question.name(), &mut response) > MAX_SERVERS
        } else {
            let records = response.answers.iter().chain(&response.authorities);
            kind.is_ip_addr() && records.filter(|record| is_address(record)).count() > MAX_ADDRESSES
        };
        if is_crowded && kind.is_ip_addr() && !self.is_asked(question) {
            // For the lookup, this name server has no address.
            return Err(NetError::Message("a name server has too many addresses"));
        }
        // Not before: servers add signatures to the addresses of name servers, which
        // can take more room than all the rest, and those are gone now.
        if size(&response) > room || (is_crowded && room < MAX_REPLY_BYTES) {
            memory.remember_large(question.name());
            *locked(&self.kept) = Some((question.clone(), response));
            self.outgrow();
            // Control has to get back to `outgrown`. See `HickoryResolver::resolve`
            // for others who share this request.
            tokio::task::yield_now().await;
            return Err(NetError::Message("a reply was too large for this recursor"));
        }
        if let Some(objection) = self.objection(question, &response) {
            if let Some(referral) = memory.referral(question) {
                return Ok(referral);
            }
            let is_bearable =
                is_about_cuts(question.query_type()) || matches!(objection, Objection::SaysNothing);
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
            let is_zone = |record: &Record| is_ns_of(record, question.name());
            if response.all_sections().any(is_zone) {
                self.foresee_proof(question.name(), &response);
                memory.limit_own_word(question.name(), &mut response);
            }
        }
        let target = response
            .answers
            .iter()
            .find_map(|record| match &record.data {
                RData::CNAME(target) if record.name == *question.name() => Some(target),
                _ => None,
            });
        if let Some(target) = target {
            locked(&self.aliases).push(question.name().clone());
            if question.query_type() == RecordType::NS {
                locked(&self.plain_aliases).push(question.name().clone());
            }
            self.foresee_alias(question, target);
        }
        prune(question, &mut response);
        limit_outdated(&mut response);
        if room == MAX_REPLY_BYTES && is_about_keys(kind) {
            memory.remember_keys(question, &response);
        }
        Ok(response)
    }

    /// What is wrong with a reply that a better server might not send.
    fn objection(&self, question: &Query, response: &DnsResponse) -> Option<Objection> {
        let code = response.response_code;
        if !matches!(code, ResponseCode::NoError | ResponseCode::NXDomain) {
            self.failure_code.store(code.into(), Relaxed);
            count_one(&self.stats.refusals);
            return Some(Objection::Fails(code));
        }
        if code == ResponseCode::NXDomain || !response.answers.is_empty() || response.truncation {
            return None;
        }
        // A server that does not serve the zone may refer us back to the root, or
        // say nothing. The root servers themselves only ever refer downwards.
        let refers_to_root = |record: &Record| is_ns_of(record, &Name::root());
        if response.authorities.iter().any(refers_to_root) {
            return Some(Objection::RefersToRoot);
        }
        if response.authoritative {
            return None;
        }
        if response.authorities.is_empty() {
            return Some(Objection::SaysNothing);
        }
        // Some servers do not have a zone that they are listed for, and refer to it
        // when asked for something in it. Hickory asks for data only when it knows
        // no closer servers, so this takes it nowhere.
        let kinds = || response.authorities.iter().map(Record::record_type);
        let is_referral = kinds().any(|kind| kind == RecordType::NS)
            && !kinds().any(|kind| kind == RecordType::SOA);
        let leads_on = is_about_cuts(question.query_type())
            && (response.authorities.iter()).any(|record| is_ns_of(record, question.name()));
        (is_referral && !leads_on).then_some(Objection::RefersToItself)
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
    /// A referral to the servers that we are already asking.
    RefersToItself,
    /// Neither records nor a claim to know that there are none.
    SaysNothing,
}

impl fmt::Display for Objection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fails(code) => write!(formatter, "name server returned {code}"),
            Self::RefersToRoot => formatter.write_str("name server refers back to the root"),
            Self::RefersToItself => formatter.write_str("name server does not have the zone"),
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
    // Hickory takes any NS record in a reply without an answer for a referral, and
    // fails unless it was looking for one. But servers also add their own zone's to
    // a denial, and old ones refer to the child when asked for its DS record.
    let is_denial = response.authoritative
        || (response.authorities.iter()).any(|record| record.record_type() == RecordType::SOA);
    if response.answers.is_empty() && (is_about_cuts(kind) || is_denial) {
        response
            .authorities
            .retain(|record| match record.record_type() {
                RecordType::NS => kind == RecordType::NS && record.name == *name,
                _ => true,
            });
    }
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
    if !is_about_keys(kind) {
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
    /// How large a reply may be, in bytes by estimate.
    room: usize,
}

impl<P> Guard<P> {
    pub(super) fn new(provider: P) -> Self {
        Self {
            provider,
            memory: Arc::default(),
            room: MAX_REPLY_BYTES,
        }
    }

    /// The same for the recursor for small replies.
    pub(super) fn for_small_replies(self) -> Self {
        Self {
            room: SMALL_REPLY_BYTES,
            ..self
        }
    }

    /// Whether to use the recursor for large replies from the start.
    pub(super) fn starts_large(&self, usage: &Usage, name: &Name) -> bool {
        if self.memory.expects_large(name) {
            usage.outgrow();
        }
        usage.is_large()
    }

    /// Whether a lookup that failed with the recursor for small replies may have done
    /// so because of a large one. The next attempt uses the other recursor then.
    pub(super) fn may_need_large(&self, usage: &Usage) -> bool {
        let may = usage.is_large()
            // There may have been one that was not noted.
            || locked(&self.memory.large).len() >= MAX_REMEMBERED
            || usage.names().iter().any(|name| self.memory.expects_large(name));
        if may {
            usage.outgrow();
        }
        may
    }
}

impl<P: ConnectionProvider> ConnectionProvider for Guard<P> {
    type Conn = GuardedConnection<P::Conn, P::RuntimeProvider>;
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
        let room = self.room;
        let runtime = self.runtime_provider().clone();
        let address = SocketAddr::new(ip, config.port);
        let over_udp = matches!(config.protocol, ProtocolConfig::Udp);
        Ok(async move {
            // Checked here too, because a connection may be all there is to wait for.
            if !over_udp && CURRENT.try_with(|usage| usage.skips(ip, &memory)) == Ok(true) {
                return Err(NetError::Timeout);
            }
            match timeout(SERVER_TIMEOUT, connecting).await {
                Ok(connection) => Ok(GuardedConnection {
                    connection: connection?,
                    runtime,
                    address,
                    over_udp,
                    server: ip,
                    memory,
                    room,
                }),
                Err(_) => {
                    memory.silent(ip);
                    let _ = CURRENT.try_with(|usage| usage.time_out());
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
pub(super) struct GuardedConnection<H, R> {
    connection: H,
    runtime: R,
    address: SocketAddr,
    over_udp: bool,
    server: IpAddr,
    memory: Arc<Memory>,
    room: usize,
}

impl<H: DnsHandle, R: RuntimeProvider> DnsHandle for GuardedConnection<H, R> {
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
            if let Some(kept) = usage.take_kept(&question) {
                return usage
                    .inspect(&question, kept, &connection.memory, connection.room)
                    .await;
            }
            if connection.room == MAX_REPLY_BYTES
                && let Some(keys) = connection.memory.keys(&question)
            {
                return Ok(keys);
            }
            // As if it had timed out again: the pool moves on to the next server.
            // Not with keys: Hickory would call the zone bogus, and remember it.
            if !is_about_keys(question.query_type())
                && usage.skips(connection.server, &connection.memory)
            {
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
            usage
                .inspect(&question, response, &connection.memory, connection.room)
                .await
        })
        .boxed()
    }
}

impl<H: DnsHandle, R: RuntimeProvider> GuardedConnection<H, R> {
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
        if response.truncation {
            return Ok(false);
        }
        // Whatever is wrong with it, `learn` finds nothing of use in it then.
        let cut = locked(&usage.walk).learn(question.name(), &further, &response);
        if let Some(cut) = cut {
            self.memory.learn(&cut, &response);
            usage.foresee_proof(&cut, &response);
        }
        Ok(true)
    }

    /// Asks this server, and gets as much out of UDP as possible if it does not
    /// accept TCP. A truncated reply makes the pool ask again over TCP.
    async fn exchange(
        &self,
        usage: &Usage,
        question: &Query,
        request: DnsRequest,
    ) -> Result<DnsResponse, NetError> {
        let mut last = Err(NetError::Timeout);
        for pause in PAUSES {
            if !pause.is_zero() {
                sleep(pause).await;
            }
            let response = self.exchange_once(usage, question, request.clone()).await?;
            let is_final = !response.truncation || !self.over_udp || self.accepts_tcp().await;
            last = Ok(response);
            if is_final {
                break;
            }
        }
        last
    }

    async fn exchange_once(
        &self,
        usage: &Usage,
        question: &Query,
        request: DnsRequest,
    ) -> Result<DnsResponse, NetError> {
        if let Err(limit) = usage.charge(question) {
            return Err(usage.exceed(limit).await);
        }
        let mut replies = self.connection.send(request);
        // Large replies may get lost on the way every time.
        let tcp_instead = async {
            sleep(UDP_PATIENCE).await;
            if !self.over_udp || !self.accepts_tcp().await {
                std::future::pending::<()>().await;
            }
        };
        let reply = tokio::select! {
            biased;
            reply = timeout(SERVER_TIMEOUT, replies.next()) => reply,
            () = tcp_instead => {
                let mut truncated = nothing(question);
                truncated.metadata.truncation = true;
                return Ok(DnsResponse::from_message(truncated)?);
            }
        };
        match reply {
            Ok(Some(Ok(response))) => {
                self.memory.answered(self.server);
                Ok(undo_random_case(response))
            }
            Ok(Some(Err(NetError::Timeout))) | Err(_) => {
                self.memory.silent(self.server);
                usage.time_out();
                Err(NetError::Timeout)
            }
            Ok(Some(Err(error))) => Err(error),
            Ok(None) => Err(NetError::ConnectionClosed),
        }
    }

    /// Whether this server can be reached over TCP. Finds out if necessary.
    async fn accepts_tcp(&self) -> bool {
        if let Some(known) = self.memory.accepts_tcp(self.server) {
            return known;
        }
        let connecting = (self.runtime).connect_tcp(self.address, None, Some(UDP_PATIENCE));
        let accepts = connecting.await.is_ok();
        self.memory.remember_tcp(self.server, accepts);
        accepts
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Duration;

    use hickory_proto::rr::rdata::NS;

    use super::*;

    fn servers_of(zone: &Name, ttl: u32) -> Vec<Record> {
        let server = NS("ns.elsewhere.test.".parse().unwrap());
        vec![Record::from_rdata(zone.clone(), ttl, RData::NS(server))]
    }

    #[test]
    fn a_zone_cannot_extend_its_delegation() {
        let zone: Name = "ghost.test.".parse().unwrap();
        let mut referral = Message::query().into_response();
        referral.authorities = servers_of(&zone, 60);
        let mut own = Message::query().into_response();
        own.metadata.authoritative = true;
        own.answers = servers_of(&zone, 86_400);

        for (age, expected) in [(None, 86_400), (Some(0), 60), (Some(45), 15), (Some(61), 0)] {
            let memory = Memory::default();
            if let Some(age) = age {
                let since = Instant::now()
                    .checked_sub(Duration::from_secs(age))
                    .unwrap();
                let referral = DnsResponse::from_message(referral.clone()).unwrap();
                locked(&memory.referrals).insert(zone.clone(), (since, referral));
            }
            let mut response = DnsResponse::from_message(own.clone()).unwrap();
            memory.limit_own_word(&"Ghost.test.".parse().unwrap(), &mut response);
            assert_eq!(response.answers[0].ttl, expected, "{age:?}");
        }
    }

    #[test]
    fn only_the_servers_of_the_zone_and_their_addresses_are_left() {
        let name = |text: &str| -> Name { text.parse().unwrap() };
        let ns = |zone: &str, server: &str| {
            Record::from_rdata(name(zone), 60, RData::NS(NS(name(server))))
        };
        let address = |owner: &str, last: u8| {
            let address = std::net::Ipv4Addr::new(192, 0, 2, last);
            Record::from_rdata(name(owner), 60, RData::A(address.into()))
        };
        let mut referral = Message::query().into_response();
        referral.authorities = vec![
            ns("zone.test.", "a.test."),
            ns("Zone.test.", "A.test."),
            ns("other.test.", "a.test."),
            ns("zone.test.", "b.test."),
            address("a.test.", 1),
        ];
        referral.additionals = (0..200).map(|last| address("b.test.", last)).collect();
        referral.additionals.push(ns("zone.test.", "c.test."));
        referral.additionals.insert(0, address("c.test.", 1));
        let mut response = DnsResponse::from_message(referral.clone()).unwrap();
        assert_eq!(limit_servers(&name("zone.test."), &mut response), 2);
        assert_eq!(response.authorities.len(), 2, "{response:?}");
        assert_eq!(response.additionals.len(), MAX_GLUE);
        assert!((response.additionals.iter()).all(|record| record.name == name("b.test.")));

        // The zone's own word counts, not what comes with it.
        let mut own = referral.clone();
        own.answers = vec![ns("zone.test.", "a.test."), ns("x.test.", "a.test.")];
        let mut response = DnsResponse::from_message(own).unwrap();
        assert_eq!(limit_servers(&name("zone.test."), &mut response), 1);
        assert_eq!((response.answers.len(), response.authorities.len()), (1, 0));

        // An alias, and where it leads.
        let mut alias = Message::query().into_response();
        alias.answers = vec![ns("target.test.", "a.test.")];
        let mut response = DnsResponse::from_message(alias).unwrap();
        assert_eq!(limit_servers(&name("alias.test."), &mut response), 0);
        assert_eq!(response.answers.len(), 1);
    }
}
