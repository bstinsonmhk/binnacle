//! Stored replies and remembered failures, and how long each may be used.
//!
//! Nothing here does I/O, and the time is always passed in, so every expiry rule
//! can be tested without sleeping.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use hickory_proto::{
    op::ResponseCode,
    rr::{RData, Record, RecordType},
};
use moka::{Expiry, notification::RemovalCause, sync::Cache};

use super::{AnswerError, CachePolicy, weight::weigh};
use crate::{
    dns::{DnssecStatus, Question, Reply},
    resolve::ResolveError,
};

/// Lifetime of a reply that failed validation, whatever its TTLs say: they are
/// as unproven as the rest of it. Short, because Hickory also reports a DNSKEY
/// that it could not fetch as bogus, and that is often transient.
const BOGUS_LIFETIME: Duration = Duration::from_secs(10);
/// Longest lifetime of NXDOMAIN or NODATA that came without an SOA. RFC 2308
/// would not cache it at all; this much spares a server that is broken.
const NO_SOA_LIFETIME: Duration = Duration::from_secs(5);
/// First delay before a failed question is tried again. Doubles each time.
const FAILURE_FIRST: Duration = Duration::from_secs(5);
/// Longest such delay. RFC 9520 allows 5 minutes.
const FAILURE_MAX: Duration = Duration::from_secs(30);
/// How long a failure is remembered, so that the next one can double the delay.
const FAILURE_MEMORY: Duration = Duration::from_secs(120);
/// Memory for remembered failures.
const FAILURE_BYTES: u64 = 2 * 1024 * 1024;
/// Memory per remembered failure outside its name and message.
const FAILURE_OVERHEAD: usize = 512;
/// TTL on a stale record (RFC 8767 section 4).
const STALE_TTL: u32 = 30;
/// Replies that live shorter than this are not refreshed early. Must stay well
/// above the TTL cap on ordinary records in Hickory's own cache, which would
/// otherwise answer the refresh with the old records.
const PREFETCH_MIN_LIFETIME: Duration = Duration::from_secs(60);
/// Replies estimated larger than this are answered but not stored.
const MAX_ENTRY_BYTES: u32 = 64 * 1024;

/// What the store knows about a question.
#[derive(Clone, Debug)]
pub(super) enum Lookup {
    /// An unexpired reply, its TTLs reduced by its age.
    Fresh {
        reply: Reply,
        /// The reply is about to expire and worth resolving again now.
        refresh: bool,
    },
    /// An expired reply, usable only if resolution fails. Its status is
    /// [`DnssecStatus::Unchecked`], since its signatures may have expired too.
    /// It was never bogus.
    Stale(Reply),
    /// Nothing.
    Miss,
}

#[derive(Debug)]
struct Entry {
    reply: Reply,
    stored: Instant,
    lifetime: Duration,
    /// The lifetime plus any stale period.
    retain: Duration,
    weight: u32,
}

/// Tells moka when to free an entry. Whether an entry may still be *used* is
/// decided in [`Store::lookup`], against the caller's clock.
struct Retention;

impl Expiry<Question, Arc<Entry>> for Retention {
    fn expire_after_create(
        &self,
        _: &Question,
        entry: &Arc<Entry>,
        _: Instant,
    ) -> Option<Duration> {
        Some(entry.retain)
    }

    fn expire_after_update(
        &self,
        _: &Question,
        entry: &Arc<Entry>,
        _: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        Some(entry.retain)
    }
}

#[derive(Clone, Debug)]
struct Failure {
    error: AnswerError,
    retry_at: Instant,
    delay: Duration,
}

/// Replies and failures by question, bounded by memory.
#[derive(Debug)]
pub(super) struct Store {
    policy: CachePolicy,
    entries: Cache<Question, Arc<Entry>>,
    failures: Cache<Question, Failure>,
    evictions: Arc<AtomicU64>,
}

impl Store {
    pub(super) fn new(policy: CachePolicy) -> Self {
        let evictions = Arc::new(AtomicU64::new(0));
        let evicted = Arc::clone(&evictions);
        Self {
            entries: Cache::builder()
                .max_capacity(policy.max_bytes)
                .weigher(|_, entry: &Arc<Entry>| entry.weight)
                .expire_after(Retention)
                .eviction_listener(move |_, _, cause| {
                    if cause == RemovalCause::Size {
                        evicted.fetch_add(1, Relaxed);
                    }
                })
                .build(),
            failures: Cache::builder()
                .max_capacity(FAILURE_BYTES)
                .weigher(weigh_failure)
                .time_to_live(FAILURE_MEMORY)
                .build(),
            policy,
            evictions,
        }
    }

    /// Applies the TTL policy to a reply and returns how long it may be stored.
    ///
    /// Call this on every fresh reply before showing it to anyone, so that the
    /// first client and later ones see the same TTLs. Zero means do not store.
    pub(super) fn apply_policy(&self, reply: &mut Reply, question: &Question) -> Duration {
        if !matches!(
            reply.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ) {
            return Duration::ZERO;
        }
        if reply.dnssec == DnssecStatus::Bogus {
            for record in records_mut(reply) {
                record.ttl = record.ttl.min(seconds(BOGUS_LIFETIME));
            }
            return BOGUS_LIFETIME;
        }

        let floor = seconds(self.policy.min_ttl);
        let cap = seconds(self.policy.max_ttl);
        for record in records_mut(reply) {
            record.ttl = record.ttl.max(floor).min(cap);
        }

        let wanted = question.record_type;
        let negative = reply.response_code == ResponseCode::NXDomain
            || !reply
                .answers
                .iter()
                .any(|r| wanted == RecordType::ANY || r.record_type() == wanted);
        let mut lifetime = Duration::MAX;
        if negative {
            // The SOA's own TTL and MINIMUM (RFC 2308 section 5). The floor does
            // not apply. The proof beside the SOA gets the same limit.
            let limit = reply
                .authorities
                .iter()
                .filter_map(|record| match &record.data {
                    RData::SOA(soa) => Some(soa.minimum),
                    _ => None,
                })
                .min();
            let limit = limit.map_or(NO_SOA_LIFETIME, |minimum| {
                Duration::from_secs(minimum.into()).min(self.policy.max_negative_ttl)
            });
            for record in &mut reply.authorities {
                record.ttl = record.ttl.min(seconds(limit));
            }
            lifetime = limit;
        }

        // The smallest TTL anywhere in the reply, so that no record in it is
        // ever served beyond its own TTL. A positive reply always has a record.
        for record in records_mut(reply) {
            lifetime = lifetime.min(Duration::from_secs(record.ttl.into()));
        }
        lifetime
    }

    /// Stores a reply that has been through [`apply_policy`](Self::apply_policy).
    ///
    /// `now` is when its resolution started, which errs on the short side.
    pub(super) fn insert(
        &self,
        question: &Question,
        reply: Reply,
        lifetime: Duration,
        now: Instant,
    ) {
        self.failures.invalidate(question);
        let bogus = reply.dnssec == DnssecStatus::Bogus;
        if bogus && self.has_good_answer(question, now) {
            // An early refresh went wrong. What we have is still valid.
            return;
        }
        let weight = weigh(question, &reply);
        if lifetime.is_zero() || weight > MAX_ENTRY_BYTES {
            // An older entry must not outlive the news that it is wrong.
            self.entries.invalidate(question);
            return;
        }
        let stale = if bogus {
            Duration::ZERO
        } else {
            self.policy.serve_stale_for
        };
        let entry = Entry {
            reply,
            stored: now,
            lifetime,
            retain: lifetime.saturating_add(stale),
            weight,
        };
        self.entries.insert(question.clone(), Arc::new(entry));
    }

    pub(super) fn lookup(&self, question: &Question, now: Instant) -> Lookup {
        let Some(entry) = self.entries.get(question) else {
            return Lookup::Miss;
        };
        let age = now.saturating_duration_since(entry.stored);
        if age < entry.lifetime {
            // Whole seconds, rounded down: a record we would store never shows
            // TTL 0 while it is fresh.
            let elapsed = seconds(age);
            let mut reply = entry.reply.clone();
            for record in records_mut(&mut reply) {
                record.decrement_ttl(elapsed);
            }
            let refresh = self.policy.prefetch
                && entry.lifetime >= PREFETCH_MIN_LIFETIME
                && entry.lifetime - age <= entry.lifetime / 10;
            Lookup::Fresh { reply, refresh }
        } else if age < entry.retain {
            let mut reply = entry.reply.clone();
            for record in records_mut(&mut reply) {
                record.ttl = record.ttl.min(STALE_TTL);
            }
            reply.dnssec = DnssecStatus::Unchecked;
            Lookup::Stale(reply)
        } else {
            Lookup::Miss
        }
    }

    /// Remembers that a question could not be resolved. `now` is when that
    /// became known, not when the attempt began: an attempt that used its whole
    /// deadline would otherwise be forgotten as soon as it ended.
    pub(super) fn insert_failure(&self, question: &Question, error: AnswerError, now: Instant) {
        if error == AnswerError::Resolve(ResolveError::Bogus)
            && !self.has_good_answer(question, now)
        {
            // The old reply must not come back as a stale answer later.
            self.entries.invalidate(question);
        }
        let delay = match self.failures.get(question) {
            Some(previous) => (previous.delay * 2).min(FAILURE_MAX),
            None => FAILURE_FIRST,
        };
        let failure = Failure {
            error,
            retry_at: now + delay,
            delay,
        };
        self.failures.insert(question.clone(), failure);
    }

    /// The last failure, while it is too early to try again.
    pub(super) fn failure(&self, question: &Question, now: Instant) -> Option<AnswerError> {
        self.failures
            .get(question)
            .filter(|failure| now < failure.retry_at)
            .map(|failure| failure.error)
    }

    fn has_good_answer(&self, question: &Question, now: Instant) -> bool {
        self.entries.get(question).is_some_and(|entry| {
            entry.reply.dnssec != DnssecStatus::Bogus
                && now.saturating_duration_since(entry.stored) < entry.lifetime
        })
    }

    /// Entries, their estimated bytes, and evictions since start. Does moka's
    /// pending housekeeping first, so that the size is right even when no query
    /// has arrived for a while.
    pub(super) fn size(&self) -> (u64, u64, u64) {
        self.entries.run_pending_tasks();
        (
            self.entries.entry_count(),
            self.entries.weighted_size(),
            self.evictions.load(Relaxed),
        )
    }
}

fn weigh_failure(question: &Question, failure: &Failure) -> u32 {
    let message = match &failure.error {
        AnswerError::Resolve(
            ResolveError::Unreachable(text)
            | ResolveError::LimitExceeded(text)
            | ResolveError::Internal(text),
        ) => text.len(),
        AnswerError::Resolve(
            ResolveError::Timeout | ResolveError::Upstream(_) | ResolveError::Bogus,
        )
        | AnswerError::Shed
        | AnswerError::Deadline => 0,
    };
    u32::try_from(FAILURE_OVERHEAD + 2 * question.name.len() + message).unwrap_or(u32::MAX)
}

fn records_mut(reply: &mut Reply) -> impl Iterator<Item = &mut Record> {
    reply.answers.iter_mut().chain(&mut reply.authorities)
}

fn seconds(duration: Duration) -> u32 {
    u32::try_from(duration.as_secs()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::rdata::TXT;

    use super::*;
    use crate::cache::testing::{a, bogus, cname, positive, question, record, reply, soa, ttl};

    const S: Duration = Duration::from_secs(1);
    const NS: Duration = Duration::from_nanos(1);

    fn store() -> Store {
        Store::new(CachePolicy::default())
    }

    fn stale_store() -> Store {
        Store::new(CachePolicy {
            serve_stale_for: 86_400 * S,
            ..CachePolicy::default()
        })
    }

    fn put(store: &Store, question: &Question, mut reply: Reply, now: Instant) -> Duration {
        let lifetime = store.apply_policy(&mut reply, question);
        store.insert(question, reply, lifetime, now);
        lifetime
    }

    fn fresh(store: &Store, question: &Question, now: Instant) -> Option<Reply> {
        match store.lookup(question, now) {
            Lookup::Fresh { reply, .. } => Some(reply),
            _ => None,
        }
    }

    fn fresh_ttl(store: &Store, question: &Question, now: Instant) -> Option<u32> {
        fresh(store, question, now).as_ref().and_then(ttl)
    }

    #[test]
    fn ttl_counts_down_and_ends_exactly_at_expiry() {
        let (store, q, t) = (store(), question("a.test."), Instant::now());
        put(&store, &q, positive(300), t);
        assert_eq!(fresh_ttl(&store, &q, t), Some(300));
        assert_eq!(fresh_ttl(&store, &q, t + S - NS), Some(300));
        assert_eq!(fresh_ttl(&store, &q, t + S), Some(299));
        assert_eq!(fresh_ttl(&store, &q, t + 300 * S - NS), Some(1));
        // Stale answers are off by default.
        assert!(matches!(store.lookup(&q, t + 300 * S), Lookup::Miss));
        // A clock reading from before the insert must not underflow.
        assert_eq!(fresh_ttl(&store, &q, t.checked_sub(S).unwrap()), Some(300));
    }

    #[test]
    fn stale_replies_have_a_short_ttl_no_status_and_an_end() {
        let (store, q, t) = (stale_store(), question("a.test."), Instant::now());
        put(&store, &q, positive(300), t);
        for at in [300, 86_699] {
            let Lookup::Stale(stale) = store.lookup(&q, t + at * S) else {
                panic!("not stale at {at}")
            };
            assert_eq!(ttl(&stale), Some(30));
            assert_eq!(stale.dnssec, DnssecStatus::Unchecked);
        }
        assert!(matches!(store.lookup(&q, t + 86_700 * S), Lookup::Miss));
    }

    #[test]
    fn lifetimes_follow_the_policy() {
        use ResponseCode::{NXDomain, NoError, Refused, ServFail};
        let store = store();
        let q = question("a.test.");
        let nx = |authorities| reply(NXDomain, vec![], authorities);
        for (what, given, lifetime) in [
            ("plain", positive(300), 300),
            ("capped", positive(1_000_000), 86_400),
            ("zero is not stored", positive(0), 0),
            (
                "shortest link of a chain",
                reply(NoError, vec![cname(20), a(300)], vec![]),
                20,
            ),
            ("negative: soa ttl", nx(vec![soa(60, 600)]), 60),
            ("negative: soa minimum", nx(vec![soa(600, 60)]), 60),
            ("negative: soa ttl zero", nx(vec![soa(0, 60)]), 0),
            ("nodata", reply(NoError, vec![], vec![soa(600, 60)]), 60),
            ("negative cap", nx(vec![soa(86_400, 86_400)]), 900),
            (
                "chain to nodata",
                reply(NoError, vec![cname(20)], vec![soa(600, 60)]),
                20,
            ),
            (
                "chain to nxdomain",
                reply(NXDomain, vec![cname(300)], vec![soa(600, 60)]),
                60,
            ),
            ("no soa", nx(vec![]), 5),
            ("bogus", bogus(300), 10),
            ("bogus, whatever its ttl", bogus(0), 10),
            ("servfail", reply(ServFail, vec![], vec![]), 0),
            ("refused", reply(Refused, vec![a(300)], vec![]), 0),
        ] {
            let mut shown = given;
            let got = store.apply_policy(&mut shown, &q);
            assert_eq!(got, lifetime * S, "{what}");
            if shown.dnssec == DnssecStatus::Bogus {
                assert!(ttl(&shown).unwrap() <= 10, "{what}");
            } else if lifetime > 0 {
                // Clients are told no less, and records last no longer.
                assert!(ttl(&shown).is_none_or(|ttl| ttl == lifetime), "{what}");
            }
        }
        // A positive answer keeps the SOA of an SOA question at its own TTL.
        let q = Question {
            record_type: RecordType::SOA,
            ..question("a.test.")
        };
        let mut positive = reply(NoError, vec![soa(600, 60)], vec![]);
        assert_eq!(store.apply_policy(&mut positive, &q), 600 * S);
    }

    #[test]
    fn the_proof_of_a_negative_answer_lives_no_longer_than_its_soa() {
        let (store, q) = (store(), question("a.test."));
        let mut nx = reply(ResponseCode::NXDomain, vec![], vec![soa(600, 60), a(3600)]);
        store.apply_policy(&mut nx, &q);
        assert_eq!(nx.authorities[1].ttl, 60);
    }

    #[test]
    fn the_floor_raises_what_is_served_too_but_not_negatives() {
        let store = Store::new(CachePolicy {
            min_ttl: 60 * S,
            ..CachePolicy::default()
        });
        let (q, t) = (question("a.test."), Instant::now());
        assert_eq!(put(&store, &q, positive(0), t), 60 * S);
        assert_eq!(fresh_ttl(&store, &q, t), Some(60));
        let mut nx = reply(ResponseCode::NXDomain, vec![], vec![soa(5, 5)]);
        assert_eq!(store.apply_policy(&mut nx, &q), 5 * S);
    }

    #[test]
    fn names_match_without_case_and_types_do_not_mix() {
        let (store, t) = (store(), Instant::now());
        put(&store, &question("a.test."), positive(300), t);
        assert!(fresh(&store, &question("A.TEST."), t).is_some());
        let aaaa = Question {
            record_type: RecordType::AAAA,
            ..question("a.test.")
        };
        assert!(matches!(store.lookup(&aaaa, t), Lookup::Miss));
    }

    #[test]
    fn a_bogus_reply_keeps_its_status_until_it_is_gone() {
        for store in [store(), stale_store()] {
            let (q, t) = (question("a.test."), Instant::now());
            // It replaces a good entry that has expired.
            put(&store, &q, positive(300), t);
            let t = t + 300 * S;
            put(&store, &q, bogus(3600), t);
            for age in [Duration::ZERO, 5 * S, 10 * S - NS] {
                let found = fresh(&store, &q, t + age).unwrap();
                assert_eq!(found.dnssec, DnssecStatus::Bogus);
            }
            // Not even as a stale answer, which would carry no status.
            assert!(matches!(store.lookup(&q, t + 10 * S), Lookup::Miss));
        }
    }

    #[test]
    fn a_refresh_that_fails_validation_leaves_a_valid_answer_alone() {
        let (store, q, t) = (stale_store(), question("a.test."), Instant::now());
        put(&store, &q, positive(300), t);
        put(&store, &q, bogus(300), t + 280 * S);
        store.insert_failure(&q, ResolveError::Bogus.into(), t + 280 * S);
        let found = fresh(&store, &q, t + 280 * S).unwrap();
        assert_eq!(found.dnssec, DnssecStatus::Secure);
        // Once it has expired, failed validation removes it for good.
        store.insert_failure(&q, ResolveError::Bogus.into(), t + 300 * S);
        assert!(matches!(store.lookup(&q, t + 300 * S), Lookup::Miss));
    }

    #[test]
    fn failures_back_off_and_are_forgotten_on_success() {
        let (store, q, mut t) = (store(), question("a.test."), Instant::now());
        for delay in [5, 10, 20, 30, 30] {
            store.insert_failure(&q, ResolveError::Timeout.into(), t);
            assert!(store.failure(&q, t + delay * S - NS).is_some());
            t += delay * S;
            assert!(store.failure(&q, t).is_none());
        }
        assert!(store.failure(&question("b.test."), t).is_none());
        put(&store, &q, positive(1), t);
        store.insert_failure(&q, ResolveError::Timeout.into(), t);
        assert!(store.failure(&q, t + 5 * S).is_none());
    }

    #[test]
    fn remembered_failures_are_bounded_by_bytes() {
        let (store, t) = (store(), Instant::now());
        for i in 0..5_000 {
            let error = ResolveError::Internal("x".repeat(2_000));
            store.insert_failure(&question(&format!("x{i}.test.")), error.into(), t);
        }
        store.failures.run_pending_tasks();
        assert!(store.failures.weighted_size() <= FAILURE_BYTES);
        assert!(store.failures.entry_count() > 500);
    }

    #[test]
    fn a_flood_of_unique_names_stays_in_budget_and_spares_popular_ones() {
        let budget = 2 * 1024 * 1024;
        let store = Store::new(CachePolicy {
            max_bytes: budget,
            ..CachePolicy::default()
        });
        let t = Instant::now();
        let popular: Vec<_> = (0..200)
            .map(|i| question(&format!("popular{i}.test.")))
            .collect();
        for q in &popular {
            put(&store, q, positive(3600), t);
        }
        std::thread::scope(|scope| {
            for thread in 0..4 {
                let (store, popular) = (&store, &popular);
                scope.spawn(move || {
                    for i in 0..15_000 {
                        let unique = question(&format!("x{thread}-{i}.test."));
                        put(store, &unique, positive(3600), t);
                        store.lookup(&popular[i % popular.len()], t);
                    }
                });
            }
        });
        let (entries, bytes, evictions) = store.size();
        assert!(bytes <= budget, "{bytes}");
        assert!(entries > 500, "{entries}");
        assert!(evictions > 50_000, "{evictions}");
        let kept = popular
            .iter()
            .filter(|q| fresh(&store, q, t).is_some())
            .count();
        assert!(kept >= 190, "kept {kept} of 200");
    }

    #[test]
    fn an_oversized_reply_is_not_stored_and_removes_the_old_one() {
        let (store, t) = (store(), Instant::now());
        let q = Question {
            record_type: RecordType::TXT,
            ..question("a.test.")
        };
        let txt = |strings: usize| {
            let data = TXT::try_new((0..strings).map(|_| [b'x'; 255])).unwrap();
            reply(
                ResponseCode::NoError,
                vec![record(300, RData::TXT(data))],
                vec![],
            )
        };
        put(&store, &q, txt(1), t);
        assert!(fresh(&store, &q, t).is_some());
        put(&store, &q, txt(255), t);
        assert!(matches!(store.lookup(&q, t), Lookup::Miss));
    }
}
