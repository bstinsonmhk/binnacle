//! The cache in front of a resolver, and the limits on what a miss may cost.

use std::{
    collections::HashMap,
    panic::AssertUnwindSafe,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use futures_util::FutureExt;
use hickory_proto::op::ResponseCode;
use tokio::{
    runtime::Handle,
    sync::{Semaphore, watch},
    time::{Instant, timeout},
};

use super::{
    CachePolicy, CacheStats, MAX_RESOLUTIONS, MAX_RESOLUTIONS_PER_CLIENT, MAX_WAITING,
    RESOLVE_DEADLINE,
    store::{Lookup, Store},
};
use crate::{
    client::ClientGroup,
    dns::{DnssecStatus, Question, Reply},
    resolve::{ResolveError, ResolveRequest, ResolveStats, Resolver},
};

/// How long a client waits for a fresh answer when there is a stale one.
const STALE_CLIENT_TIMEOUT: Duration = Duration::from_millis(1800);
/// Resolutions in progress before early refreshes are skipped.
const MAX_RESOLUTIONS_FOR_PREFETCH: usize = 64;

/// What the cache did for a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheLookup {
    /// The cache had the reply.
    Hit,
    /// The cache had a reply past its TTL, and it was used because resolving
    /// failed or was slow.
    Stale,
    /// The cache did not have the reply.
    Miss,
    /// The cache remembered that the question failed moments ago. Not a hit, or
    /// the hit rate would look excellent during an outage.
    RememberedFailure,
}

/// A reply, or why there is none, and where that came from.
#[derive(Clone, Debug)]
pub struct Answer {
    /// The reply. It may be bogus: whoever shows it to a client must check
    /// [`Reply::dnssec`], whatever `cache` says.
    pub reply: Result<Reply, AnswerError>,
    /// What the cache did.
    pub cache: CacheLookup,
    /// How long this question waited for the resolver, or `None` if the resolver
    /// was not asked.
    pub upstream: Option<Duration>,
}

/// Why a question has no answer.
///
/// Separate from [`ResolveError`] so that no [`Resolver`] can claim a cause that
/// only this stage can know.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum AnswerError {
    /// Too much was going on, in total or for this client, so the question was
    /// refused at once. See the limits in [`cache`](crate::cache).
    #[error("too many resolutions in progress")]
    Shed,
    /// The resolver was still busy after [`RESOLVE_DEADLINE`].
    #[error("the resolution took too long")]
    Deadline,
    /// The resolver failed.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
}

/// The cache in front of a [`Resolver`]. Clones share everything.
#[derive(Clone)]
pub struct CachingResolver {
    shared: Arc<Shared>,
}

struct Shared {
    store: Store,
    resolver: Arc<dyn Resolver>,
    /// Where resolutions run, or `None` for the runtime of whoever asks.
    runtime: Option<Handle>,
    /// The lock is taken on misses only, and never held while waiting.
    flights: Mutex<Flights>,
    /// One permit for each client that waits for a flight.
    waiting: Semaphore,
    counters: Counters,
}

/// The resolutions in progress.
#[derive(Default)]
struct Flights {
    /// Its size is what [`MAX_RESOLUTIONS`] limits.
    by_question: HashMap<Question, Flight>,
    /// How many of them each client started. Nobody is listed with zero.
    by_client: HashMap<ClientGroup, usize>,
}

/// Why a flight was not started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Full {
    /// There are too many.
    Total,
    /// This client started too many of them.
    Client,
}

/// Where to wait for the result of a resolution in progress.
type Flight = watch::Receiver<Option<Landed>>;

/// The result of a flight.
#[derive(Clone)]
struct Landed {
    reply: Result<Arc<Reply>, AnswerError>,
    /// [`CacheLookup::Miss`] if the resolver was asked. Otherwise an earlier
    /// flight had just left its result in the store.
    cache: CacheLookup,
}

#[derive(Default)]
struct Counters {
    hits: AtomicU64,
    stale: AtomicU64,
    misses: AtomicU64,
    remembered_failures: AtomicU64,
    coalesced: AtomicU64,
    shed: AtomicU64,
    shed_over_share: AtomicU64,
    deadline_timeouts: AtomicU64,
    prefetches: AtomicU64,
    resolver: ResolveStats,
}

impl CachingResolver {
    /// Puts an empty cache in front of `resolver`, and runs resolutions on the
    /// runtime of whoever asks. For tests; see [`with_runtime`](Self::with_runtime).
    ///
    /// Build a new one when the same question would now be resolved differently,
    /// for example with another trust anchor. Changes to blocklists, allows and
    /// local records do not need that: they are decided before the cache.
    pub fn new(resolver: Arc<dyn Resolver>) -> Self {
        Self::with_policy(resolver, CachePolicy::default())
    }

    /// Like [`new`](Self::new), but runs resolutions on a runtime of their own.
    ///
    /// Validating signatures computes without yielding. A Tokio worker that does
    /// so while it holds the I/O driver stops every socket and timer of its
    /// runtime, idle workers or not, and with them every cached answer. This way
    /// only other resolutions can be held up.
    pub fn with_runtime(resolver: Arc<dyn Resolver>, runtime: Handle) -> Self {
        Self::build(resolver, CachePolicy::default(), Some(runtime))
    }

    fn with_policy(resolver: Arc<dyn Resolver>, policy: CachePolicy) -> Self {
        Self::build(resolver, policy, None)
    }

    fn build(resolver: Arc<dyn Resolver>, policy: CachePolicy, runtime: Option<Handle>) -> Self {
        Self {
            shared: Arc::new(Shared {
                store: Store::new(policy),
                resolver,
                runtime,
                flights: Mutex::default(),
                waiting: Semaphore::new(MAX_WAITING),
                counters: Counters::default(),
            }),
        }
    }

    /// Answers from the cache, or else resolves. Must run inside Tokio.
    ///
    /// Waits for at most [`RESOLVE_DEADLINE`]. Dropping the returned future is
    /// safe: the resolution goes on for the other clients that wait for it, and
    /// its result is cached either way.
    ///
    /// `client` is who pays for a resolution that this question starts.
    pub async fn answer(
        &self,
        request: &ResolveRequest,
        client: ClientGroup,
        now: std::time::Instant,
    ) -> Answer {
        let question = &request.question;
        let Shared {
            store, counters, ..
        } = &*self.shared;

        let stale = match store.lookup(question, now) {
            Lookup::Fresh { reply, refresh } => {
                if refresh {
                    self.prefetch(request, client, now);
                }
                count(&counters.hits);
                return Answer {
                    reply: Ok(reply),
                    cache: CacheLookup::Hit,
                    upstream: None,
                };
            }
            Lookup::Stale(reply) => Some(reply),
            Lookup::Miss => None,
        };

        let mut answer = if let Some(error) = store.failure(question, now) {
            Answer {
                reply: Err(error),
                cache: CacheLookup::RememberedFailure,
                upstream: None,
            }
        } else {
            let patience = match stale {
                Some(_) => STALE_CLIENT_TIMEOUT,
                None => RESOLVE_DEADLINE,
            };
            self.resolve(request, client, now, patience).await
        };

        if let (Err(error), Some(reply)) = (&answer.reply, stale)
            // Failed validation is an answer. Hiding it would be a hole.
            && *error != AnswerError::Resolve(ResolveError::Bogus)
        {
            answer.reply = Ok(reply);
            answer.cache = CacheLookup::Stale;
        }
        count(match answer.cache {
            CacheLookup::Hit => &counters.hits,
            CacheLookup::Stale => &counters.stale,
            CacheLookup::Miss => &counters.misses,
            CacheLookup::RememberedFailure => &counters.remembered_failures,
        });
        answer
    }

    /// Counters and sizes, for metrics.
    pub fn stats(&self) -> CacheStats {
        let counters = &self.shared.counters;
        let (entries, bytes, evictions) = self.shared.store.size();
        CacheStats {
            entries,
            bytes,
            in_flight: self.shared.flights().by_question.len() as u64,
            hits: counters.hits.load(Relaxed),
            stale: counters.stale.load(Relaxed),
            misses: counters.misses.load(Relaxed),
            remembered_failures: counters.remembered_failures.load(Relaxed),
            coalesced: counters.coalesced.load(Relaxed),
            shed: counters.shed.load(Relaxed),
            shed_over_share: counters.shed_over_share.load(Relaxed),
            deadline_timeouts: counters.deadline_timeouts.load(Relaxed),
            prefetches: counters.prefetches.load(Relaxed),
            evictions,
            resolver: counters.resolver.counts(),
        }
    }

    /// Waits for the resolution of this question, for as long as `patience`.
    ///
    /// The resolution has a deadline of its own, which normally comes first. It
    /// cannot interrupt a resolver that computes without yielding, but if that
    /// happens on another runtime, this one lets the client go in time.
    async fn resolve(
        &self,
        request: &ResolveRequest,
        client: ClientGroup,
        now: std::time::Instant,
        patience: Duration,
    ) -> Answer {
        let asked = Instant::now();
        // Not remembered as a failure: it says nothing about this question.
        let shed = || {
            count(&self.shared.counters.shed);
            Answer {
                reply: Err(AnswerError::Shed),
                cache: CacheLookup::Miss,
                upstream: None,
            }
        };
        let Ok(_place) = self.shared.waiting.try_acquire() else {
            return shed();
        };
        let mut flight = match self.join(request, client, now, MAX_RESOLUTIONS) {
            Ok((flight, started)) => {
                if !started {
                    count(&self.shared.counters.coalesced);
                }
                flight
            }
            Err(full) => {
                if full == Full::Client {
                    count(&self.shared.counters.shed_over_share);
                }
                return shed();
            }
        };
        let landed = match timeout(patience, flight.wait_for(Option::is_some)).await {
            Ok(Ok(landed)) => landed.clone(),
            Ok(Err(_)) => None,
            Err(_) => Some(Landed::failed(AnswerError::Deadline)),
        };
        let Landed { reply, cache } = landed.unwrap_or_else(Landed::ended_early);
        Answer {
            reply: reply.map(Arc::unwrap_or_clone),
            cache,
            upstream: (cache == CacheLookup::Miss).then(|| asked.elapsed()),
        }
    }

    /// Resolves in the background, unless the server has better things to do.
    fn prefetch(&self, request: &ResolveRequest, client: ClientGroup, now: std::time::Instant) {
        if self.shared.store.failure(&request.question, now).is_none() {
            // Nobody waits for it, so it does not matter whether it started.
            let _ = self.join(request, client, now, MAX_RESOLUTIONS_FOR_PREFETCH);
        }
    }

    /// Joins the resolution of this question, or starts it if there is none and
    /// fewer than `limit` are in progress. Says whether it started it.
    fn join(
        &self,
        request: &ResolveRequest,
        client: ClientGroup,
        now: std::time::Instant,
        limit: usize,
    ) -> Result<(Flight, bool), Full> {
        let question = &request.question;
        let sender = {
            let mut flights = self.shared.flights();
            if let Some(flight) = flights.by_question.get(question) {
                return Ok((flight.clone(), false));
            }
            flights.start(question, client, limit)?
        };
        let flight = sender.subscribe();

        // A task of its own, so that no client owns the resolution and one that
        // leaves, the first included, does not cancel it for the others.
        let landing = Landing {
            shared: Arc::clone(&self.shared),
            question: question.clone(),
            client,
            sender,
            landed: None,
        };
        let request = request.clone();
        let runtime = self.shared.runtime.clone();
        let task = async move {
            let landed = landing.shared.fly(&request, now).await;
            landing.land(landed);
        };
        match runtime {
            Some(runtime) => drop(runtime.spawn(task)),
            None => drop(tokio::spawn(task)),
        }
        Ok((flight, true))
    }
}

impl Flights {
    /// Takes a slot, and charges it to `client`.
    fn start(
        &mut self,
        question: &Question,
        client: ClientGroup,
        limit: usize,
    ) -> Result<watch::Sender<Option<Landed>>, Full> {
        if self.by_question.len() >= limit {
            return Err(Full::Total);
        }
        let share = self.by_client.get(&client).copied().unwrap_or_default();
        if share >= MAX_RESOLUTIONS_PER_CLIENT {
            return Err(Full::Client);
        }
        let (sender, receiver) = watch::channel(None);
        self.by_question.insert(question.clone(), receiver);
        self.by_client.insert(client, share + 1);
        Ok(sender)
    }

    /// Gives the slot back.
    fn end(&mut self, question: &Question, client: ClientGroup) {
        self.by_question.remove(question);
        if let Some(share) = self.by_client.get_mut(&client) {
            *share = share.saturating_sub(1);
            if *share == 0 {
                self.by_client.remove(&client);
            }
        }
    }
}

impl Shared {
    fn flights(&self) -> MutexGuard<'_, Flights> {
        self.flights.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Resolves one question and stores the outcome.
    async fn fly(&self, request: &ResolveRequest, now: std::time::Instant) -> Landed {
        let question = &request.question;
        // An earlier flight may have landed between our client's lookup and the
        // start of this one. Its result is good enough.
        let early = match self.store.lookup(question, now) {
            Lookup::Fresh {
                reply,
                refresh: false,
            } => {
                return Landed {
                    reply: Ok(Arc::new(reply)),
                    cache: CacheLookup::Hit,
                };
            }
            Lookup::Fresh { refresh: true, .. } => true,
            Lookup::Stale(_) | Lookup::Miss => false,
        };
        if let Some(error) = self.store.failure(question, now) {
            return Landed {
                reply: Err(error),
                cache: CacheLookup::RememberedFailure,
            };
        }

        if early {
            count(&self.counters.prefetches);
        }
        let started = Instant::now();
        let before = request.stats.counts();
        // A resolver should not panic. One that does is a failure like any other,
        // so that whatever set it off cannot be repeated at full speed.
        // Unwinding cannot leave anything half done here: we hold nothing.
        let resolving = AssertUnwindSafe(self.resolver.resolve(request)).catch_unwind();
        let result = match timeout(RESOLVE_DEADLINE, resolving).await {
            Ok(Ok(result)) => result.and_then(usable).map_err(AnswerError::from),
            Ok(Err(_panic)) => {
                let error = ResolveError::Internal("the resolver panicked".to_owned());
                Err(error.into())
            }
            Err(_) => {
                count(&self.counters.deadline_timeouts);
                Err(AnswerError::Deadline)
            }
        };
        let landed = now + started.elapsed();
        // The difference, in case the request was used before.
        self.counters
            .resolver
            .add(request.stats.counts().since(before));
        match result {
            Ok(mut reply) => {
                let lifetime = self.store.apply_policy(&mut reply, question);
                // Cloning also sheds the spare capacity of the lists.
                self.store
                    .insert(question, reply.clone(), lifetime, now, landed);
                Landed {
                    reply: Ok(Arc::new(reply)),
                    cache: CacheLookup::Miss,
                }
            }
            Err(error) => {
                self.store.insert_failure(question, error.clone(), landed);
                Landed::failed(error)
            }
        }
    }
}

impl Landed {
    /// The resolver was asked, and this is what came of it.
    fn failed(error: AnswerError) -> Self {
        Self {
            reply: Err(error),
            cache: CacheLookup::Miss,
        }
    }

    fn ended_early() -> Self {
        let error = ResolveError::Internal("the resolution ended without a result".to_owned());
        Self::failed(error.into())
    }
}

/// Ends a flight when its task does, even by panic: frees its slot, then tells
/// the clients. The store is filled first, so a later client finds either the
/// flight or its result, unless that is one the store does not keep, such as a
/// reply with TTL 0.
struct Landing {
    shared: Arc<Shared>,
    question: Question,
    client: ClientGroup,
    sender: watch::Sender<Option<Landed>>,
    landed: Option<Landed>,
}

impl Landing {
    fn land(mut self, landed: Landed) {
        self.landed.replace(landed);
    }
}

impl Drop for Landing {
    fn drop(&mut self) {
        self.shared.flights().end(&self.question, self.client);
        let landed = self.landed.take().unwrap_or_else(Landed::ended_early);
        self.sender.send_replace(Some(landed));
    }
}

/// Turns a reply that answers nothing into the error it stands for, so that it
/// is remembered like any other failure and not asked for again at once.
fn usable(reply: Reply) -> Result<Reply, ResolveError> {
    match reply.response_code {
        ResponseCode::NoError | ResponseCode::NXDomain => Ok(reply),
        _ if reply.dnssec == DnssecStatus::Bogus => Err(ResolveError::Bogus),
        code => Err(ResolveError::Upstream(code)),
    }
}

fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Relaxed);
}

#[cfg(test)]
mod stress;

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use async_trait::async_trait;

    use super::*;
    use crate::{
        cache::testing::{ME, bogus, client, positive, question, reply, ttl},
        dns::QueryFlags,
        resolve::ResolveCounts,
    };

    const S: Duration = Duration::from_secs(1);

    /// Counts calls, waits, then gives the result of `f`.
    struct Fake<F> {
        calls: AtomicUsize,
        delay: Duration,
        f: F,
    }

    impl<F> Fake<F> {
        fn calls(&self) -> usize {
            self.calls.load(Relaxed)
        }
    }

    #[async_trait]
    impl<F> Resolver for Fake<F>
    where
        F: Fn(usize) -> Result<Reply, ResolveError> + Send + Sync + 'static,
    {
        async fn resolve(&self, request: &ResolveRequest) -> Result<Reply, ResolveError> {
            let call = self.calls.fetch_add(1, Relaxed);
            let one = ResolveCounts {
                queries: 1,
                ..ResolveCounts::default()
            };
            request.stats.add(one);
            tokio::time::sleep(self.delay).await;
            (self.f)(call)
        }
    }

    /// `f` gets the number of earlier calls.
    fn rig<F>(delay: Duration, f: F) -> (CachingResolver, Arc<Fake<F>>)
    where
        F: Fn(usize) -> Result<Reply, ResolveError> + Send + Sync + 'static,
    {
        rig_with(CachePolicy::default(), delay, f)
    }

    fn rig_with<F>(policy: CachePolicy, delay: Duration, f: F) -> (CachingResolver, Arc<Fake<F>>)
    where
        F: Fn(usize) -> Result<Reply, ResolveError> + Send + Sync + 'static,
    {
        let fake = Arc::new(Fake {
            calls: AtomicUsize::new(0),
            delay,
            f,
        });
        (CachingResolver::with_policy(fake.clone(), policy), fake)
    }

    fn stale_on() -> CachePolicy {
        CachePolicy {
            serve_stale_for: 86_400 * S,
            ..CachePolicy::default()
        }
    }

    fn request_for(name: &str) -> ResolveRequest {
        ResolveRequest {
            question: question(name),
            flags: QueryFlags::default(),
            stats: Arc::default(),
        }
    }

    fn request() -> ResolveRequest {
        request_for("a.test.")
    }

    fn now() -> std::time::Instant {
        std::time::Instant::now()
    }

    fn ask(
        resolver: &CachingResolver,
        request: ResolveRequest,
        now: std::time::Instant,
    ) -> tokio::task::JoinHandle<Answer> {
        ask_as(ME, resolver, request, now)
    }

    fn ask_as(
        client: ClientGroup,
        resolver: &CachingResolver,
        request: ResolveRequest,
        now: std::time::Instant,
    ) -> tokio::task::JoinHandle<Answer> {
        let resolver = resolver.clone();
        tokio::spawn(async move { resolver.answer(&request, client, now).await })
    }

    /// Starts `count` resolutions of different names and lets them begin. They
    /// come from as many clients as it takes for all to stay within their share.
    async fn fill(
        resolver: &CachingResolver,
        count: usize,
        now: std::time::Instant,
    ) -> Vec<tokio::task::JoinHandle<Answer>> {
        let clients = (0..count)
            .map(|i| {
                let request = request_for(&format!("x{i}.test."));
                ask_as(client(1 + i / 64), resolver, request, now)
            })
            .collect();
        tokio::time::sleep(S / 100).await;
        clients
    }

    #[tokio::test(start_paused = true)]
    async fn a_hundred_identical_misses_cause_one_resolution() {
        // TTL 0, so nothing is stored and only the flight can serve the others.
        let (resolver, fake) = rig(S / 5, |_| Ok(positive(0)));
        let t = now();
        let clients: Vec<_> = (0..100).map(|_| ask(&resolver, request(), t)).collect();
        for client in clients {
            let answer = client.await.unwrap();
            assert!(answer.reply.is_ok());
            assert_eq!(answer.cache, CacheLookup::Miss);
            assert_eq!(answer.upstream, Some(S / 5));
        }
        assert_eq!(fake.calls(), 1);
        let stats = resolver.stats();
        assert_eq!((stats.misses, stats.hits), (100, 0));
        assert_eq!((stats.coalesced, stats.in_flight), (99, 0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn clients_arriving_as_a_flight_lands_do_not_start_another() {
        // No delay: lookups constantly race with inserts and flight removal.
        for outcome in [Ok(positive(300)), Err(ResolveError::Timeout)] {
            for _ in 0..200 {
                let outcome = outcome.clone();
                let (resolver, fake) = rig(Duration::ZERO, move |_| outcome.clone());
                let t = now();
                let clients: Vec<_> = (0..32).map(|_| ask(&resolver, request(), t)).collect();
                for client in clients {
                    let _ = client.await.unwrap();
                }
                assert_eq!(fake.calls(), 1);
            }
        }
    }

    /// The race above, forced: this client looked before the first flight
    /// landed, and joins after.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_looked_too_early_gets_the_landed_result() {
        for outcome in [Ok(positive(300)), Err(ResolveError::Timeout)] {
            let landed = match outcome {
                Ok(_) => CacheLookup::Hit,
                Err(_) => CacheLookup::RememberedFailure,
            };
            let (resolver, fake) = rig(Duration::ZERO, move |_| outcome.clone());
            let t = now();
            for (cache, asked) in [(CacheLookup::Miss, true), (landed, false)] {
                let answer = resolver.resolve(&request(), ME, t, S).await;
                assert_eq!(answer.reply.is_ok(), landed == CacheLookup::Hit);
                assert_eq!((answer.cache, answer.upstream.is_some()), (cache, asked));
            }
            assert_eq!(fake.calls(), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_leaves_does_not_cancel_the_resolution() {
        let (resolver, fake) = rig(S, |_| Ok(positive(300)));
        let t = now();
        // The first client starts the resolution; the second joins; the first
        // is dropped, as when its connection closes.
        let first = ask(&resolver, request(), t);
        tokio::time::sleep(S / 10).await;
        let second = ask(&resolver, request(), t);
        tokio::time::sleep(S / 10).await;
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(second.await.unwrap().reply.is_ok());

        // And with nobody left at all, the result is still cached.
        let alone = request_for("b.test.");
        timeout(S / 10, resolver.answer(&alone, ME, t))
            .await
            .unwrap_err();
        tokio::time::sleep(S).await;
        let answer = resolver.answer(&alone, ME, t).await;
        assert_eq!(answer.cache, CacheLookup::Hit);
        assert_eq!(answer.upstream, None);
        assert_eq!(fake.calls(), 2);
    }

    /// The slot comes back at once, and the name after the usual back-off, not
    /// before: whatever set off the panic could be sent again and again.
    #[tokio::test(start_paused = true)]
    async fn a_panic_does_not_block_the_name_for_longer_than_a_failure() {
        let (resolver, fake) = rig(Duration::ZERO, |call| {
            assert!(call > 0, "deliberate");
            Ok(positive(300))
        });
        let t = now();
        for (at, cache) in [(0, CacheLookup::Miss), (4, CacheLookup::RememberedFailure)] {
            let answer = resolver.answer(&request(), ME, t + at * S).await;
            assert_eq!(answer.cache, cache);
            assert!(matches!(
                answer.reply.unwrap_err(),
                AnswerError::Resolve(ResolveError::Internal(_))
            ));
            assert_eq!((fake.calls(), resolver.stats().in_flight), (1, 0));
        }
        let answer = resolver.answer(&request(), ME, t + 6 * S).await;
        assert!(answer.reply.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_ends_a_resolution_and_only_its_own_name_suffers() {
        let (resolver, fake) = rig(1000 * S, |_| Ok(positive(300)));
        let (t, begin) = (now(), Instant::now());
        // The second client joins late and must not wait for longer.
        let first = ask(&resolver, request(), t);
        tokio::time::sleep(3 * S).await;
        let second = ask(&resolver, request(), t + 3 * S);
        for (client, waited) in [(first, 5), (second, 2)] {
            let answer = client.await.unwrap();
            assert_eq!(answer.reply.unwrap_err(), AnswerError::Deadline);
            assert_eq!(answer.cache, CacheLookup::Miss);
            assert_eq!(answer.upstream.unwrap().as_secs(), waited);
        }
        assert_eq!(begin.elapsed().as_secs(), 5);
        tokio::task::yield_now().await;
        let stats = resolver.stats();
        assert_eq!((stats.deadline_timeouts, stats.in_flight), (1, 0));

        // The delay before the next try counts from the end of this one.
        let answer = resolver.answer(&request(), ME, t + 9 * S).await;
        assert_eq!(answer.reply.unwrap_err(), AnswerError::Deadline);
        assert_eq!(answer.cache, CacheLookup::RememberedFailure);
        assert_eq!(answer.upstream, None);
        assert_eq!(fake.calls(), 1);
        assert_eq!(resolver.stats().remembered_failures, 1);
        // Another name is tried at once, and this one again when its time is up.
        let _other = ask(&resolver, request_for("b.test."), t + 9 * S);
        let _again = ask(&resolver, request(), t + 11 * S);
        tokio::time::sleep(S).await;
        assert_eq!(fake.calls(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn too_many_resolutions_are_shed_at_once_and_not_remembered() {
        let (resolver, fake) = rig(S, |_| Ok(positive(300)));
        let t = now();
        let hot = resolver.answer(&request_for("hot.test."), ME, t).await;
        assert!(hot.reply.is_ok());

        let running = fill(&resolver, MAX_RESOLUTIONS, t).await;
        assert_eq!(resolver.stats().in_flight, 256);

        let begin = Instant::now();
        let answer = resolver.answer(&request(), ME, t).await;
        assert_eq!(answer.reply.unwrap_err(), AnswerError::Shed);
        assert_eq!((answer.cache, answer.upstream), (CacheLookup::Miss, None));
        assert_eq!(begin.elapsed(), Duration::ZERO);
        assert_eq!(resolver.stats().shed, 1);
        // Full or not, a cached answer is served and a client may join.
        let hot = resolver.answer(&request_for("hot.test."), ME, t).await;
        assert_eq!(hot.cache, CacheLookup::Hit);
        let joined = ask(&resolver, request_for("x0.test."), t);

        for client in running {
            assert!(client.await.unwrap().reply.is_ok());
        }
        assert!(joined.await.unwrap().reply.is_ok());
        assert_eq!(fake.calls(), 1 + 256);
        // The question that was shed is fine as soon as there is room.
        assert!(resolver.answer(&request(), ME, t).await.reply.is_ok());
        assert_eq!(resolver.stats().shed, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_clients_do_not_use_up_the_limit() {
        let (resolver, fake) = rig(S, |_| Ok(positive(300)));
        let t = now();
        let clients: Vec<_> = (0..1000).map(|_| ask(&resolver, request(), t)).collect();
        tokio::time::sleep(S / 10).await;
        assert!(
            resolver
                .answer(&request_for("b.test."), ME, t)
                .await
                .reply
                .is_ok()
        );
        for client in clients {
            assert!(client.await.unwrap().reply.is_ok());
        }
        assert_eq!((fake.calls(), resolver.stats().shed), (2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn what_the_resolver_did_is_counted_once_however_it_ends() {
        let (resolver, fake) = rig(S, |call| match call {
            0 => Err(ResolveError::Timeout),
            1 => panic!("as a test"),
            _ => Ok(positive(300)),
        });
        let t = now();
        // The same request each time: only what is new may be added.
        let request = request();
        for call in 0..3 {
            let _ = resolver.answer(&request, ME, t + 60 * call * S).await;
        }
        // From the cache, and coalesced.
        let _ = resolver.answer(&request, ME, t + 121 * S).await;
        let others: Vec<_> = (0..5)
            .map(|_| ask(&resolver, request_for("b.test."), t))
            .collect();
        for other in others {
            other.await.unwrap();
        }
        assert_eq!((fake.calls(), resolver.stats().resolver.queries), (4, 4));
    }

    #[tokio::test(start_paused = true)]
    async fn slots_come_back_after_timeouts_and_departures() {
        let (resolver, _) = rig(1000 * S, |_| Ok(positive(300)));
        let t = now();
        for client in fill(&resolver, MAX_RESOLUTIONS, t).await {
            client.abort();
        }
        // The clients are gone but the work goes on, so the slots stay taken.
        tokio::time::sleep(S).await;
        assert_eq!(resolver.stats().in_flight, 256);
        tokio::time::sleep(4 * S).await;
        let stats = resolver.stats();
        assert_eq!((stats.in_flight, stats.deadline_timeouts), (0, 256));
    }

    #[tokio::test(start_paused = true)]
    async fn a_bogus_reply_never_comes_back_as_a_clean_hit() {
        for policy in [CachePolicy::default(), stale_on()] {
            let (resolver, fake) = rig_with(policy, Duration::ZERO, |call| match call {
                0 => Ok(bogus(3600)),
                _ => Err(ResolveError::Timeout),
            });
            let t = now();
            for (at, cache) in [
                (0, CacheLookup::Miss),
                (0, CacheLookup::Hit),
                (9, CacheLookup::Hit),
            ] {
                let answer = resolver.answer(&request(), ME, t + at * S).await;
                assert_eq!(answer.cache, cache);
                assert_eq!(answer.reply.unwrap().dnssec, DnssecStatus::Bogus);
            }
            assert_eq!(fake.calls(), 1);
            // Expired: asked again, and not kept as a stale answer.
            let answer = resolver.answer(&request(), ME, t + 10 * S).await;
            assert_eq!(answer.reply.unwrap_err(), ResolveError::Timeout.into());
            assert_eq!(fake.calls(), 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn clients_that_share_a_bogus_resolution_all_learn_its_status() {
        let (resolver, _) = rig(S, |_| Ok(bogus(300)));
        let t = now();
        let clients: Vec<_> = [true, false, true]
            .into_iter()
            .map(|checking_disabled| {
                let mut request = request();
                request.flags.checking_disabled = checking_disabled;
                ask(&resolver, request, t)
            })
            .collect();
        for client in clients {
            let answer = client.await.unwrap();
            assert_eq!(answer.reply.unwrap().dnssec, DnssecStatus::Bogus);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn other_response_codes_are_failures_and_are_remembered() {
        let (resolver, fake) = rig(Duration::ZERO, |_| {
            Ok(reply(ResponseCode::Refused, vec![], vec![]))
        });
        let t = now();
        for at in [0, 4] {
            let answer = resolver.answer(&request(), ME, t + at * S).await;
            let error = ResolveError::Upstream(ResponseCode::Refused);
            assert_eq!(answer.reply.unwrap_err(), error.into());
        }
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn failures_are_remembered_and_stale_answers_are_off_by_default() {
        let (resolver, fake) = rig(Duration::ZERO, |call| match call {
            0 => Ok(positive(300)),
            _ => Err(ResolveError::Timeout),
        });
        let t = now();
        assert!(resolver.answer(&request(), ME, t).await.reply.is_ok());
        for (at, cache, asked) in [
            (300, CacheLookup::Miss, true),
            (304, CacheLookup::RememberedFailure, false),
        ] {
            let answer = resolver.answer(&request(), ME, t + at * S).await;
            assert_eq!(answer.reply.unwrap_err(), ResolveError::Timeout.into());
            assert_eq!((answer.cache, answer.upstream.is_some()), (cache, asked));
        }
        assert_eq!(fake.calls(), 2);
        // No early refresh either.
        assert_eq!(resolver.stats().prefetches, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn stale_answers_cover_failures_but_not_failed_validation() {
        let (resolver, fake) = rig_with(stale_on(), Duration::ZERO, |call| match call {
            0 => Ok(positive(300)),
            2 => Err(ResolveError::Bogus),
            _ => Err(ResolveError::Timeout),
        });
        let t = now();
        assert!(resolver.answer(&request(), ME, t).await.reply.is_ok());
        // Expired, and the attempt fails: stale. No new attempt for 5 s.
        for (at, waited) in [(300, true), (304, false)] {
            let answer = resolver.answer(&request(), ME, t + at * S).await;
            assert_eq!(answer.cache, CacheLookup::Stale);
            assert_eq!(answer.upstream.is_some(), waited);
            assert_eq!(ttl(&answer.reply.unwrap()), Some(30));
        }
        assert_eq!(fake.calls(), 2);
        // Failed validation is never papered over, now or by later failures.
        for (at, error, calls) in [
            (306, ResolveError::Bogus, 3),
            (307, ResolveError::Bogus, 3),
            (330, ResolveError::Timeout, 4),
        ] {
            let answer = resolver.answer(&request(), ME, t + at * S).await;
            assert_eq!(answer.reply.unwrap_err(), error.into(), "at {at}");
            assert_eq!(fake.calls(), calls, "at {at}");
        }
        let stats = resolver.stats();
        assert_eq!((stats.hits, stats.stale), (0, 2));
        assert_eq!((stats.misses, stats.remembered_failures), (3, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_refresh_yields_stale_after_the_client_timeout() {
        let (resolver, _) = rig_with(stale_on(), 4 * S, |_| Ok(positive(300)));
        let t = now();
        assert!(resolver.answer(&request(), ME, t).await.reply.is_ok());
        let answer = resolver.answer(&request(), ME, t + 300 * S).await;
        assert_eq!(answer.cache, CacheLookup::Stale);
        // Tokio's timers count whole milliseconds.
        let waited = answer.upstream.unwrap();
        assert!(waited >= STALE_CLIENT_TIMEOUT && waited < STALE_CLIENT_TIMEOUT + S / 100);
        tokio::time::sleep(4 * S).await;
        let answer = resolver.answer(&request(), ME, t + 301 * S).await;
        assert_eq!(answer.cache, CacheLookup::Hit);
    }

    #[tokio::test(start_paused = true)]
    async fn popular_names_can_be_refreshed_before_they_expire() {
        let policy = CachePolicy {
            prefetch: true,
            ..CachePolicy::default()
        };
        let (resolver, fake) = rig_with(policy, Duration::ZERO, |_| Ok(positive(300)));
        let t = now();
        for (at, calls) in [(0, 1), (269, 1), (270, 2), (271, 2), (539, 2), (540, 3)] {
            assert!(
                resolver
                    .answer(&request(), ME, t + at * S)
                    .await
                    .reply
                    .is_ok()
            );
            tokio::time::sleep(S).await;
            assert_eq!(fake.calls(), calls, "at {at}");
        }
        assert_eq!(resolver.stats().prefetches, 2);
    }

    /// A resolver may say "SERVFAIL, because validation failed". That is failed
    /// validation, which a stale answer must not hide, not a broken server.
    #[tokio::test(start_paused = true)]
    async fn a_servfail_that_is_bogus_is_failed_validation() {
        let (resolver, _) = rig_with(stale_on(), Duration::ZERO, |call| match call {
            0 => Ok(positive(300)),
            _ => Ok(Reply {
                dnssec: DnssecStatus::Bogus,
                ..reply(ResponseCode::ServFail, vec![], vec![])
            }),
        });
        let t = now();
        resolver.answer(&request(), ME, t).await.reply.unwrap();
        for at in [300, 301] {
            let answer = resolver.answer(&request(), ME, t + at * S).await;
            assert_eq!(
                answer.reply.unwrap_err(),
                ResolveError::Bogus.into(),
                "at {at}"
            );
        }
    }

    /// Early refreshes are a luxury: they stop long before clients are refused.
    #[tokio::test(start_paused = true)]
    async fn early_refreshes_give_way_to_clients() {
        for (busy, refreshes) in [(63, 1), (64, 0)] {
            let policy = CachePolicy {
                prefetch: true,
                ..CachePolicy::default()
            };
            let (resolver, _) = rig_with(policy, S, |_| Ok(positive(300)));
            let t = now();
            resolver.answer(&request(), ME, t).await.reply.unwrap();
            let clients = fill(&resolver, busy, t).await;
            let answer = resolver.answer(&request(), ME, t + 280 * S).await;
            assert_eq!(answer.cache, CacheLookup::Hit);
            tokio::time::sleep(S / 100).await;
            assert_eq!(resolver.stats().prefetches, refreshes, "{busy} busy");
            for client in clients {
                client.await.unwrap().reply.unwrap();
            }
        }
    }

    /// RFC 8767 section 5: a client gives up soon after this.
    #[test]
    fn a_client_waits_less_than_two_seconds_for_what_is_stale() {
        assert_eq!(STALE_CLIENT_TIMEOUT.as_millis(), 1_800);
    }

    /// The share is counted per question that is being resolved, not per client
    /// who waits, and it is held for as long as the work goes on.
    #[tokio::test(start_paused = true)]
    async fn a_client_gets_its_share_of_resolutions_and_no_more() {
        let (resolver, fake) = rig(S, |_| Ok(positive(300)));
        let t = now();
        let greedy = |i: usize| ask(&resolver, request_for(&format!("x{i}.test.")), t);
        let running: Vec<_> = (0..64).map(greedy).collect();
        tokio::time::sleep(S / 10).await;

        let refused = greedy(64).await.unwrap();
        assert_eq!(refused.reply.unwrap_err(), AnswerError::Shed);
        let stats = resolver.stats();
        assert_eq!((stats.shed, stats.shed_over_share), (1, 1));
        // Joining is free, for this client and for the one who started it.
        let joined = greedy(0);
        // Somebody else is not affected, and is not charged for joining either.
        let other = client(1);
        let theirs = ask_as(other, &resolver, request_for("y.test."), t);
        let shared = ask_as(other, &resolver, request_for("x1.test."), t);
        tokio::time::sleep(S / 10).await;
        assert_eq!(resolver.shared.flights().by_client.get(&other), Some(&1));

        // Leaving does not give the share back; the end of the work does.
        for client in running {
            client.abort();
        }
        tokio::time::sleep(S / 10).await;
        assert_eq!(
            greedy(64).await.unwrap().reply.unwrap_err(),
            AnswerError::Shed
        );
        for client in [joined, theirs, shared] {
            assert!(client.await.unwrap().reply.is_ok());
        }
        assert!(greedy(64).await.unwrap().reply.is_ok());
        assert_eq!(fake.calls(), 66);
        assert!(resolver.shared.flights().by_client.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn clients_over_the_limit_on_waiting_are_shed() {
        let (resolver, fake) = rig(S, |_| Ok(positive(300)));
        let t = now();
        let waiting: Vec<_> = (0..4096).map(|_| ask(&resolver, request(), t)).collect();
        tokio::time::sleep(S / 10).await;
        let one_more = resolver.answer(&request(), ME, t).await;
        assert_eq!(one_more.reply.unwrap_err(), AnswerError::Shed);
        let stats = resolver.stats();
        assert_eq!((stats.shed, stats.shed_over_share), (1, 0));

        // Those who leave make room.
        waiting[17].abort();
        tokio::time::sleep(S / 10).await;
        let next = ask(&resolver, request(), t);
        for (i, client) in waiting.into_iter().enumerate() {
            assert!(i == 17 || client.await.unwrap().reply.is_ok());
        }
        assert!(next.await.unwrap().reply.is_ok());
        assert_eq!(fake.calls(), 1);
    }
}
