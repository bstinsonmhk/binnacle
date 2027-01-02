//! The path every query takes: local zone, allowlist, blocklist, cache, resolver.
//!
//! The order is fixed by design, so [`Pipeline::run`] spells it out as code
//! instead of looping over a list of stages. That also leaves an obvious place
//! for a step that needs the resolved reply, such as checking CNAME targets
//! against the blocklist.
//!
//! The local zone can have one part of an answer and leave the other to public DNS: an
//! alias that leads out of the zone, or a name of which only some types are local. The
//! two are put together here, above the cache, so that the cache never holds local data.
//!
//! What public DNS says is checked for private addresses at the end, see
//! [`PrivateAnswers`].
//!
//! The local zone and the blocklist are [`Filter`]s, which can answer a query. The
//! allowlist is an [`Exempt`], which cannot: an allowed name still has to be
//! resolved. All three are synchronous because they work from memory; a stage that
//! needed to wait would delay every query.

mod allowlist;
mod blocklist;
mod context;
mod local_zone;
mod private_answers;

use std::{sync::Arc, time::Instant};

use arc_swap::ArcSwap;
use hickory_proto::op::ResponseCode;

pub use self::{
    allowlist::Allowlist,
    blocklist::{BlockedAnswer, BlockedForm, Blocklist},
    context::{
        FAILURE_REASONS, Origin, Outcome, PolicyMatch, QueryContext, QueryRecord, Rule, Source,
        Stage, Transport, Verdict,
    },
    local_zone::LocalZone,
    private_answers::PrivateAnswers,
};
use crate::{
    cache::{CacheLookup, CachingResolver},
    dns::{DnssecStatus, Question, Reply},
    resolve::ResolveError,
};

/// A stage that decides from memory whether to answer a query itself.
pub trait Filter: Send + Sync + 'static {
    /// Returns a reply to end the query here, or `None` to pass it on. May
    /// leave notes for later stages in the context.
    fn check(&self, context: &mut QueryContext) -> Option<Reply>;
}

/// The stage that decides which names must not be blocked.
///
/// Not a [`Filter`], so that it cannot answer. Only the pipeline acts on what it
/// says.
pub trait Exempt: Send + Sync + 'static {
    /// The rule that allows this question, if there is one.
    fn allows(&self, question: &Question) -> Option<Rule>;
}

/// The stages that come from the configuration. They are replaced together, so that
/// no query is answered by a mix of an old and a new configuration.
pub struct Stages {
    /// Answers names this server is authoritative for.
    pub local_zone: Box<dyn Filter>,
    /// Exempts names from the blocklist.
    pub allowlist: Box<dyn Exempt>,
    /// Answers blocked names.
    pub blocklist: Box<dyn Filter>,
    /// Refuses private addresses in public answers.
    pub private_answers: PrivateAnswers,
}

impl Default for Stages {
    /// Stages that pass everything through.
    fn default() -> Self {
        Self {
            local_zone: Box::new(LocalZone::default()),
            allowlist: Box::new(Allowlist::default()),
            blocklist: Box::new(Blocklist::default()),
            private_answers: PrivateAnswers::default(),
        }
    }
}

/// The five stages.
pub struct Pipeline {
    stages: ArcSwap<Stages>,
    warning: private_answers::Warning,
    /// The last two stages: answers from earlier replies, or else resolves.
    pub answers: CachingResolver,
}

impl Pipeline {
    /// A pipeline whose first three stages pass everything through.
    pub fn new(answers: CachingResolver) -> Self {
        Self::with_stages(answers, Stages::default())
    }

    /// A pipeline that begins with these stages.
    pub fn with_stages(answers: CachingResolver, stages: Stages) -> Self {
        Self {
            stages: ArcSwap::from_pointee(stages),
            warning: private_answers::Warning::default(),
            answers,
        }
    }

    /// Uses other stages from the next query on. Queries in progress keep theirs.
    pub fn replace(&self, stages: Stages) {
        self.stages.store(Arc::new(stages));
    }

    /// Answers a query from the local zone alone, without looking anything up.
    /// `None` if the zone has nothing to say.
    pub fn run_local(&self, mut context: QueryContext) -> Option<(Reply, QueryRecord)> {
        let reply = match self.stages.load().local_zone.check(&mut context) {
            Some(reply) => reply,
            None => context.local_part.take()?.without_public()?,
        };
        Some(finish(context, Stage::LocalZone, reply))
    }

    /// Answers one query and reports how. There is always a reply; a query that
    /// cannot be answered gets SERVFAIL.
    pub async fn run(&self, mut context: QueryContext) -> (Reply, QueryRecord) {
        let (stage, reply) = self.decide(&mut context).await;
        finish(context, stage, reply)
    }

    async fn decide(&self, context: &mut QueryContext) -> (Stage, Reply) {
        let stages = self.stages.load_full();
        if let Some(reply) = stages.local_zone.check(context) {
            return (Stage::LocalZone, reply);
        }
        let Some(part) = context.local_part.take() else {
            return self.decide_public(&stages, context).await;
        };
        let (stage, reply) = match part.alias_target().cloned() {
            // Whoever wrote the alias wants what it leads to, so no list is asked.
            Some(name) => {
                let question = Question {
                    name,
                    ..context.question.clone()
                };
                self.answer(&stages, context, &question).await
            }
            None => self.decide_public(&stages, context).await,
        };
        (stage, part.complete(reply))
    }

    /// Answers a question that the local zone leaves to public DNS.
    async fn decide_public(&self, stages: &Stages, context: &mut QueryContext) -> (Stage, Reply) {
        let rule = stages.allowlist.allows(&context.question);
        let allowed = rule.is_some();
        if allowed {
            context.policy.verdict = Verdict::Allowed;
            context.policy.rule = rule;
        }
        // Asked about allowed names too, for the query log. What it replies then is
        // dropped here, so that no blocklist can override an allow.
        if let Some(reply) = stages.blocklist.check(context)
            && !allowed
        {
            return (Stage::Blocklist, reply);
        }

        let question = context.question.clone();
        self.answer(stages, context, &question).await
    }

    async fn answer(
        &self,
        stages: &Stages,
        context: &mut QueryContext,
        question: &Question,
    ) -> (Stage, Reply) {
        let answer = self
            .answers
            .answer(question, context.client.into(), Instant::now())
            .await;
        context.cache = Some(answer.cache);
        context.upstream = answer.upstream;
        let stage = match answer.cache {
            CacheLookup::Hit | CacheLookup::Stale | CacheLookup::RememberedFailure => Stage::Cache,
            CacheLookup::Miss => Stage::Resolver,
        };
        let reply = answer.reply.unwrap_or_else(|error| {
            tracing::debug!(
                name = %question.name,
                record_type = %question.record_type,
                %error,
                "resolution failed"
            );
            context.error = Some(error);
            Reply::empty(ResponseCode::ServFail)
        });
        // Data that failed validation is withheld later anyway, with its own reason.
        let withheld = reply.dnssec == DnssecStatus::Bogus && !context.flags.checking_disabled;
        if !withheld && let Some(refused) = stages.private_answers.check(question, &reply) {
            self.warning.give();
            return (Stage::PrivateAnswers, refused);
        }
        (stage, reply)
    }
}

/// Completes the reply and sums up the query.
fn finish(mut context: QueryContext, stage: Stage, reply: Reply) -> (Reply, QueryRecord) {
    let mut reply = withhold_bogus(&mut context, reply);
    if reply.extended_error.is_none() {
        reply.extended_error = context.error.as_ref().map(Into::into);
    }
    let allowed = context.policy.verdict == Verdict::Allowed;
    let outcome = match (stage, reply.response_code) {
        (Stage::Blocklist | Stage::PrivateAnswers, _) => Outcome::Blocked,
        (_, ResponseCode::NoError | ResponseCode::NXDomain) if allowed => Outcome::Allowed,
        (Stage::Cache, ResponseCode::NoError | ResponseCode::NXDomain) => Outcome::Cached,
        (_, ResponseCode::NoError | ResponseCode::NXDomain) => Outcome::Answered,
        _ => Outcome::Failed,
    };
    let record = context.finish(stage, outcome, &reply);
    (reply, record)
}

/// Replaces data that failed validation with SERVFAIL, unless the client set CD
/// to say it validates for itself (RFC 4035 section 5.5).
///
/// This runs on cached and fresh replies alike and is the only such check.
fn withhold_bogus(context: &mut QueryContext, reply: Reply) -> Reply {
    if reply.dnssec == DnssecStatus::Bogus && !context.flags.checking_disabled {
        context.error = Some(ResolveError::Bogus.into());
        return Reply {
            dnssec: DnssecStatus::Bogus,
            extended_error: reply.extended_error,
            ..Reply::empty(ResponseCode::ServFail)
        };
    }
    reply
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr},
        path::Path,
        sync::atomic::{AtomicUsize, Ordering::Relaxed},
    };

    use async_trait::async_trait;
    use hickory_proto::rr::{DNSClass, RData, Record, RecordType, rdata::A};

    use super::*;
    use crate::{
        block::Blocklists,
        cache::{AnswerError, MAX_RESOLUTIONS, RESOLVE_DEADLINE},
        dns::{ExtendedError, QueryFlags},
        resolve::{ResolveStats, Resolver},
        seed::Seed,
        zone::Zones,
    };

    /// Answers every query with the given reply.
    struct Always(Reply);

    impl Filter for Always {
        fn check(&self, _context: &mut QueryContext) -> Option<Reply> {
            Some(self.0.clone())
        }
    }

    #[async_trait]
    impl Resolver for Always {
        async fn resolve(
            &self,
            _: &Question,
            _: &Arc<ResolveStats>,
        ) -> Result<Reply, ResolveError> {
            Ok(self.0.clone())
        }
    }

    /// Gives this reply once, then fails: a second answer came from the cache.
    struct Once(Reply, AtomicUsize);

    impl Once {
        fn new(reply: Reply) -> Arc<Self> {
            Arc::new(Self(reply, AtomicUsize::new(0)))
        }
    }

    #[async_trait]
    impl Resolver for Once {
        async fn resolve(
            &self,
            _: &Question,
            _: &Arc<ResolveStats>,
        ) -> Result<Reply, ResolveError> {
            match self.1.fetch_add(1, Relaxed) {
                0 => Ok(self.0.clone()),
                _ => Err(ResolveError::Internal("asked twice".to_owned())),
            }
        }
    }

    struct AllowEverything;

    impl Exempt for AllowEverything {
        fn allows(&self, _: &Question) -> Option<Rule> {
            Some(Rule {
                id: "everything".into(),
                origin: Origin::Seed,
            })
        }
    }

    fn reply(dnssec: DnssecStatus) -> Reply {
        Reply {
            dnssec,
            answers: vec![Record::from_rdata(
                "example.com.".parse().unwrap(),
                300,
                RData::A(A::new(192, 0, 2, 1)),
            )],
            ..Reply::empty(ResponseCode::NoError)
        }
    }

    fn pipeline(resolver: Arc<dyn Resolver>) -> Pipeline {
        Pipeline::new(CachingResolver::new(resolver))
    }

    fn context(checking_disabled: bool) -> QueryContext {
        QueryContext::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Transport::Udp,
            Question {
                name: "example.com.".parse().unwrap(),
                record_type: RecordType::A,
                class: DNSClass::IN,
            },
            QueryFlags {
                checking_disabled,
                ..QueryFlags::default()
            },
        )
    }

    #[tokio::test]
    async fn a_resolver_error_becomes_servfail() {
        let (reply, record) = pipeline(Arc::new(crate::resolve::Unimplemented))
            .run(context(false))
            .await;
        assert_eq!(reply.response_code, ResponseCode::ServFail);
        assert_eq!(record.outcome, Outcome::Failed);
        assert_eq!(record.stage, Stage::Resolver);
        assert_eq!(record.cache, Some(CacheLookup::Miss));
        assert!(record.upstream.is_some_and(|time| time <= record.total));
        assert!(matches!(
            record.error,
            Some(AnswerError::Resolve(ResolveError::Internal(_)))
        ));
    }

    #[tokio::test]
    async fn a_resolved_reply_is_answered() {
        let (_, record) = pipeline(Arc::new(Always(reply(DnssecStatus::Secure))))
            .run(context(false))
            .await;
        assert_eq!(record.outcome, Outcome::Answered);
        assert_eq!(record.dnssec, DnssecStatus::Secure);
    }

    #[tokio::test]
    async fn a_cached_reply_skips_the_resolver() {
        let pipeline = pipeline(Once::new(reply(DnssecStatus::Insecure)));
        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.outcome, Outcome::Answered);
        assert_eq!(record.stage, Stage::Resolver);
        assert_eq!(record.cache, Some(CacheLookup::Miss));
        assert!(record.upstream.is_some());

        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.outcome, Outcome::Cached);
        assert_eq!(record.stage, Stage::Cache);
        assert_eq!(record.cache, Some(CacheLookup::Hit));
        assert_eq!(record.upstream, None);
        assert_eq!(record.dnssec, DnssecStatus::Insecure);
    }

    /// Never finishes, so that every question it gets stays in progress.
    struct Stuck;

    #[async_trait]
    impl Resolver for Stuck {
        async fn resolve(
            &self,
            _: &Question,
            _: &Arc<ResolveStats>,
        ) -> Result<Reply, ResolveError> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn a_remembered_failure_says_so_and_has_no_upstream_time() {
        let pipeline = pipeline(Arc::new(crate::resolve::Unimplemented));
        let (first, fresh) = pipeline.run(context(false)).await;
        assert_eq!(fresh.cache, Some(CacheLookup::Miss));
        assert!(fresh.upstream.is_some());

        let (second, remembered) = pipeline.run(context(false)).await;
        assert_eq!(second.response_code, ResponseCode::ServFail);
        assert_eq!(remembered.outcome, Outcome::Failed);
        assert_eq!(remembered.stage, Stage::Cache);
        assert_eq!(remembered.source, Source::Cache);
        assert_eq!(remembered.cache, Some(CacheLookup::RememberedFailure));
        assert_eq!(remembered.upstream, None);
        // The cause is the same, whoever asks and whenever.
        assert_eq!(remembered.error, fresh.error);
        assert_eq!(remembered.failure_reason(), fresh.failure_reason());
        assert_eq!(second.extended_error, first.extended_error);
    }

    #[tokio::test(start_paused = true)]
    async fn shed_queries_and_missed_deadlines_are_told_apart() {
        let pipeline = Arc::new(pipeline(Arc::new(Stuck)));
        let ask = |index: usize| {
            let mut context = context(false);
            // 64 questions each, so that nobody goes over their share.
            context.client = IpAddr::from([10, 0, 0, u8::try_from(index / 64).unwrap()]);
            context.question.name = format!("x{index}.test.").parse().unwrap();
            let pipeline = Arc::clone(&pipeline);
            tokio::spawn(async move { pipeline.run(context).await })
        };
        let running: Vec<_> = (0..MAX_RESOLUTIONS).map(ask).collect();
        tokio::time::sleep(RESOLVE_DEADLINE / 100).await;

        let (reply, shed) = ask(MAX_RESOLUTIONS).await.unwrap();
        assert_eq!(shed.error, Some(AnswerError::Shed));
        assert_eq!(shed.failure_reason(), Some("shed"));
        assert_eq!((shed.cache, shed.upstream), (Some(CacheLookup::Miss), None));
        assert_eq!(reply.extended_error, Some(ExtendedError::Other));

        for query in running {
            let (reply, late) = query.await.unwrap();
            assert_eq!(late.error, Some(AnswerError::Deadline));
            assert_eq!(late.failure_reason(), Some("deadline"));
            assert!(late.upstream.is_some_and(|time| time >= RESOLVE_DEADLINE));
            let code = Some(ExtendedError::NoReachableAuthority);
            assert_eq!(reply.extended_error, code);
        }
    }

    #[tokio::test]
    async fn an_allowed_name_is_never_blocked() {
        let blocks = |allowlist: Box<dyn Exempt>| Stages {
            allowlist,
            blocklist: Box::new(Always(reply(DnssecStatus::Unchecked))),
            ..Stages::default()
        };
        let pipeline = pipeline(Arc::new(Always(reply(DnssecStatus::Insecure))));
        pipeline.replace(blocks(Box::<Allowlist>::default()));
        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.outcome, Outcome::Blocked);
        assert_eq!(record.cache, None);

        pipeline.replace(blocks(Box::new(AllowEverything)));
        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.outcome, Outcome::Allowed);
    }

    const URL: &str = "https://lists.example/ads";
    const LIST: &str = "https://lists.example#ab4ec394";

    /// Blocks example.com with everything under it, except for the allowed names.
    fn blocking(resolver: Arc<dyn Resolver>, allow: &[&str]) -> Pipeline {
        let pipeline = pipeline(resolver);
        let lists = Blocklists::with_content(&[(URL, "example.com\n")]);
        let rules = allow.iter().map(|rule| rule.parse().unwrap());
        pipeline.replace(Stages {
            allowlist: Box::new(Allowlist::new(rules.collect())),
            blocklist: Box::new(Blocklist::new(Arc::new(lists), BlockedAnswer::default())),
            ..Stages::default()
        });
        pipeline
    }

    /// CD asks for data that failed validation, not for blocked names.
    #[tokio::test]
    async fn a_blocked_name_reaches_neither_cache_nor_resolver() {
        let resolver = Once::new(reply(DnssecStatus::Secure));
        let pipeline = blocking(resolver.clone(), &[]);
        for checking_disabled in [false, true] {
            let (reply, record) = pipeline.run(context(checking_disabled)).await;
            assert_eq!(reply.response_code, ResponseCode::NoError);
            assert_eq!(reply.extended_error, Some(ExtendedError::Blocked));
            assert_eq!(record.outcome, Outcome::Blocked);
            assert_eq!(
                (record.stage, record.source),
                (Stage::Blocklist, Source::Policy)
            );
            assert_eq!(record.list.as_deref(), Some(LIST));
            assert_eq!(record.allow, None);
            assert_eq!((record.cache, record.upstream), (None, None));
            assert_eq!(record.dnssec, DnssecStatus::Unchecked);
        }
        assert_eq!(resolver.1.load(Relaxed), 0);
        assert_eq!(pipeline.answers.stats().misses, 0);
    }

    /// Counted and logged like a query for a name on no list.
    #[tokio::test]
    async fn keys_of_a_blocked_name_are_an_ordinary_answer() {
        let resolver = Once::new(reply(DnssecStatus::Secure));
        let pipeline = blocking(resolver, &[]);
        for outcome in [Outcome::Answered, Outcome::Cached] {
            let mut context = context(false);
            context.question.record_type = RecordType::DNSKEY;
            let (reply, record) = pipeline.run(context).await;
            assert_eq!(reply.dnssec, DnssecStatus::Secure);
            assert_eq!(reply.extended_error, None);
            assert_eq!(record.outcome, outcome);
            assert_eq!((record.list, record.allow), (None, None));
        }
    }

    #[tokio::test]
    async fn an_allow_only_passes_the_name_on_to_the_cache_and_the_resolver() {
        let resolver = Once::new(reply(DnssecStatus::Secure));
        let pipeline = blocking(resolver, &["*.example.com"]);
        for (lookup, stage) in [
            (CacheLookup::Miss, Stage::Resolver),
            (CacheLookup::Hit, Stage::Cache),
        ] {
            let (reply, record) = pipeline.run(context(false)).await;
            assert_eq!(reply.answers.len(), 1);
            assert_eq!(reply.extended_error, None);
            assert_eq!(record.outcome, Outcome::Allowed);
            assert_eq!((record.stage, record.cache), (stage, Some(lookup)));
            assert_eq!(record.list.as_deref(), Some(LIST));
            assert_eq!(record.allow.as_deref(), Some("*.example.com"));
        }
    }

    #[tokio::test]
    async fn an_allowed_name_that_fails_has_failed() {
        let pipeline = blocking(Arc::new(crate::resolve::Unimplemented), &["example.com"]);
        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.outcome, Outcome::Failed);
        assert_eq!(record.allow.as_deref(), Some("example.com"));
        assert!(record.failure_reason().is_some());
    }

    #[tokio::test]
    async fn the_local_zone_comes_before_the_blocklist() {
        let pipeline = pipeline(Arc::new(crate::resolve::Unimplemented));
        pipeline.replace(Stages {
            local_zone: Box::new(Always(reply(DnssecStatus::Unchecked))),
            blocklist: Box::new(Always(reply(DnssecStatus::Unchecked))),
            ..Stages::default()
        });
        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.stage, Stage::LocalZone);
        assert_eq!(record.outcome, Outcome::Answered);
    }

    /// A name with a local address stays usable if a blocklist has it: the types that
    /// are public are blocked, but nothing says that the name does not exist.
    #[tokio::test]
    async fn a_blocklist_applies_to_the_public_types_of_a_local_name() {
        let seed = "version: 1\nzones: [{name: example.com, records: [{name: example.com, \
                    type: AAAA, value: '::9'}]}]";
        let seed = Seed::parse(seed.as_bytes(), Path::new("x")).unwrap();
        let lists = Blocklists::with_content(&[(URL, "example.com\n")]);
        let answer = BlockedAnswer {
            form: BlockedForm::NxDomain,
            ttl: 2,
        };
        let pipeline = pipeline(Arc::new(crate::resolve::Unimplemented));
        pipeline.replace(Stages {
            local_zone: Box::new(LocalZone::new(Arc::new(Zones::new(&seed)))),
            blocklist: Box::new(Blocklist::new(Arc::new(lists), answer)),
            ..Stages::default()
        });
        let (reply, record) = pipeline.run(context(false)).await;
        assert_eq!(record.outcome, Outcome::Blocked);
        assert_eq!(reply.response_code, ResponseCode::NoError);
        assert_eq!(reply.extended_error, Some(ExtendedError::Blocked));
        assert_eq!((reply.answers.len(), reply.authorities.len()), (0, 1));

        let mut local = context(false);
        local.question.record_type = RecordType::AAAA;
        let (reply, record) = pipeline.run(local).await;
        assert_eq!(
            (record.stage, record.source),
            (Stage::LocalZone, Source::Local)
        );
        assert_eq!((record.list, record.cache), (None, None));
        assert!(reply.authoritative && reply.answers.len() == 1);
    }

    /// A public answer with an address of the home in it, next to a public one.
    fn leads_home() -> Reply {
        let mut found = reply(DnssecStatus::Secure);
        let mut private = found.answers[0].clone();
        private.data = RData::A(A::new(192, 168, 7, 7));
        found.answers.push(private);
        found
    }

    /// Stages that only refuse private addresses, except for these names.
    fn private_except(exempt: &[&str]) -> Stages {
        let exempt = exempt.iter().map(|rule| rule.parse().unwrap());
        Stages {
            private_answers: PrivateAnswers::new(exempt.collect(), 7),
            ..Stages::default()
        }
    }

    /// The client hears "no such record". The cache keeps what public DNS said, so an
    /// exception works at once, and so does taking it back.
    #[tokio::test]
    async fn a_private_address_is_refused_unless_the_name_is_exempt_now() {
        let pipeline = pipeline(Once::new(leads_home()));
        let mut lookups = Vec::new();
        for exempt in [&[][..], &["*.example.com"], &["other.example"]] {
            pipeline.replace(private_except(exempt));
            // CD is about validation only.
            for checking_disabled in [false, true] {
                let (reply, record) = pipeline.run(context(checking_disabled)).await;
                assert_eq!(reply.response_code, ResponseCode::NoError);
                assert_eq!(record.list, None);
                lookups.extend(record.cache);
                if exempt == ["*.example.com"] {
                    assert_eq!(reply.answers, leads_home().answers);
                    assert_eq!(reply.extended_error, None);
                    assert_eq!(record.outcome, Outcome::Cached);
                    continue;
                }
                assert!(reply.answers.is_empty(), "{exempt:?}");
                assert_eq!(reply.extended_error, Some(ExtendedError::Blocked));
                let [soa] = &reply.authorities[..] else {
                    panic!("clients do not keep this: {reply:?}");
                };
                let RData::SOA(content) = &soa.data else {
                    panic!("{soa}");
                };
                // How long clients keep it (RFC 2308 section 5).
                assert_eq!(soa.ttl.min(content.minimum), 7);
                assert_eq!(record.outcome, Outcome::Blocked);
                assert_eq!(
                    (record.stage, record.source),
                    (Stage::PrivateAnswers, Source::Policy)
                );
            }
        }
        // The cache was asked each time, unlike for a name on a blocklist.
        assert_eq!(lookups[0], CacheLookup::Miss);
        assert_eq!(lookups[1..], [CacheLookup::Hit; 5]);
    }

    /// What is logged, for a test to read.
    #[derive(Clone, Default)]
    struct Log(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Log {
        fn write(&mut self, text: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend(text);
            Ok(text.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The normal log never says what was asked for. Debug messages do.
    #[tokio::test]
    async fn refusals_are_one_warning_without_names_and_a_debug_message_each() {
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let pipeline = pipeline(Arc::new(Always(leads_home())));
        let names = ["nas.example.com.", "tv.example.com."];
        for name in names {
            let mut context = context(false);
            context.question.name = name.parse().unwrap();
            let (_, record) = pipeline.run(context).await;
            assert_eq!(record.stage, Stage::PrivateAnswers);
        }
        let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        let (debug, normal): (Vec<_>, Vec<_>) =
            log.lines().partition(|line| line.contains("DEBUG"));
        let [warning] = normal[..] else {
            panic!("not one line:\n{log}");
        };
        assert!(warning.contains("WARN") && warning.contains("DNS rebinding"));
        assert!(!warning.contains("example.com"), "{warning}");
        for name in names {
            let refused = |line: &&&str| line.contains(name) && line.contains("192.168.7.7");
            assert_eq!(debug.iter().filter(refused).count(), 1, "{log}");
        }
    }

    /// Knows one public name, and counts the questions.
    struct Only(&'static str, Reply, AtomicUsize);

    #[async_trait]
    impl Resolver for Only {
        async fn resolve(
            &self,
            question: &Question,
            _: &Arc<ResolveStats>,
        ) -> Result<Reply, ResolveError> {
            self.2.fetch_add(1, Relaxed);
            if question.name == self.0.parse().unwrap() {
                return Ok(self.1.clone());
            }
            Err(ResolveError::Internal(format!("asked for {question:?}")))
        }
    }

    /// Zones with an alias for the public name example.com, and a local address.
    fn zones() -> LocalZone {
        let seed = "version: 1\nzones: [\
                    {name: home.arpa, records: [\
                    {name: my.home.arpa, type: CNAME, value: example.com}, \
                    {name: nas.home.arpa, type: A, value: 192.168.1.10}]}, \
                    {name: example.net, records: [\
                    {name: nas.example.net, type: A, value: 192.168.1.10}]}]";
        let seed = Seed::parse(seed.as_bytes(), Path::new("x")).unwrap();
        LocalZone::new(Arc::new(Zones::new(&seed)))
    }

    /// What it leads to is never blocked, but it is public, so a private address needs
    /// an exception: for the public name, not for the alias.
    #[tokio::test]
    async fn a_local_alias_leads_to_a_public_name() {
        for (found, exempt, refused) in [
            (reply(DnssecStatus::Secure), &[][..], false),
            (leads_home(), &[], true),
            (leads_home(), &["my.home.arpa"], true),
            (leads_home(), &["example.com"], false),
        ] {
            let lists = Blocklists::with_content(&[(URL, "example.com\nmy.home.arpa\n")]);
            let public = found.answers.clone();
            let resolver = Arc::new(Only("example.com.", found, AtomicUsize::new(0)));
            let pipeline = pipeline(resolver);
            pipeline.replace(Stages {
                local_zone: Box::new(zones()),
                blocklist: Box::new(Blocklist::new(Arc::new(lists), BlockedAnswer::default())),
                ..private_except(exempt)
            });
            let mut context = context(false);
            context.question.name = "my.home.arpa.".parse().unwrap();
            let (reply, record) = pipeline.run(context).await;
            assert_eq!(reply.response_code, ResponseCode::NoError);
            let [alias, rest @ ..] = &reply.answers[..] else {
                panic!("no alias: {reply:?}");
            };
            assert_eq!(alias.record_type(), RecordType::CNAME);
            assert_eq!(rest, if refused { &[][..] } else { &public }, "{exempt:?}");
            // The alias is not signed.
            assert!(reply.authoritative && reply.dnssec != DnssecStatus::Secure);
            assert_eq!(record.list, None);
            assert_eq!(record.stage == Stage::PrivateAnswers, refused);
            assert_eq!(record.outcome == Outcome::Blocked, refused);
        }
    }

    /// For a client that does not want us to look anything up: local names, and of an
    /// alias for a public name the alias alone.
    #[tokio::test]
    async fn local_names_are_answered_without_a_lookup() {
        let found = reply(DnssecStatus::Secure);
        let resolver = Arc::new(Only("example.com.", found, AtomicUsize::new(0)));
        let pipeline = pipeline(resolver.clone());
        pipeline.replace(Stages {
            local_zone: Box::new(zones()),
            ..Stages::default()
        });
        // In the cache from now on, which is not to be told either.
        pipeline.run(context(false)).await;
        for (name, record_type, expected) in [
            ("nas.home.arpa.", RecordType::A, Some(Some(RecordType::A))),
            (
                "my.home.arpa.",
                RecordType::A,
                Some(Some(RecordType::CNAME)),
            ),
            ("no.home.arpa.", RecordType::A, Some(None)),
            ("example.com.", RecordType::A, None),
            // The name is local, but this type of it is public.
            ("nas.example.net.", RecordType::AAAA, None),
        ] {
            let mut context = context(false);
            context.question.name = name.parse().unwrap();
            context.question.record_type = record_type;
            let Some((reply, record)) = pipeline.run_local(context) else {
                assert_eq!(expected, None, "{name}");
                continue;
            };
            let types: Vec<_> = reply.answers.iter().map(Record::record_type).collect();
            assert_eq!(Some(types.first().copied()), expected, "{name}");
            assert!(types.len() <= 1 && reply.authoritative, "{reply:?}");
            assert_eq!(
                (record.stage, record.outcome),
                (Stage::LocalZone, Outcome::Answered)
            );
            assert_eq!((record.cache, record.upstream), (None, None));
        }
        assert_eq!(resolver.2.load(Relaxed), 1);
    }

    /// Fails with this error.
    struct Fails(ResolveError);

    #[async_trait]
    impl Resolver for Fails {
        async fn resolve(
            &self,
            _: &Question,
            _: &Arc<ResolveStats>,
        ) -> Result<Reply, ResolveError> {
            Err(self.0.clone())
        }
    }

    /// The codes are those of RFC 8914: 22 is "no reachable authority", 23 "network
    /// error", for a server that answered with an error.
    #[tokio::test]
    async fn a_failure_tells_the_client_why() {
        for (error, code, reason) in [
            (ResolveError::Timeout, 22, "timeout"),
            (
                ResolveError::Upstream(ResponseCode::Refused),
                23,
                "upstream_refused",
            ),
            (
                ResolveError::Upstream(ResponseCode::ServFail),
                23,
                "upstream_failed",
            ),
        ] {
            let (reply, record) = pipeline(Arc::new(Fails(error))).run(context(false)).await;
            assert_eq!(reply.response_code, ResponseCode::ServFail);
            assert_eq!(reply.extended_error.map(|it| it as u16), Some(code));
            assert_eq!(record.failure_reason(), Some(reason));
        }
    }

    /// Whoever asks first, and whether the reply is fresh or cached, only a
    /// client that set CD sees data that failed validation.
    #[tokio::test]
    async fn bogus_data_is_withheld_unless_the_client_validates() {
        for order in [[false, true, false], [true, false, true]] {
            let resolver = Once::new(reply(DnssecStatus::Bogus));
            let pipeline = pipeline(resolver.clone());
            for (turn, checking_disabled) in order.into_iter().enumerate() {
                let (reply, record) = pipeline.run(context(checking_disabled)).await;
                assert_eq!(reply.dnssec, DnssecStatus::Bogus);
                assert_eq!(
                    record.cache,
                    Some(if turn == 0 {
                        CacheLookup::Miss
                    } else {
                        CacheLookup::Hit
                    })
                );
                if checking_disabled {
                    assert_eq!(reply.response_code, ResponseCode::NoError);
                    assert_eq!(reply.answers.len(), 1);
                } else {
                    assert_eq!(reply.response_code, ResponseCode::ServFail);
                    assert!(reply.answers.is_empty() && reply.authorities.is_empty());
                    assert_eq!(record.outcome, Outcome::Failed);
                    assert_eq!(record.error, Some(ResolveError::Bogus.into()));
                    assert_eq!(reply.extended_error, Some(ExtendedError::DnssecBogus));
                }
            }
            assert_eq!(resolver.1.load(Relaxed), 1);
        }
    }
}
