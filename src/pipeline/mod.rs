//! The path every query takes: local zone, allowlist, blocklist, cache, resolver.
//!
//! The order is fixed by design, so [`Pipeline::run`] spells it out as code
//! instead of looping over a list of stages. That also leaves an obvious place
//! for a step that needs the resolved reply, such as checking CNAME targets
//! against the blocklist.
//!
//! The local zone and the blocklist are [`Filter`]s, which can answer a query. The
//! allowlist is an [`Exempt`], which cannot: an allowed name still has to be
//! resolved. All three are synchronous because they work from memory; a stage that
//! needed to wait would delay every query.

mod allowlist;
mod blocklist;
mod context;
mod local_zone;

use std::time::Instant;

use hickory_proto::op::ResponseCode;

pub use self::{
    allowlist::Allowlist,
    blocklist::{BlockedAnswer, BlockedForm, Blocklist},
    context::{
        FAILURE_REASONS, Origin, Outcome, PolicyMatch, QueryContext, QueryRecord, Rule, Source,
        Stage, Transport, Verdict,
    },
    local_zone::LocalZone,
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

/// The five stages.
pub struct Pipeline {
    /// Answers names this server is authoritative for.
    pub local_zone: Box<dyn Filter>,
    /// Exempts names from the blocklist.
    pub allowlist: Box<dyn Exempt>,
    /// Answers blocked names.
    pub blocklist: Box<dyn Filter>,
    /// The last two stages: answers from earlier replies, or else resolves.
    pub answers: CachingResolver,
}

impl Pipeline {
    /// A pipeline whose first three stages pass everything through.
    pub fn new(answers: CachingResolver) -> Self {
        Self {
            local_zone: Box::new(LocalZone),
            allowlist: Box::new(Allowlist::default()),
            blocklist: Box::new(Blocklist::default()),
            answers,
        }
    }

    /// Answers one query and reports how. There is always a reply; a query that
    /// cannot be answered gets SERVFAIL.
    pub async fn run(&self, mut context: QueryContext) -> (Reply, QueryRecord) {
        let (stage, reply) = self.decide(&mut context).await;
        let mut reply = withhold_bogus(&mut context, reply);
        if reply.extended_error.is_none() {
            reply.extended_error = context.error.as_ref().map(Into::into);
        }
        let allowed = context.policy.verdict == Verdict::Allowed;
        let outcome = match (stage, reply.response_code) {
            (Stage::Blocklist, _) => Outcome::Blocked,
            (_, ResponseCode::NoError | ResponseCode::NXDomain) if allowed => Outcome::Allowed,
            (Stage::Cache, ResponseCode::NoError | ResponseCode::NXDomain) => Outcome::Cached,
            (_, ResponseCode::NoError | ResponseCode::NXDomain) => Outcome::Answered,
            _ => Outcome::Failed,
        };
        let record = context.finish(stage, outcome, &reply);
        (reply, record)
    }

    async fn decide(&self, context: &mut QueryContext) -> (Stage, Reply) {
        if let Some(reply) = self.local_zone.check(context) {
            return (Stage::LocalZone, reply);
        }
        let rule = self.allowlist.allows(&context.question);
        let allowed = rule.is_some();
        if allowed {
            context.policy.verdict = Verdict::Allowed;
            context.policy.rule = rule;
        }
        // Asked about allowed names too, for the query log. What it replies then is
        // dropped here, so that no blocklist can override an allow.
        if let Some(reply) = self.blocklist.check(context)
            && !allowed
        {
            return (Stage::Blocklist, reply);
        }

        self.answer(context).await
    }

    async fn answer(&self, context: &mut QueryContext) -> (Stage, Reply) {
        let answer = self
            .answers
            .answer(&context.question, context.client.into(), Instant::now())
            .await;
        context.cache = Some(answer.cache);
        context.upstream = answer.upstream;
        let stage = match answer.cache {
            CacheLookup::Hit | CacheLookup::Stale | CacheLookup::RememberedFailure => Stage::Cache,
            CacheLookup::Miss => Stage::Resolver,
        };
        let reply = answer.reply.unwrap_or_else(|error| {
            tracing::debug!(
                name = %context.question.name,
                record_type = %context.question.record_type,
                %error,
                "resolution failed"
            );
            context.error = Some(error);
            Reply::empty(ResponseCode::ServFail)
        });
        (stage, reply)
    }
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
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering::Relaxed},
        },
    };

    use async_trait::async_trait;
    use hickory_proto::rr::{DNSClass, RData, Record, RecordType, rdata::A};

    use super::*;
    use crate::{
        block::Blocklists,
        cache::{AnswerError, MAX_RESOLUTIONS, RESOLVE_DEADLINE},
        dns::{ExtendedError, QueryFlags},
        resolve::{ResolveStats, Resolver},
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
        let mut pipeline = pipeline(Arc::new(Always(reply(DnssecStatus::Insecure))));
        pipeline.blocklist = Box::new(Always(reply(DnssecStatus::Unchecked)));
        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.outcome, Outcome::Blocked);
        assert_eq!(record.cache, None);

        pipeline.allowlist = Box::new(AllowEverything);
        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.outcome, Outcome::Allowed);
    }

    const URL: &str = "https://lists.example/ads";
    const LIST: &str = "https://lists.example#ab4ec394";

    /// Blocks example.com with everything under it, except for the allowed names.
    fn blocking(resolver: Arc<dyn Resolver>, allow: &[&str]) -> Pipeline {
        let mut pipeline = pipeline(resolver);
        let lists = Blocklists::with_content(&[(URL, "example.com\n")]);
        pipeline.blocklist = Box::new(Blocklist::new(Arc::new(lists), BlockedAnswer::default()));
        let rules = allow.iter().map(|rule| rule.parse().unwrap());
        pipeline.allowlist = Box::new(Allowlist::new(rules.collect()));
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
        let mut pipeline = pipeline(Arc::new(crate::resolve::Unimplemented));
        pipeline.local_zone = Box::new(Always(reply(DnssecStatus::Unchecked)));
        pipeline.blocklist = Box::new(Always(reply(DnssecStatus::Unchecked)));
        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.stage, Stage::LocalZone);
        assert_eq!(record.outcome, Outcome::Answered);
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
