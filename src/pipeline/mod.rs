//! The path every query takes: local zone, allowlist, blocklist, cache, resolver.
//!
//! The order is fixed by design, so [`Pipeline::run`] spells it out as code
//! instead of looping over a list of stages. That also leaves an obvious place
//! for a step that needs the resolved reply, such as checking CNAME targets
//! against the blocklist.
//!
//! The first three stages are [`Filter`]s. They are synchronous because they
//! work from memory; a stage that needed to wait would delay every query.

mod allowlist;
mod blocklist;
mod context;
mod local_zone;

use std::{sync::Arc, time::Instant};

use hickory_proto::op::ResponseCode;

pub use self::{
    allowlist::Allowlist,
    blocklist::Blocklist,
    context::{
        CacheLookup, Origin, Outcome, PolicyMatch, QueryContext, QueryRecord, Rule, Source, Stage,
        Transport, Verdict,
    },
    local_zone::LocalZone,
};
use crate::{
    cache::Cache,
    dns::{DnssecStatus, Reply},
    resolve::{ResolveError, ResolveRequest, Resolver},
};

/// A stage that decides from memory whether to answer a query itself.
pub trait Filter: Send + Sync + 'static {
    /// Returns a reply to end the query here, or `None` to pass it on. May
    /// leave notes for later stages in the context.
    fn check(&self, context: &mut QueryContext) -> Option<Reply>;
}

/// The five stages.
pub struct Pipeline {
    /// Answers names this server is authoritative for.
    pub local_zone: Box<dyn Filter>,
    /// Exempts names from the blocklist.
    pub allowlist: Box<dyn Filter>,
    /// Answers blocked names.
    pub blocklist: Box<dyn Filter>,
    /// Answers from earlier replies.
    pub cache: Arc<dyn Cache>,
    /// Answers everything else.
    pub resolver: Arc<dyn Resolver>,
}

impl Pipeline {
    /// A pipeline whose first three stages pass everything through.
    pub fn new(cache: Arc<dyn Cache>, resolver: Arc<dyn Resolver>) -> Self {
        Self {
            local_zone: Box::new(LocalZone),
            allowlist: Box::new(Allowlist),
            blocklist: Box::new(Blocklist),
            cache,
            resolver,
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
        let outcome = match (stage, reply.response_code) {
            (Stage::Blocklist, _) => Outcome::Blocked,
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
        if let Some(reply) = self.allowlist.check(context) {
            return (Stage::Allowlist, reply);
        }
        if context.policy.verdict != Verdict::Allowed
            && let Some(reply) = self.blocklist.check(context)
        {
            return (Stage::Blocklist, reply);
        }

        if let Some(reply) = self.cache.get(&context.question, Instant::now()) {
            context.cache = CacheLookup::Hit;
            return (Stage::Cache, reply);
        }
        context.cache = CacheLookup::Miss;

        (Stage::Resolver, self.resolve(context).await)
    }

    async fn resolve(&self, context: &mut QueryContext) -> Reply {
        let request = ResolveRequest {
            question: context.question.clone(),
            flags: context.flags,
        };
        let started = Instant::now();
        let result = self.resolver.resolve(&request).await;
        context.upstream = Some(started.elapsed());

        match result {
            Ok(reply) => {
                self.cache.insert(&context.question, &reply, Instant::now());
                reply
            }
            Err(error) => {
                tracing::debug!(
                    name = %context.question.name,
                    record_type = %context.question.record_type,
                    %error,
                    "resolution failed"
                );
                context.error = Some(error);
                Reply::empty(ResponseCode::ServFail)
            }
        }
    }
}

/// Replaces data that failed validation with SERVFAIL, unless the client set CD
/// to say it validates for itself (RFC 4035 section 5.5).
///
/// This runs on cached and fresh replies alike and is the only such check.
fn withhold_bogus(context: &mut QueryContext, reply: Reply) -> Reply {
    if reply.dnssec == DnssecStatus::Bogus && !context.flags.checking_disabled {
        context.error = Some(ResolveError::Bogus);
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
    use std::net::{IpAddr, Ipv4Addr};

    use async_trait::async_trait;
    use hickory_proto::rr::{DNSClass, RecordType};

    use super::*;
    use crate::dns::{ExtendedError, QueryFlags, Question};

    /// Answers every query with the given reply.
    struct Always(Reply);

    impl Filter for Always {
        fn check(&self, _context: &mut QueryContext) -> Option<Reply> {
            Some(self.0.clone())
        }
    }

    #[async_trait]
    impl Resolver for Always {
        async fn resolve(&self, _request: &ResolveRequest) -> Result<Reply, ResolveError> {
            Ok(self.0.clone())
        }
    }

    impl Cache for Always {
        fn get(&self, _question: &Question, _now: Instant) -> Option<Reply> {
            Some(self.0.clone())
        }
        fn insert(&self, _question: &Question, _reply: &Reply, _now: Instant) {}
        fn entries(&self) -> u64 {
            1
        }
    }

    struct AllowEverything;

    impl Filter for AllowEverything {
        fn check(&self, context: &mut QueryContext) -> Option<Reply> {
            context.policy.verdict = Verdict::Allowed;
            None
        }
    }

    fn reply(dnssec: DnssecStatus) -> Reply {
        Reply {
            dnssec,
            ..Reply::empty(ResponseCode::NoError)
        }
    }

    fn pipeline(resolver: Arc<dyn Resolver>) -> Pipeline {
        Pipeline::new(crate::cache::build(), resolver)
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
        assert_eq!(record.cache, CacheLookup::Miss);
        assert!(record.upstream.is_some_and(|time| time <= record.total));
        assert!(matches!(record.error, Some(ResolveError::Internal(_))));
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
        let mut pipeline = pipeline(Arc::new(crate::resolve::Unimplemented));
        pipeline.cache = Arc::new(Always(reply(DnssecStatus::Insecure)));
        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.outcome, Outcome::Cached);
        assert_eq!(record.cache, CacheLookup::Hit);
        assert_eq!(record.upstream, None);
    }

    #[tokio::test]
    async fn an_allowed_name_is_never_blocked() {
        let mut pipeline = pipeline(Arc::new(Always(reply(DnssecStatus::Insecure))));
        pipeline.blocklist = Box::new(Always(reply(DnssecStatus::Unchecked)));
        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.outcome, Outcome::Blocked);
        assert_eq!(record.cache, CacheLookup::NotConsulted);

        pipeline.allowlist = Box::new(AllowEverything);
        let (_, record) = pipeline.run(context(false)).await;
        assert_eq!(record.outcome, Outcome::Answered);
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

    #[tokio::test]
    async fn bogus_data_is_withheld_unless_the_client_validates() {
        let bogus = Arc::new(Always(reply(DnssecStatus::Bogus)));
        let mut cached = pipeline(Arc::new(crate::resolve::Unimplemented));
        cached.cache = bogus.clone();

        for pipeline in [pipeline(bogus), cached] {
            let (reply, record) = pipeline.run(context(false)).await;
            assert_eq!(reply.response_code, ResponseCode::ServFail);
            assert_eq!(record.outcome, Outcome::Failed);
            assert_eq!(record.error, Some(ResolveError::Bogus));
            assert_eq!(reply.extended_error, Some(ExtendedError::DnssecBogus));

            let (reply, _) = pipeline.run(context(true)).await;
            assert_eq!(reply.response_code, ResponseCode::NoError);
        }
    }
}
