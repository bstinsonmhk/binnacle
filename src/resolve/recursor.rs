//! The [`Resolver`] that recurses from the root servers, built on Hickory.

use std::{convert::Infallible, panic::AssertUnwindSafe, sync::Arc, time::Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use hickory_proto::{
    op::{Message, Query},
    rr::{DNSClass, Name, RecordType},
};
use hickory_resolver::{
    ConnectionProvider, TtlConfig,
    recursor::{
        DnssecConfig, DnssecPolicy, QNameMinimization, Recursor, RecursorError, RecursorOptions,
    },
};
use ipnet::IpNet;

use super::{
    BuildError, ResolveError, ResolveStats, Resolver, UpstreamPort, chase,
    guard::{Guard, Usage},
    roots,
};
use crate::{
    config::RecursionConfig,
    dns::{DnssecStatus, Question, Reply},
};

/// Entries in each of Hickory's two response caches. They count entries, not
/// bytes, and default to a million.
const RESPONSE_CACHE_ENTRIES: u64 = 4_096;

/// Entries in the cache of validated record sets.
const VALIDATION_CACHE_ENTRIES: usize = 8_192;

/// Zones whose name servers are remembered, and name servers whose response times
/// are.
const NAME_SERVER_CACHE_ENTRIES: usize = 1_024;

/// Bytes of replies, by estimate, after which Hickory gets new caches.
///
/// Its limits above count entries, whatever their size, and it keeps up to three
/// copies of a reply. New caches cost a few more queries for the names that come
/// next. Many small replies push everything out as well, so this gives nobody a new
/// way to do harm.
const REPLY_BUDGET: u64 = 16 * 1024 * 1024;

/// Hickory spends one step per label when it looks for a zone's name servers. Its
/// default of 24 is too few for the 34 labels of an IPv6 reverse name.
const NAME_SERVER_DEPTH: u8 = 48;

/// Hickory also spends three steps per CNAME. Its default of 24 stops it at eight
/// aliases, before `chase` could take over. The query budget is the real limit.
const ALIAS_DEPTH: u8 = 48;

/// Seconds that Hickory keeps records that only answer questions. Our own cache
/// holds the answers. A second copy costs memory, and would keep a record that looks
/// bogus after its zone was fixed or its keys could be fetched again. It has to
/// last for one question.
const LEAF_TTL: u32 = 5;

/// NSEC3 iterations up to which a denial can be secure. Above, it is insecure.
///
/// RFC 9276 lets resolvers pick the limits. This is Unbound's, so that both give
/// the same answers for zones that still use many iterations.
pub(super) const NSEC3_SOFT_ITERATIONS: u16 = 150;

/// NSEC3 iterations above which a denial is bogus. Unbound has no such limit; 500
/// is Hickory's default, and what RFC 5155 allowed for 2048-bit keys.
const NSEC3_HARD_ITERATIONS: u16 = 500;

/// Networks that Hickory does not refuse to query by default but that are no more
/// a place for public name servers than the ones it does refuse.
const ALSO_DENIED: [&str; 5] = [
    "224.0.0.0/4",   // multicast
    "198.18.0.0/15", // benchmarking
    "64:ff9b::/96",  // NAT64, which can embed a private IPv4 address
    "2002::/16",     // 6to4, likewise
    "fe80::/10",     // link-local; Hickory covers only a /64 of it
];

/// Recursion with DNSSEC validation, starting at the root servers.
pub(super) struct HickoryResolver<P: ConnectionProvider = UpstreamPort> {
    recursor: ArcSwap<Recursor<Guard<P>>>,
    /// Makes one with empty caches.
    fresh: Box<dyn Fn() -> Result<Recursor<Guard<P>>, BuildError> + Send + Sync>,
    guard: Guard<P>,
}

impl HickoryResolver {
    pub(super) fn new(config: &RecursionConfig) -> Result<Self, BuildError> {
        Self::with_leaf_ttl(config, LEAF_TTL)
    }

    /// Tests shorten the leaf TTL so as not to wait for it.
    pub(super) fn with_leaf_ttl(
        config: &RecursionConfig,
        leaf_ttl: u32,
    ) -> Result<Self, BuildError> {
        let servers = roots::root_servers(config.root_hints.as_deref())?;
        let mut dnssec = DnssecConfig::default();
        let anchors = roots::trust_anchors(config.trust_anchor.as_deref())?;
        dnssec.trust_anchor = Some(Arc::new(anchors));
        dnssec.nsec3_soft_iteration_limit = Some(NSEC3_SOFT_ITERATIONS);
        dnssec.nsec3_hard_iteration_limit = Some(NSEC3_HARD_ITERATIONS);
        dnssec.validation_cache_size = Some(VALIDATION_CACHE_ENTRIES);

        let options = options(config, leaf_ttl)?;
        let guard = Guard::new(UpstreamPort::new(config.upstream_port));
        let provider = guard.clone();
        let fresh = move || {
            let recursor = Recursor::new(
                &servers,
                DnssecPolicy::ValidateWithStaticKey(dnssec.clone()),
                None,
                options.clone(),
                provider.clone(),
            )
            .map_err(|error| BuildError(error.to_string()))?;
            if !recursor.is_validating() {
                return Err(BuildError("DNSSEC validation is not active".to_owned()));
            }
            Ok(recursor)
        };
        Ok(Self {
            recursor: ArcSwap::from_pointee(fresh()?),
            fresh: Box::new(fresh),
            guard,
        })
    }
}

fn options(config: &RecursionConfig, leaf_ttl: u32) -> Result<RecursorOptions, BuildError> {
    let mut options = RecursorOptions {
        ns_cache_size: NAME_SERVER_CACHE_ENTRIES,
        response_cache_size: RESPONSE_CACHE_ENTRIES,
        ns_recursion_limit: NAME_SERVER_DEPTH,
        recursion_limit: ALIAS_DEPTH,
        allow_server: config.allow_nameserver_nets.clone(),
        cache_policy: cache_policy(leaf_ttl)?,
        // Makes answers harder to spoof. A server that does not return the
        // question as sent is asked again over TCP.
        case_randomization: true,
        // Some servers wrongly say NXDOMAIN for a name that has names below it.
        // `Strict` would believe them, and lose every name below. `Relaxed` asks
        // on, as Unbound and BIND do by default, and leaves the verdict to
        // validation.
        qname_minimization: QNameMinimization::Relaxed,
        ..RecursorOptions::default()
    };
    for network in ALSO_DENIED {
        let network: IpNet = network
            .parse()
            .map_err(|error| BuildError(format!("{network}: {error}")))?;
        options.deny_server.push(network);
    }
    Ok(options)
}

/// How long Hickory may cache what.
///
/// Records that describe the DNS tree are kept, since every resolution needs
/// them. Everything else expires quickly.
///
/// The `RRSIG` entry is meant to govern something else as well: how long Hickory
/// remembers that a record set validated (positive) or did not (negative). A failure
/// is remembered for everybody who needs the same key, so it should be brief. But
/// Hickory 0.26.4 forgets these limits when the size of that cache is set, as we do
/// to bound memory. So a failure is remembered for up to 60 seconds, which is also
/// what Unbound does by default.
///
/// This goes through JSON because `TtlBounds` has no public constructor.
fn cache_policy(leaf_ttl: u32) -> Result<TtlConfig, BuildError> {
    let limits = |positive: u32, negative: u32| serde_json::json!({ "positive_max_ttl": positive, "negative_max_ttl": negative });
    serde_json::from_value(serde_json::json!({
        "default": limits(leaf_ttl, leaf_ttl),
        "NS": limits(86_400, 900),
        "DS": limits(3_600, 900),
        "DNSKEY": limits(3_600, 900),
        "RRSIG": limits(3_600, 5),
    }))
    .map_err(|error| BuildError(format!("cache limits: {error}")))
}

impl<P: ConnectionProvider> HickoryResolver<P> {
    /// Replaces Hickory's caches if they may have grown too large. Resolutions that
    /// are in progress finish with the old ones.
    fn limit_memory(&self) {
        if !self.guard.is_spent(REPLY_BUDGET) {
            return;
        }
        match (self.fresh)() {
            Ok(recursor) => {
                tracing::debug!("starting over with empty caches in the recursor");
                self.recursor.store(Arc::new(recursor));
            }
            // It worked at the start with the same input.
            Err(error) => tracing::warn!(%error, "cannot replace the recursor's caches"),
        }
    }

    /// Asks some questions as soon as it is clear that they will come up.
    ///
    /// Hickory by itself only starts to validate when it has the answer, and we
    /// only turn to an alias when Hickory is done with the name. All of that is one
    /// question after the other. If the reply is in Hickory's cache by then, or at
    /// least on its way, it takes next to no time. The questions are the same, and
    /// so is what Hickory makes of the replies. What we get here is thrown away.
    ///
    /// Never returns.
    async fn think_ahead(&self, usage: &Arc<Usage>) -> Infallible {
        let asking = async {
            let mut asking = FuturesUnordered::new();
            loop {
                tokio::select! {
                    question = usage.next_foreseen() => {
                        let recursor = self.recursor.load_full();
                        asking.push(async move {
                            recursor.resolve(question, Instant::now(), true).await
                        });
                    }
                    Some(_) = asking.next() => {}
                }
            }
        };
        // If that ends in a panic or at a limit, there is just no more of it.
        let _: Option<Result<(), _>> = usage.track(AssertUnwindSafe(asking).catch_unwind()).await;
        std::future::pending().await
    }

    /// Asks Hickory one question. All upstream traffic comes from here.
    pub(super) async fn ask(
        &self,
        name: Name,
        record_type: RecordType,
        usage: &Arc<Usage>,
    ) -> Result<Message, RecursorError> {
        usage.head_for(&name);
        let query = Query::query(name, record_type);
        // DNSSEC records are always asked for; the server removes them for
        // clients that did not.
        let recursor = self.recursor.load_full();
        let resolution = recursor.resolve(query, Instant::now(), true);
        // Hickory has had panics that a packet could trigger. The caller may be
        // resolving for several clients at once, so do not take it down.
        usage
            .track(AssertUnwindSafe(resolution).catch_unwind())
            .await
            .unwrap_or(Ok(Err(RecursorError::Message("a limit was exceeded"))))
            .unwrap_or(Err(RecursorError::Message("the recursor panicked")))
            .inspect_err(|error| tracing::debug!(%error, "recursion ended without records"))
    }
}

#[async_trait]
impl<P: ConnectionProvider> Resolver for HickoryResolver<P> {
    async fn resolve(
        &self,
        question: &Question,
        stats: &Arc<ResolveStats>,
    ) -> Result<Reply, ResolveError> {
        if question.class != DNSClass::IN || !is_data_type(question.record_type) {
            return Err(ResolveError::Internal(
                "not a question for recursion".into(),
            ));
        }
        let mut name = Name::from(&question.name);
        name.set_fqdn(true);

        self.limit_memory();
        let usage = Arc::new(Usage::new(Arc::clone(stats)));
        let ask = |name, kind| self.ask(name, kind, &usage);
        let resolution = async {
            let reply = chase::resolve(name.clone(), question.record_type, &usage, ask).await;
            let failed = !matches!(&reply, Ok(reply) if reply.dnssec != DnssecStatus::Bogus);
            if failed && usage.try_again() {
                return chase::resolve(name, question.record_type, &usage, ask).await;
            }
            reply
        };
        let reply = tokio::select! {
            biased;
            reply = resolution => reply,
            never = self.think_ahead(&usage) => match never {},
        };
        tracing::debug!(
            name = %question.name,
            record_type = %question.record_type,
            upstream_queries = usage.queries(),
            status = ?reply.as_ref().map(|reply| (reply.response_code, reply.dnssec)),
            "recursion finished"
        );
        reply
    }
}

/// Whether a type can name records in a zone, as opposed to a protocol feature
/// such as a zone transfer. ANY is neither: there is no single record set whose
/// proof would settle it.
fn is_data_type(record_type: RecordType) -> bool {
    !matches!(
        record_type,
        RecordType::ANY
            | RecordType::AXFR
            | RecordType::IXFR
            | RecordType::OPT
            | RecordType::TSIG
            | RecordType::ZERO
    )
}
