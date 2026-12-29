//! The [`Resolver`] that recurses from the root servers, built on Hickory.

use std::{convert::Infallible, panic::AssertUnwindSafe, sync::Arc, time::Instant};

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

/// The sizes of a recursor's caches. They count entries, whatever the size of each,
/// so what bounds memory is the product with the size of the largest reply. A
/// reply can be in both response caches, and its records among the validated ones.
struct Entries {
    /// In each of the two response caches.
    responses: u64,
    /// Validated record sets.
    validations: usize,
    /// Zones whose name servers are remembered, and name servers whose response
    /// times are.
    name_servers: usize,
}

/// For replies of up to [`SMALL_REPLY_BYTES`](super::guard::SMALL_REPLY_BYTES).
///
/// A zone's name servers take more room than the reply that lists them, so there are
/// fewer of those. One that had to make room is put together again from that reply.
const MANY: Entries = Entries {
    responses: 2_048,
    validations: 4_096,
    name_servers: 256,
};

/// For replies of up to [`MAX_REPLY_BYTES`](super::guard::MAX_REPLY_BYTES).
///
/// Without a cache for responses: answers are in our own cache, and the guard keeps
/// replies about keys.
const FEW: Entries = Entries {
    responses: 0,
    validations: 128,
    name_servers: 32,
};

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
    /// For lookups that only get small replies, which is nearly all of them.
    small: Recursor<Guard<P>>,
    /// For the others.
    large: Recursor<Guard<P>>,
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

        let options = options(config, leaf_ttl)?;
        let guard = Guard::new(UpstreamPort::new(config.upstream_port));
        let recursor = |entries: &Entries, guard| {
            let mut dnssec = dnssec.clone();
            dnssec.validation_cache_size = Some(entries.validations);
            let options = RecursorOptions {
                ns_cache_size: entries.name_servers,
                response_cache_size: entries.responses,
                ..options.clone()
            };
            let recursor = Recursor::new(
                &servers,
                DnssecPolicy::ValidateWithStaticKey(dnssec),
                None,
                options,
                guard,
            )
            .map_err(|error| BuildError(error.to_string()))?;
            if !recursor.is_validating() {
                return Err(BuildError("DNSSEC validation is not active".to_owned()));
            }
            Ok(recursor)
        };
        Ok(Self {
            small: recursor(&MANY, guard.clone().for_small_replies())?,
            large: recursor(&FEW, guard.clone())?,
            guard,
        })
    }
}

fn options(config: &RecursionConfig, leaf_ttl: u32) -> Result<RecursorOptions, BuildError> {
    let mut options = RecursorOptions {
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
    /// The recursor to use for `usage` from now on.
    fn recursor(&self, usage: &Usage) -> &Recursor<Guard<P>> {
        if usage.is_large() {
            &self.large
        } else {
            &self.small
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
                        let is_large = usage.is_large();
                        let recursor = self.recursor(usage);
                        asking.push(async move {
                            tokio::select! {
                                biased;
                                // Whoever needs it asks the other recursor.
                                () = usage.outgrown(), if !is_large => {}
                                _ = recursor.resolve(question, Instant::now(), true) => {}
                            }
                        });
                    }
                    Some(()) = asking.next() => {}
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
        usage.head_for(&name, record_type);
        let query = Query::query(name, record_type);
        let reply = loop {
            let is_large = usage.is_large();
            // DNSSEC records are always asked for; the server removes them for
            // clients that did not.
            let recursor = self.recursor(usage);
            let resolution = recursor.resolve(query.clone(), Instant::now(), true);
            // Hickory has had panics that a packet could trigger. The caller may be
            // resolving for several clients at once, so do not take it down.
            let resolution = usage.track(AssertUnwindSafe(resolution).catch_unwind());
            tokio::select! {
                biased;
                // Begins again with the other recursor.
                () = usage.outgrown(), if !is_large => {}
                reply = resolution => break reply,
            }
        };
        reply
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

        let usage = Arc::new(Usage::new(Arc::clone(stats)));
        let was_small = !self.guard.starts_large(&usage, &name);
        let ask = |name, kind| self.ask(name, kind, &usage);
        let resolution = async {
            let failed = |reply: &Result<Reply, _>| !matches!(reply, Ok(reply) if reply.dnssec != DnssecStatus::Bogus);
            let mut reply = chase::resolve(name.clone(), question.record_type, &usage, ask).await;
            // Somebody else may have got a large reply that this was waiting for too.
            // Such a request is shared, and only the lookup that sent it moves on.
            // For the others it failed, perhaps before they got to move on as well.
            if failed(&reply)
                && was_small
                && usage.exceeded().is_none()
                && self.guard.may_need_large(&usage)
            {
                reply = chase::resolve(name.clone(), question.record_type, &usage, ask).await;
            }
            if failed(&reply) && usage.try_again() {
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
