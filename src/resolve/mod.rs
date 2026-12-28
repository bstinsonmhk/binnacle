//! Finding answers that this server does not hold.
//!
//! [`Resolver`] is our own trait because Hickory labels its recursor
//! experimental: the recursor must be replaceable without touching the pipeline.
//! No Hickory resolver type may appear in a signature outside this module.

mod chase;
mod denial;
#[cfg(test)]
mod fake;
mod guard;
mod outcome;
mod recursor;
#[cfg(test)]
mod recursor_tests;
mod roots;
mod stats;
mod upstream_port;
mod walk;

use std::sync::Arc;

use async_trait::async_trait;
use hickory_proto::op::ResponseCode;

use crate::{
    config::RecursionConfig,
    dns::{QueryFlags, Question, Reply},
};

pub use self::{
    stats::{ResolveCounts, ResolveStats},
    upstream_port::UpstreamPort,
};

/// What the pipeline asks a [`Resolver`].
#[derive(Clone, Debug)]
pub struct ResolveRequest {
    /// The question to answer.
    pub question: Question,
    /// The client's DO, CD, AD and RD bits.
    ///
    /// These are for information, for example to pass on to a forwarder. They
    /// must not change the reply: see the contract on [`Resolver::resolve`].
    pub flags: QueryFlags,
    /// Where the resolver counts what it does. Start each question with a new one.
    pub stats: Arc<ResolveStats>,
}

/// Answers questions by asking other servers.
#[async_trait]
pub trait Resolver: Send + Sync + 'static {
    /// Resolves one question.
    ///
    /// Contract:
    ///
    /// - NXDOMAIN and NODATA are `Ok`, with the SOA in the authority section so
    ///   that they can be cached. `Err` means there is no answer at all, and the
    ///   client gets SERVFAIL.
    /// - DNSSEC records are included whether or not the client set DO, because
    ///   the reply is cached for every client.
    /// - Data that fails validation is `Ok` with
    ///   [`DnssecStatus::Bogus`](crate::dns::DnssecStatus::Bogus), whatever CD
    ///   says. The pipeline alone decides who may see it. When validation fails
    ///   and there is no data to show, return [`ResolveError::Bogus`].
    /// - The caller imposes the deadline by dropping the future. That must be safe
    ///   at any point, and must stop the work: nothing may go on asking name
    ///   servers for a caller who has left.
    /// - It never panics, whatever the network sends.
    async fn resolve(&self, request: &ResolveRequest) -> Result<Reply, ResolveError>;
}

/// Why there is no answer.
///
/// Causes that an operator would act on differently get their own variant, since
/// the query log and extended DNS errors will report them later.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum ResolveError {
    /// No server answered in time.
    #[error("timed out waiting for name servers")]
    Timeout,
    /// No usable name server was found or reachable.
    #[error("no reachable name server: {0}")]
    Unreachable(String),
    /// A name server refused or failed the query.
    #[error("name server returned {0}")]
    Upstream(ResponseCode),
    /// Validation failed and there is no data to return with it.
    #[error("DNSSEC validation failed")]
    Bogus,
    /// A limit on recursion depth, CNAME chain or query count was reached.
    #[error("resolution limit exceeded: {0}")]
    LimitExceeded(String),
    /// Anything else.
    #[error("{0}")]
    Internal(String),
}

/// The resolver could not be built from its configuration.
#[derive(Debug, thiserror::Error)]
#[error("cannot start the resolver: {0}")]
pub struct BuildError(pub String);

/// Builds the resolver the configuration asks for.
///
/// This is the only place that chooses an implementation. It fails rather than
/// return a resolver that does not validate DNSSEC, and it repeats the check of
/// [`RecursionConfig::validate`] for callers that did not come through the
/// command line.
pub fn build(config: &RecursionConfig) -> Result<Arc<dyn Resolver>, BuildError> {
    config
        .validate()
        .map_err(|error| BuildError(error.to_string()))?;
    Ok(Arc::new(recursor::HickoryResolver::new(config)?))
}

/// Fails every question. Stands in for a resolver where a test needs one.
#[derive(Debug)]
pub struct Unimplemented;

#[async_trait]
impl Resolver for Unimplemented {
    async fn resolve(&self, _request: &ResolveRequest) -> Result<Reply, ResolveError> {
        Err(ResolveError::Internal(
            "recursive resolution is not implemented yet".to_owned(),
        ))
    }
}
