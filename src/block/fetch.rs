//! Downloads a list.
//!
//! The server at the other end, and every server that it redirects to, may be
//! hostile. What they can do with us is limited here:
//!
//! - **Reach our network.** Every address is checked before we connect, and we
//!   connect to the address that was checked, so a name that resolves to something
//!   else the second time gains nothing. A redirect from a public server never
//!   leads to a private one, whatever the operator allowed.
//! - **Weaken the connection.** HTTPS stays HTTPS after a redirect.
//! - **Exhaust us.** Size, time, silence and the number of redirects are limited.
//!   We ask for no compression and refuse it, so nothing can expand.
//! - **Hold up other lists.** Only two lists are in memory at a time. A
//!   server gets one of these places when its list begins to arrive, not before,
//!   and loses it if the rest comes too slowly.

use std::{
    error::Error,
    fmt::Write as _,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use axum::{
    body::{Bytes, HttpBody},
    http::{HeaderName, Request, Response, StatusCode, Uri, header},
};
use hickory_proto::rr::{DNSClass, LowerName, Name, RData, RecordType};
use http_body_util::{BodyExt, Empty};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
};
use ipnet::IpNet;
use rustls::{ClientConfig, RootCertStore};
use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{timeout, timeout_at},
};
use tower_service::Service;
use url::{Host, Url};

use super::address::{is_public, may_connect};
use crate::{
    cache::CachingResolver,
    dns::{DnssecStatus, Question},
};

/// How often a server may send us elsewhere.
const MAX_REDIRECTS: usize = 5;

/// How many addresses of a server to try.
const MAX_ADDRESSES: usize = 6;

/// How long one address may take to accept a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a server may be silent before its response, and again before the list
/// in it.
const SILENCE_TIMEOUT: Duration = Duration::from_secs(30);

/// How many lists may be in memory as text at the same time. Each can be as large
/// as the largest list allowed.
const BODIES: usize = 2;

/// How often to check that a list still arrives at a useful speed.
const PROGRESS_WINDOW: Duration = Duration::from_secs(10);

/// How many bytes have to arrive in each [`PROGRESS_WINDOW`]: 16 KiB per second,
/// which a very slow line still manages for two lists at once. Whoever sends less
/// is keeping others from being downloaded.
const MIN_PROGRESS: usize = 160 * 1024;

/// The longest validator to keep and send back.
const MAX_VALIDATOR: usize = 1024;

const USER_AGENT: &str = concat!("binnacle-dns/", env!("CARGO_PKG_VERSION"));

/// What an operator can decide about downloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchPolicy {
    /// The largest list, in bytes.
    pub max_bytes: usize,
    /// The longest time for one download, redirects included. Waiting for other
    /// lists to get out of memory does not count.
    pub timeout: Duration,
    /// Whether unencrypted `http://` is acceptable.
    pub allow_http: bool,
    /// Networks to fetch from although they are not public.
    pub allow_nets: Vec<IpNet>,
}

/// What a server told us about a version of a list, to ask whether it changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Validators {
    /// The address that the list came from in the end. Validators mean nothing to
    /// another server.
    pub url: String,
    /// The `ETag` header.
    pub etag: Option<String>,
    /// The `Last-Modified` header.
    pub last_modified: Option<String>,
}

/// The result of a download that worked.
#[derive(Debug)]
pub enum Fetched {
    /// The list is still the one that the validators belong to.
    NotModified,
    /// The list.
    Body {
        /// Its content.
        bytes: Vec<u8>,
        /// To send with the next request.
        validators: Validators,
        /// The right to have the content in memory. Keep it for as long as that.
        place: OwnedSemaphorePermit,
    },
}

/// Why there is no list. None of these contain anything that the list says.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// It took longer than the whole download may.
    #[error("the download did not finish within {0:?}")]
    Deadline(Duration),
    /// The server stopped talking.
    #[error("{0} was silent for {SILENCE_TIMEOUT:?}")]
    Silent(String),
    /// The list arrived too slowly.
    #[error("{0} sent less than {MIN_PROGRESS} bytes in {PROGRESS_WINDOW:?}")]
    TooSlow(String),
    /// The name of a server has no address, or the lookup failed.
    #[error("cannot look up {host}: {reason}")]
    Lookup {
        /// The name.
        host: String,
        /// Why.
        reason: String,
    },
    /// All addresses are ones we do not connect to.
    #[error(
        "{host} is at {address}, which is not a public address; to fetch lists from your own \
         network, name it with --allow-blocklist-net"
    )]
    NotPublic {
        /// The server.
        host: String,
        /// One of its addresses.
        address: IpAddr,
    },
    /// The same after a redirect from a public server, which no flag allows.
    #[error("a public server redirected to {host} at {address}, which is not a public address")]
    RedirectToPrivate {
        /// The server.
        host: String,
        /// One of its addresses.
        address: IpAddr,
    },
    /// A URL without encryption.
    #[error("{0} is not encrypted; --allow-http-blocklists permits that")]
    NotEncrypted(String),
    /// A redirect from `https` to `http`, which no flag allows.
    #[error("it was redirected from https to unencrypted http at {0}")]
    Downgrade(String),
    /// Too many redirects.
    #[error("it was redirected more than {MAX_REDIRECTS} times")]
    TooManyRedirects,
    /// A redirect to something that we cannot follow.
    #[error("it was redirected to an address that cannot be used")]
    BadRedirect,
    /// No address accepted a connection.
    #[error("cannot connect to {host}: {reason}")]
    Connect {
        /// The server.
        host: String,
        /// Why the last address did not work.
        reason: String,
    },
    /// TLS or HTTP went wrong.
    #[error("the connection to {host} failed: {reason}")]
    Protocol {
        /// The server.
        host: String,
        /// Why.
        reason: String,
    },
    /// A status other than 200 and 304.
    #[error("{host} answered with status {status}")]
    Status {
        /// The server.
        host: String,
        /// The code.
        status: u16,
    },
    /// Larger than the limit.
    #[error("it is larger than {0} bytes")]
    TooLarge(usize),
    /// Compressed, although we did not ask for that.
    #[error("it is compressed, which is not supported")]
    Compressed,
}

/// Downloads lists according to a [`FetchPolicy`].
pub struct Fetcher {
    policy: FetchPolicy,
    /// Looks up servers. Our own resolver rather than the system's, which may well
    /// be configured to ask us. This is past the blocklists in the pipeline, so a
    /// list can cut off neither itself nor the others.
    answers: CachingResolver,
    tls: ClientConfig,
    /// The places for lists in memory, [`BODIES`] of them.
    places: Arc<Semaphore>,
}

/// The result of asking one server.
enum Step<B> {
    NotModified,
    /// The list begins to arrive.
    Begun(Begun<B>),
    Redirect(Url),
}

/// A response with a list, of which only the first piece has been read.
struct Begun<B> {
    host: String,
    first: Option<Bytes>,
    rest: B,
    validators: Validators,
}

/// What earlier servers in a chain of redirects were like.
#[derive(Clone, Copy, Default)]
struct Trail {
    encrypted: bool,
    public: bool,
}

impl Fetcher {
    /// Trusts the usual certificate authorities.
    pub fn new(policy: FetchPolicy, answers: CachingResolver) -> Result<Self, rustls::Error> {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self::with_roots(policy, answers, roots)
    }

    /// Trusts only the given authorities.
    pub(super) fn with_roots(
        policy: FetchPolicy,
        answers: CachingResolver,
        roots: RootCertStore,
    ) -> Result<Self, rustls::Error> {
        // Deprecated because `ring` has no key exchange that resists quantum
        // computers. That protects secrets, and a public list is none. The other
        // provider would be a second cryptography library.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            policy,
            answers,
            tls,
            places: Arc::new(Semaphore::new(BODIES)),
        })
    }

    /// Downloads the list at `url`, or learns that it is still the one that `known`
    /// belongs to.
    pub async fn fetch(
        &self,
        url: &Url,
        known: Option<&Validators>,
    ) -> Result<Fetched, FetchError> {
        let limit = self.policy.timeout;
        let late = |_| FetchError::Deadline(limit);
        let start = Instant::now();
        let begun = timeout(limit, self.follow(url.clone(), known))
            .await
            .map_err(late)??;
        let Some(begun) = begun else {
            return Ok(Fetched::NotModified);
        };
        let left = limit.saturating_sub(start.elapsed());
        // It is not this server's fault if others take long. The wait ends, because
        // each of them has a deadline too.
        let place = Arc::clone(&self.places)
            .acquire_owned()
            .await
            .map_err(|_| FetchError::Deadline(limit))?;
        let validators = begun.validators.clone();
        let bytes = timeout(left, self.read(begun)).await.map_err(late)??;
        Ok(Fetched::Body {
            bytes,
            validators,
            place,
        })
    }

    /// Follows redirects until a list begins to arrive. `None` if the list has not
    /// changed.
    async fn follow(
        &self,
        mut url: Url,
        known: Option<&Validators>,
    ) -> Result<Option<Begun<impl HttpBody<Data = Bytes, Error: Error> + Unpin + use<>>>, FetchError>
    {
        let mut trail = Trail::default();
        for _ in 0..=MAX_REDIRECTS {
            match self.ask(&url, known, &mut trail).await? {
                Step::NotModified => return Ok(None),
                Step::Begun(begun) => return Ok(Some(begun)),
                Step::Redirect(target) => url = target,
            }
        }
        Err(FetchError::TooManyRedirects)
    }

    /// Sends one request.
    async fn ask(
        &self,
        url: &Url,
        known: Option<&Validators>,
        trail: &mut Trail,
    ) -> Result<Step<impl HttpBody<Data = Bytes, Error: Error> + Unpin + use<>>, FetchError> {
        let host = url.host_str().unwrap_or_default().to_owned();
        match url.scheme() {
            "https" => trail.encrypted = true,
            _ if trail.encrypted => return Err(FetchError::Downgrade(host)),
            _ if !self.policy.allow_http => return Err(FetchError::NotEncrypted(host)),
            _ => {}
        }
        let known = known.filter(|known| known.url == url.as_str());
        let request = request(url, known).ok_or(FetchError::BadRedirect)?;
        let stream = self.connect(url, &host, trail).await?;
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(self.tls.clone())
            .https_or_http()
            .enable_http1()
            .wrap_connector(Connected::new(stream));
        let client = Client::builder(TokioExecutor::new()).build(connector);
        let response = timeout(SILENCE_TIMEOUT, client.request(request))
            .await
            .map_err(|_| FetchError::Silent(host.clone()))?
            .map_err(|error| FetchError::Protocol {
                host: host.clone(),
                reason: explain(&error),
            })?;

        match response.status() {
            StatusCode::OK => {}
            // Only if we asked. Otherwise there is nothing it could refer to.
            StatusCode::NOT_MODIFIED if known.is_some() => {
                return Ok(Step::NotModified);
            }
            StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT => return redirect(url, &response),
            status => {
                return Err(FetchError::Status {
                    host,
                    status: status.as_u16(),
                });
            }
        }
        if response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|encoding| !encoding.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(FetchError::Compressed);
        }
        let validators = Validators {
            url: url.as_str().to_owned(),
            etag: validator(&response, header::ETAG),
            last_modified: validator(&response, header::LAST_MODIFIED),
        };
        let mut rest = response.into_body();
        // What the server announces, so that it is refused before it is sent.
        if rest.size_hint().lower() > self.policy.max_bytes as u64 {
            return Err(FetchError::TooLarge(self.policy.max_bytes));
        }
        // Until there is something to read, nothing needs memory.
        let first = timeout(SILENCE_TIMEOUT, next(&mut rest, &host))
            .await
            .map_err(|_| FetchError::Silent(host.clone()))??;
        Ok(Step::Begun(Begun {
            host,
            first,
            rest,
            validators,
        }))
    }

    /// Reads the rest of a list, up to the limit and not too slowly.
    async fn read<B>(&self, begun: Begun<B>) -> Result<Vec<u8>, FetchError>
    where
        B: HttpBody<Data = Bytes, Error: Error> + Unpin,
    {
        let Begun {
            host,
            first,
            mut rest,
            ..
        } = begun;
        let max_bytes = self.policy.max_bytes;
        let mut bytes = Vec::new();
        let mut piece = first;
        let mut check = tokio::time::Instant::now() + PROGRESS_WINDOW;
        let mut enough = MIN_PROGRESS;
        while let Some(data) = piece {
            if bytes.len() + data.len() > max_bytes {
                return Err(FetchError::TooLarge(max_bytes));
            }
            bytes.extend_from_slice(&data);
            piece = loop {
                // Also when pieces come so fast that the timeout never strikes.
                if tokio::time::Instant::now() >= check {
                    if bytes.len() < enough {
                        return Err(FetchError::TooSlow(host));
                    }
                    check = tokio::time::Instant::now() + PROGRESS_WINDOW;
                    enough = bytes.len() + MIN_PROGRESS;
                }
                if let Ok(piece) = timeout_at(check, next(&mut rest, &host)).await {
                    break piece?;
                }
            };
        }
        Ok(bytes)
    }

    /// Connects to the first address of the URL's server that is acceptable and
    /// works.
    async fn connect(
        &self,
        url: &Url,
        host: &str,
        trail: &mut Trail,
    ) -> Result<TcpStream, FetchError> {
        let addresses = match url.host() {
            Some(Host::Ipv4(address)) => vec![address.into()],
            Some(Host::Ipv6(address)) => vec![address.into()],
            Some(Host::Domain(name)) => self.look_up(name).await?,
            None => return Err(FetchError::BadRedirect),
        };
        let port = url.port_or_known_default().ok_or(FetchError::BadRedirect)?;
        let mut last = None;
        let acceptable = addresses
            .iter()
            .filter(|address| may_connect(**address, &self.policy.allow_nets, trail.public));
        for address in acceptable.take(MAX_ADDRESSES) {
            let connecting = TcpStream::connect(SocketAddr::new(*address, port));
            match timeout(CONNECT_TIMEOUT, connecting).await {
                Ok(Ok(stream)) => {
                    trail.public |= is_public(*address);
                    return Ok(stream);
                }
                Ok(Err(error)) => last = Some(error.to_string()),
                Err(_) => last = Some("it did not answer".to_owned()),
            }
        }
        let host = host.to_owned();
        Err(match (last, addresses.first()) {
            (Some(reason), _) => FetchError::Connect { host, reason },
            (None, Some(&address)) if trail.public => {
                FetchError::RedirectToPrivate { host, address }
            }
            (None, Some(&address)) => FetchError::NotPublic { host, address },
            (None, None) => FetchError::Lookup {
                host,
                reason: "it has no addresses".to_owned(),
            },
        })
    }

    /// Asks our own resolver for the addresses of a server, IPv4 first.
    async fn look_up(&self, host: &str) -> Result<Vec<IpAddr>, FetchError> {
        let failed = |reason: String| FetchError::Lookup {
            host: host.to_owned(),
            reason,
        };
        let mut name = Name::from_ascii(host).map_err(|error| failed(error.to_string()))?;
        name.set_fqdn(true);
        let name = LowerName::new(&name);
        let ourselves = IpAddr::from(Ipv4Addr::LOCALHOST).into();
        let mut addresses = Vec::new();
        let mut reason = None;
        for record_type in [RecordType::A, RecordType::AAAA] {
            let question = Question {
                name: name.clone(),
                record_type,
                class: DNSClass::IN,
            };
            let answer = self
                .answers
                .answer(&question, ourselves, Instant::now())
                .await;
            match answer.reply {
                // The pipeline withholds such data from clients. This does not go
                // through the pipeline.
                Ok(reply) if reply.dnssec == DnssecStatus::Bogus => {
                    reason = Some("DNSSEC validation failed".to_owned());
                }
                Ok(reply) => {
                    addresses.extend(reply.answers.iter().filter_map(
                        |record| match &record.data {
                            RData::A(address) => Some(IpAddr::V4(address.0)),
                            RData::AAAA(address) => Some(IpAddr::V6(address.0)),
                            _ => None,
                        },
                    ));
                }
                Err(error) => reason = Some(error.to_string()),
            }
        }
        match reason {
            Some(reason) if addresses.is_empty() => Err(failed(reason)),
            _ => Ok(addresses),
        }
    }
}

/// The next piece of a response, or `None` at its end. Loses nothing if it is
/// dropped while it waits.
async fn next<B>(body: &mut B, host: &str) -> Result<Option<Bytes>, FetchError>
where
    B: HttpBody<Data = Bytes, Error: Error> + Unpin,
{
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| FetchError::Protocol {
            host: host.to_owned(),
            reason: explain(&error),
        })?;
        // The other kind is trailers.
        if let Ok(data) = frame.into_data() {
            return Ok(Some(data));
        }
    }
    Ok(None)
}

fn request(url: &Url, known: Option<&Validators>) -> Option<Request<Empty<Bytes>>> {
    let mut url = url.clone();
    url.set_fragment(None);
    let mut request = Request::get(url.as_str().parse::<Uri>().ok()?)
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::ACCEPT, "text/plain, */*;q=0.1")
        .header(header::ACCEPT_ENCODING, "identity");
    if let Some(known) = known {
        for (name, value) in [
            (header::IF_NONE_MATCH, &known.etag),
            (header::IF_MODIFIED_SINCE, &known.last_modified),
        ] {
            if let Some(value) = value {
                request = request.header(name, value);
            }
        }
    }
    request.body(Empty::new()).ok()
}

fn redirect<B>(from: &Url, response: &Response<B>) -> Result<Step<B>, FetchError> {
    let target = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|location| from.join(location).ok())
        .filter(is_usable)
        .ok_or(FetchError::BadRedirect)?;
    Ok(Step::Redirect(target))
}

/// Whether a list can be fetched from such a URL at all. A user name or password
/// is refused: we would not send it, and the host shows up in logs and metrics.
pub fn is_usable(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
}

/// A header, if it is short and plain enough to keep.
fn validator<B>(response: &Response<B>, name: HeaderName) -> Option<String> {
    let value = response.headers().get(name)?.to_str().ok()?;
    (value.len() <= MAX_VALIDATOR).then(|| value.to_owned())
}

/// The whole chain of causes, because the first link says only "client error".
fn explain(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        let _ = write!(text, ": {error}");
        cause = error.source();
    }
    text
}

/// Hands over a connection that exists already.
///
/// Hyper would look up the name itself otherwise, and might find another address
/// than the one that was checked.
#[derive(Clone)]
struct Connected(Arc<Mutex<Option<TcpStream>>>);

impl Connected {
    fn new(stream: TcpStream) -> Self {
        Self(Arc::new(Mutex::new(Some(stream))))
    }
}

impl Service<Uri> for Connected {
    type Response = TokioIo<TcpStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Uri) -> Self::Future {
        let stream = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        Box::pin(async move {
            stream
                .map(TokioIo::new)
                .ok_or_else(|| io::Error::other("the connection was used already"))
        })
    }
}

#[cfg(test)]
mod tests;
