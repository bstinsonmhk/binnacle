//! DNS over HTTPS (RFC 8484), behind a proxy that takes care of the HTTPS.
//!
//! What arrives here is plain HTTP from that proxy, and it says in a header who the
//! client is. Everything that depends on the client believes that header: the access
//! list, the limits and the query log. So **only connections from the configured
//! proxies are accepted**, and nothing else may ever reach the code that reads it.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use axum::{
    Extension, Router,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
    serve::Listener,
};
use data_encoding::BASE64URL_NOPAD;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper_util::rt::TokioExecutor;
use tokio::{net::TcpListener, time::timeout};

use super::{
    AccessList, Edge, StopSignal,
    http::{self, LimitedStream},
    limits::{
        ClientSlots, DOH_CONNECTION_WINDOW, DOH_IDLE_TIMEOUT, DOH_STREAM_WINDOW, DOH_STREAMS,
        TCP_IDLE_TIMEOUT,
    },
};
use crate::{
    metrics::{Rejection, TcpRejection},
    pipeline::Transport,
};

/// Where clients ask. Nearly all of them have this path built in.
const PATH: &str = "/dns-query";

/// What a DNS message is called in HTTP.
const MEDIA_TYPE: &str = "application/dns-message";

/// The longest DNS message.
const MAX_MESSAGE: usize = u16::MAX as usize;

/// Where a proxy says for whom it speaks.
const FORWARDED_FOR: &str = "x-forwarded-for";

/// What the listeners for DNS over HTTPS share.
#[derive(Clone)]
pub struct Service {
    pub edge: Arc<Edge>,
    /// Whose word about the client counts.
    pub proxies: Arc<AccessList>,
    /// Connections, whichever proxy they are from.
    pub connections: Arc<ClientSlots>,
    /// Queries being answered, by the client that the proxy names.
    pub queries: Arc<ClientSlots>,
    pub stop: StopSignal,
}

/// How proxies may talk to us: in HTTP/1.1 or, if they know in advance that we can, in
/// HTTP/2. Hyper itself ends connections that flood us with streams and take them back.
fn settings() -> http::Builder {
    let mut settings = http::Builder::new(TokioExecutor::new());
    settings
        .http2()
        .max_concurrent_streams(DOH_STREAMS)
        // What somebody can make us keep without having sent a whole message.
        .initial_stream_window_size(DOH_STREAM_WINDOW)
        .initial_connection_window_size(DOH_CONNECTION_WINDOW);
    settings
}

/// Serves until told to stop, and then until every connection has ended.
pub async fn serve(listener: TcpListener, service: Service) -> io::Result<()> {
    let mut stop = service.stop.clone();
    let listener = ProxyListener {
        listener,
        proxies: Arc::clone(&service.proxies),
        connections: Arc::clone(&service.connections),
        edge: Arc::clone(&service.edge),
        refusal_logged: AtomicBool::new(false),
    };
    let router = Router::new()
        .route(PATH, get(answer).post(answer))
        .with_state(service);
    let routes = |peer: SocketAddr| router.clone().layer(Extension(Proxy(peer.ip())));
    http::serve(listener, settings(), routes, stop.stopped()).await;
    Ok(())
}

/// A listener that lets in only the proxies.
struct ProxyListener {
    listener: TcpListener,
    proxies: Arc<AccessList>,
    connections: Arc<ClientSlots>,
    edge: Arc<Edge>,
    refusal_logged: AtomicBool,
}

impl Listener for ProxyListener {
    type Io = LimitedStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, peer) = Listener::accept(&mut self.listener).await;
            // Before a single byte is read. Dropping the stream closes it.
            if !self.proxies.allows(peer.ip()) {
                self.edge
                    .metrics()
                    .reject_connection(TcpRejection::ClientNotAllowed);
                tracing::debug!(%peer, "refused: not a trusted proxy");
                if !self.refusal_logged.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        "refused a connection for DNS over HTTPS that is not from a trusted \
                         proxy; the log has the address at debug level"
                    );
                }
                continue;
            }
            let Ok(slot) = self.connections.try_acquire(peer.ip()) else {
                self.edge.metrics().reject_connection(TcpRejection::TooMany);
                continue;
            };
            let _ = stream.set_nodelay(true);
            return (LimitedStream::new(stream, slot, DOH_IDLE_TIMEOUT), peer);
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

/// The address of the proxy at the other end. It exists only for connections that
/// [`ProxyListener`] has let in.
#[derive(Clone, Copy)]
struct Proxy(IpAddr);

/// Why a request gets no DNS message back.
type Refusal = (StatusCode, &'static str);

async fn answer(
    State(mut service): State<Service>,
    Extension(Proxy(proxy)): Extension<Proxy>,
    request: Request<Body>,
) -> Response {
    let reject = |rejection, refusal: Refusal| {
        service.edge.metrics().reject(rejection);
        refusal.into_response()
    };
    let Some(client) = client(request.headers()) else {
        // Not taken for the proxy, whom the access list would let in.
        let refusal = (
            StatusCode::BAD_REQUEST,
            "the proxy has to name the client in X-Forwarded-For\n",
        );
        return reject(Rejection::Malformed, refusal);
    };
    let Ok(slot) = service.queries.try_acquire(client) else {
        let refusal = (StatusCode::TOO_MANY_REQUESTS, "too many queries at once\n");
        return reject(Rejection::Overloaded, refusal);
    };
    let message = tokio::select! {
        biased;
        () = service.stop.stopped() => {
            return (StatusCode::SERVICE_UNAVAILABLE, "shutting down\n").into_response();
        }
        message = timeout(TCP_IDLE_TIMEOUT, message(request)) => message.unwrap_or(Err((
            StatusCode::REQUEST_TIMEOUT,
            "the message took too long\n",
        ))),
    };
    let message = match message {
        Ok(message) => message,
        Err(refusal) => return reject(Rejection::Malformed, refusal),
    };
    // In a task of its own: a client that hangs up ends this function, and would
    // otherwise get its query past the log and its share of the limits.
    let edge = Arc::clone(&service.edge);
    let answered = tokio::spawn(async move {
        let _slot = slot;
        // As long as it needs to be, so the same as over TCP.
        edge.respond_to(&message, client, proxy, Transport::Tcp)
            .await
    });
    match answered.await {
        // Every DNS answer is a success in HTTP, also one that says no.
        Ok(Some(response)) => (
            [
                (header::CONTENT_TYPE, MEDIA_TYPE),
                // A copy on the way would hide queries from the log, and blocks and
                // allows from the clients. They have caches for DNS of their own.
                (header::CACHE_CONTROL, "no-store"),
            ],
            response,
        )
            .into_response(),
        Ok(None) => (StatusCode::BAD_REQUEST, "not a DNS query\n").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response(),
    }
}

/// The client, as the proxy saw it. Each proxy adds the address that connected to it
/// at the end, so only the last one is from our proxy. Whatever is before it came
/// with the request, and anybody can write that.
fn client(headers: &HeaderMap) -> Option<IpAddr> {
    let last = headers.get_all(FORWARDED_FOR).iter().next_back()?;
    let last = last.to_str().ok()?.rsplit(',').next()?;
    last.trim().parse().ok()
}

/// Finds the DNS message in a request.
async fn message(request: Request<Body>) -> Result<Bytes, Refusal> {
    if request.method() != Method::POST {
        let query = request.uri().query().unwrap_or_default();
        let encoded = query
            .split('&')
            .find_map(|parameter| parameter.strip_prefix("dns="))
            .ok_or((StatusCode::BAD_REQUEST, "the parameter dns is missing\n"))?;
        let message = BASE64URL_NOPAD.decode(encoded.as_bytes()).map_err(|_| {
            let reason = "the parameter dns has to be base64url without padding\n";
            (StatusCode::BAD_REQUEST, reason)
        })?;
        return Ok(message.into());
    }
    let kind = request.headers().get(header::CONTENT_TYPE);
    if !kind.is_some_and(|kind| kind.as_bytes().eq_ignore_ascii_case(MEDIA_TYPE.as_bytes())) {
        let reason = "the content type has to be application/dns-message\n";
        return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, reason));
    }
    match Limited::new(request.into_body(), MAX_MESSAGE)
        .collect()
        .await
    {
        Ok(body) => Ok(body.to_bytes()),
        Err(error) if error.is::<LengthLimitError>() => {
            let reason = "longer than a DNS message can be\n";
            Err((StatusCode::PAYLOAD_TOO_LARGE, reason))
        }
        Err(_) => Err((StatusCode::BAD_REQUEST, "the message is incomplete\n")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_last_address_counts() {
        for (lines, expected) in [
            (&["192.168.1.7"][..], Some("192.168.1.7")),
            (&["10.0.0.1, 192.168.1.7"], Some("192.168.1.7")),
            (&["10.0.0.1,192.168.1.7 "], Some("192.168.1.7")),
            // Several headers are one list.
            (&["192.168.1.7", "10.0.0.1"], Some("10.0.0.1")),
            (&["nonsense, fd00::7"], Some("fd00::7")),
            // Never the one before it instead.
            (&["192.168.1.7, nonsense"], None),
            (&["192.168.1.7,"], None),
            (&["192.168.1.7", ""], None),
            (&["192.168.1.7:4000"], None),
            (&["192.168.1.7, \u{e9}"], None),
            (&["unknown"], None),
            (&[], None),
        ] {
            let mut headers = HeaderMap::new();
            for line in lines {
                let line = line.as_bytes().try_into().unwrap();
                headers.append(FORWARDED_FOR, line);
            }
            let expected: Option<IpAddr> = expected.map(|address| address.parse().unwrap());
            assert_eq!(client(&headers), expected, "{lines:?}");
        }
    }
}
