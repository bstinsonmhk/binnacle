//! The HTTP listener: `/metrics`, `/livez` and `/readyz`.
//!
//! It shares the process's file descriptors with the resolver, so it needs the
//! same kind of limits as the DNS listeners. The client access list does not
//! apply to it.

use std::{
    io,
    net::SocketAddr,
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use axum::{Router, extract::State, http::StatusCode, routing::get, serve::Listener};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
    service::TowerToHyperService,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::{Instant, Sleep, sleep},
};

use super::{
    StopSignal,
    limits::{ClientSlots, HTTP_CONNECTIONS, HTTP_CONNECTIONS_PER_CLIENT, HTTP_IDLE_TIMEOUT, Slot},
};
use crate::metrics::{self, Metrics};

/// Whether this instance should get queries.
///
/// The listeners are bound before the HTTP listener serves anything, so this
/// starts as ready and changes only at shutdown. It must never depend on whether
/// other name servers can be reached: an internet outage would then take down
/// every instance, and with them the local zone.
#[derive(Debug, Default)]
pub struct Readiness {
    stopping: AtomicBool,
}

impl Readiness {
    /// Asks for no more queries.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Relaxed);
    }
}

/// All routes of the HTTP listener.
pub fn router(metrics: Arc<Metrics>, readiness: Arc<Readiness>) -> Router {
    let health = Router::new()
        // Answering at all is the proof.
        .route("/livez", get(async || "ok\n"))
        .route("/readyz", get(ready_status))
        .with_state(readiness);
    metrics::router(metrics).merge(health)
}

async fn ready_status(State(readiness): State<Arc<Readiness>>) -> (StatusCode, &'static str) {
    if readiness.stopping.load(Ordering::Relaxed) {
        (StatusCode::SERVICE_UNAVAILABLE, "shutting down\n")
    } else {
        (StatusCode::OK, "ok\n")
    }
}

/// What a server needs to know about HTTP.
pub type Builder = auto::Builder<TokioExecutor>;

/// The settings for the HTTP listener. HTTP/1.1 is enough there, and HTTP/2 would let
/// each connection ask for hundreds of things at once.
pub fn settings() -> Builder {
    Builder::new(TokioExecutor::new()).http1_only()
}

/// Serves until `stop`, and then until every connection has ended, which happens once
/// its requests are answered. Each connection gets the routes that `routes` makes for
/// the address at its other end.
///
/// `axum::serve` does the same, but cannot be told any settings.
pub async fn serve<L>(
    mut listener: L,
    settings: Builder,
    routes: impl Fn(SocketAddr) -> Router,
    stop: impl Future<Output = ()>,
) where
    L: Listener<Io = LimitedStream, Addr = SocketAddr>,
{
    let (stopping, stopped) = watch::channel(false);
    let stopped = StopSignal(stopped);
    let mut connections = JoinSet::new();
    let mut stop = pin!(stop);
    loop {
        let (stream, peer) = tokio::select! {
            () = &mut stop => break,
            accepted = listener.accept() => accepted,
            // Forgets those that have ended.
            Some(_) = connections.join_next() => continue,
        };
        let service = TowerToHyperService::new(routes(peer));
        let (settings, mut stopped) = (settings.clone(), stopped.clone());
        connections.spawn(async move {
            let connection = settings.serve_connection(TokioIo::new(stream), service);
            let mut connection = pin!(connection);
            let result = tokio::select! {
                result = &mut connection => result,
                () = stopped.stopped() => {
                    connection.as_mut().graceful_shutdown();
                    connection.await
                }
            };
            if let Err(error) = result {
                tracing::debug!(%peer, %error, "HTTP connection failed");
            }
        });
    }
    // Closes the port.
    drop(listener);
    stopping.send_replace(true);
    while connections.join_next().await.is_some() {}
}

/// A listener that closes connections over the limit and idle ones.
pub struct LimitedListener {
    listener: TcpListener,
    slots: Arc<ClientSlots>,
}

impl LimitedListener {
    /// Applies the limits for the HTTP listener.
    pub fn new(listener: TcpListener) -> Self {
        Self {
            listener,
            slots: ClientSlots::new(HTTP_CONNECTIONS, HTTP_CONNECTIONS_PER_CLIENT),
        }
    }
}

impl Listener for LimitedListener {
    type Io = LimitedStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // Axum's own implementation pauses after errors and never gives up.
            let (stream, peer) = Listener::accept(&mut self.listener).await;
            match self.slots.try_acquire(peer.ip()) {
                Ok(slot) => {
                    return (LimitedStream::new(stream, slot, HTTP_IDLE_TIMEOUT), peer);
                }
                Err(full) => tracing::debug!(client = %peer, ?full, "HTTP connection refused"),
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

/// A connection that fails once no byte has moved for some time.
pub struct LimitedStream {
    stream: TcpStream,
    idle: Pin<Box<Sleep>>,
    limit: Duration,
    _slot: Slot,
}

impl LimitedStream {
    /// Allows `limit` without a byte. Gives the slot back at the end.
    pub(super) fn new(stream: TcpStream, slot: Slot, limit: Duration) -> Self {
        Self {
            stream,
            idle: Box::pin(sleep(limit)),
            limit,
            _slot: slot,
        }
    }

    /// Restarts the timer if `result` is progress, and fails if it ran out.
    fn watch<T>(
        &mut self,
        context: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            let end = Instant::now() + self.limit;
            self.idle.as_mut().reset(end);
            return result;
        }
        ready!(self.idle.as_mut().poll(context));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for LimitedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_read(context, buffer);
        self.watch(context, result)
    }
}

impl AsyncWrite for LimitedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(context, data);
        self.watch(context, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// The server's side of a connection from a client that sends nothing.
    async fn silent_client() -> (TcpStream, LimitedStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut listener = LimitedListener::new(listener);
        let (stream, _) = Listener::accept(&mut listener).await;
        (client, stream)
    }

    #[tokio::test]
    async fn an_idle_connection_fails() {
        let (_client, mut stream) = silent_client().await;
        tokio::time::pause();
        let started = Instant::now();
        let error = stream.read_u8().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= HTTP_IDLE_TIMEOUT);
    }

    #[tokio::test]
    async fn a_connection_that_moves_bytes_stays_open() {
        let (mut client, mut stream) = silent_client().await;
        tokio::time::pause();
        for byte in 0..4 {
            tokio::time::advance(HTTP_IDLE_TIMEOUT * 3 / 4).await;
            client.write_u8(byte).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), byte);
        }
    }

    #[tokio::test]
    async fn readiness_ends_at_shutdown() {
        let readiness = Arc::new(Readiness::default());
        let status = || ready_status(State(Arc::clone(&readiness)));
        assert_eq!(status().await.0, StatusCode::OK);
        readiness.stop();
        assert_eq!(status().await.0, StatusCode::SERVICE_UNAVAILABLE);
    }
}
