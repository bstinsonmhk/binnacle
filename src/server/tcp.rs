//! DNS over TCP (RFC 7766), and the same inside TLS (RFC 7858).
//!
//! TLS only adds a handshake in front and a goodbye at the end. Both kinds of
//! connection are served by the same code.
//!
//! Each connection has a task that reads one query, answers it and reads the
//! next. Clients may send several at once, but they get their answers in order:
//! a connection cannot make the server do more than one thing at a time.

use std::{io, net::SocketAddr, sync::Arc};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use super::{
    Edge, StopSignal,
    limits::{ClientSlots, Full, Slot, TCP_IDLE_TIMEOUT, TLS_CLOSE_TIMEOUT, TLS_HANDSHAKE_TIMEOUT},
    retry::Retry,
};
use crate::{metrics::TcpRejection, pipeline::Transport};

/// Accepts connections until told to stop. Returns early only when the listener
/// is beyond repair. With `tls`, every connection begins with a handshake.
pub async fn serve(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    edge: Arc<Edge>,
    slots: Arc<ClientSlots>,
    mut stop: StopSignal,
) -> io::Result<()> {
    let mut retry = Retry::default();
    loop {
        let accepted = tokio::select! {
            biased;
            () = stop.stopped() => return Ok(()),
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                retry.after(error).await?;
                continue;
            }
        };
        retry.succeeded();
        // Dropping the stream closes it. A refused client gets no explanation
        // here, but it does if it asks over UDP, which clients do first.
        if !edge.allows(peer.ip()) {
            edge.metrics()
                .reject_connection(TcpRejection::ClientNotAllowed);
            continue;
        }
        let slot = match slots.try_acquire(peer.ip()) {
            Ok(slot) => slot,
            Err(full) => {
                edge.metrics().reject_connection(match full {
                    Full::Total => TcpRejection::TooMany,
                    Full::Client => TcpRejection::TooManyFromClient,
                });
                continue;
            }
        };
        tokio::spawn(connection(
            slot,
            stream,
            tls.clone(),
            peer,
            Arc::clone(&edge),
            stop.clone(),
        ));
    }
}

/// Serves one connection. The slot comes first, so that it is freed after the
/// connection is closed. It is held during the handshake, too.
async fn connection(
    _slot: Slot,
    mut stream: TcpStream,
    tls: Option<TlsAcceptor>,
    peer: SocketAddr,
    edge: Arc<Edge>,
    mut stop: StopSignal,
) {
    // Responses are written in one piece, so there is nothing to wait for.
    let _ = stream.set_nodelay(true);
    let Some(tls) = tls else {
        return converse(&mut stream, peer, Transport::Tcp, &edge, &mut stop).await;
    };
    let handshake = tokio::select! {
        biased;
        () = stop.stopped() => return,
        handshake = timeout(TLS_HANDSHAKE_TIMEOUT, tls.accept(stream)) => handshake,
    };
    let mut stream = match handshake {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            tracing::debug!(client = %peer, %error, "TLS handshake failed");
            return;
        }
        Err(_) => {
            tracing::debug!(client = %peer, "TLS handshake took too long");
            return;
        }
    };
    converse(&mut stream, peer, Transport::Dot, &edge, &mut stop).await;
    // Tells the client that nobody cut the connection.
    let _ = timeout(TLS_CLOSE_TIMEOUT, stream.shutdown()).await;
}

/// Answers queries until either side has had enough.
async fn converse(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    peer: SocketAddr,
    transport: Transport,
    edge: &Edge,
    stop: &mut StopSignal,
) {
    loop {
        // One deadline for the whole message, so that sending it byte by byte
        // does not keep the connection.
        let request = tokio::select! {
            biased;
            () = stop.stopped() => return,
            request = timeout(TCP_IDLE_TIMEOUT, read_message(stream)) => request,
        };
        let Ok(Ok(request)) = request else { return };
        // Nothing to answer means that this is not a DNS client.
        let Some(response) = edge.respond(&request, peer, transport).await else {
            return;
        };
        let sent = timeout(TCP_IDLE_TIMEOUT, write_message(stream, &response)).await;
        if !matches!(sent, Ok(Ok(()))) {
            tracing::debug!(client = %peer, "cannot send a response");
            return;
        }
    }
}

async fn read_message(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let length = stream.read_u16().await?;
    let mut message = vec![0; length.into()];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

async fn write_message(stream: &mut (impl AsyncWrite + Unpin), message: &[u8]) -> io::Result<()> {
    let length = u16::try_from(message.len()).map_err(io::Error::other)?;
    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(message);
    stream.write_all(&framed).await?;
    // TLS may still hold some of it.
    stream.flush().await
}
