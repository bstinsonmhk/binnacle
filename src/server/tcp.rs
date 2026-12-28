//! DNS over TCP (RFC 7766).
//!
//! Each connection has a task that reads one query, answers it and reads the
//! next. Clients may send several at once, but they get their answers in order:
//! a connection cannot make the server do more than one thing at a time.

use std::{io, net::SocketAddr, sync::Arc};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use super::{
    Edge, StopSignal,
    limits::{ClientSlots, Full, Slot, TCP_IDLE_TIMEOUT},
    retry::Retry,
};
use crate::{metrics::TcpRejection, pipeline::Transport};

/// Accepts connections until told to stop. Returns early only when the listener
/// is beyond repair.
pub async fn serve(
    listener: TcpListener,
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
        tokio::spawn(converse(
            slot,
            stream,
            peer,
            Arc::clone(&edge),
            stop.clone(),
        ));
    }
}

/// Serves one connection until either side has had enough. The slot comes first,
/// so that it is freed after the connection is closed.
async fn converse(
    _slot: Slot,
    mut stream: TcpStream,
    peer: SocketAddr,
    edge: Arc<Edge>,
    mut stop: StopSignal,
) {
    // Responses are written in one piece, so there is nothing to wait for.
    let _ = stream.set_nodelay(true);
    loop {
        // One deadline for the whole message, so that sending it byte by byte
        // does not keep the connection.
        let request = tokio::select! {
            biased;
            () = stop.stopped() => return,
            request = timeout(TCP_IDLE_TIMEOUT, read_message(&mut stream)) => request,
        };
        let Ok(Ok(request)) = request else { return };
        // Nothing to answer means that this is not a DNS client.
        let Some(response) = edge.respond(&request, peer, Transport::Tcp).await else {
            return;
        };
        let sent = timeout(TCP_IDLE_TIMEOUT, write_message(&mut stream, &response)).await;
        if !matches!(sent, Ok(Ok(()))) {
            tracing::debug!(client = %peer, "cannot send a response");
            return;
        }
    }
}

async fn read_message(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let length = stream.read_u16().await?;
    let mut message = vec![0; length.into()];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

async fn write_message(stream: &mut TcpStream, message: &[u8]) -> io::Result<()> {
    let length = u16::try_from(message.len()).map_err(io::Error::other)?;
    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(message);
    stream.write_all(&framed).await
}
