//! DNS over UDP.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use tokio::net::UdpSocket;

use super::{
    Edge, StopSignal,
    limits::{ClientSlots, Slot},
    retry::Retry,
};
use crate::{metrics::Rejection, pipeline::Transport};

/// Large enough for any query. We tell clients not to send more than 1,232
/// bytes; a longer packet is cut off here and then rejected as malformed.
const RECEIVE_BUFFER: usize = 4096;

/// Answers queries until told to stop. Returns early only when the socket is
/// beyond repair.
pub async fn serve(
    socket: Arc<UdpSocket>,
    edge: Arc<Edge>,
    slots: Arc<ClientSlots>,
    mut stop: StopSignal,
) -> io::Result<()> {
    let mut buffer = vec![0; RECEIVE_BUFFER];
    let mut retry = Retry::default();
    loop {
        let received = tokio::select! {
            biased;
            () = stop.stopped() => return Ok(()),
            received = socket.recv_from(&mut buffer) => received,
        };
        let (length, peer) = match received {
            Ok(received) => received,
            Err(error) => {
                retry.after(error).await?;
                continue;
            }
        };
        retry.succeeded();
        if !can_be_answered(peer) {
            edge.metrics().reject(Rejection::Malformed);
            continue;
        }
        let Ok(slot) = slots.try_acquire(peer.ip()) else {
            edge.metrics().reject(Rejection::Overloaded);
            continue;
        };
        let request = buffer.get(..length).unwrap_or_default().to_vec();
        // In a task of its own, so that a slow query delays nobody and a panic
        // costs one response.
        tokio::spawn(answer(
            slot,
            Arc::clone(&socket),
            Arc::clone(&edge),
            request,
            peer,
        ));
    }
}

/// The slot comes first because parameters are dropped last to first: once it is
/// free, this task no longer keeps the socket open. Stopping relies on that.
async fn answer(
    _slot: Slot,
    socket: Arc<UdpSocket>,
    edge: Arc<Edge>,
    request: Vec<u8>,
    peer: SocketAddr,
) {
    if let Some(response) = edge.respond(&request, peer, Transport::Udp).await
        && let Err(error) = socket.send_to(&response, peer).await
    {
        tracing::debug!(client = %peer, %error, "cannot send a response");
    }
}

/// Whether a packet from this address can come from a client at all. The rest
/// are forged, and replying would reach a whole network or nobody.
fn can_be_answered(peer: SocketAddr) -> bool {
    let address = peer.ip().to_canonical();
    let broadcast = matches!(address, IpAddr::V4(address) if address.is_broadcast());
    peer.port() != 0 && !address.is_unspecified() && !address.is_multicast() && !broadcast
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forged_sources_are_not_answered() {
        for peer in [
            "192.168.1.1:0",
            "0.0.0.0:5000",
            "255.255.255.255:5000",
            "224.0.0.251:5353",
            "[::]:5000",
            "[ff02::fb]:5353",
            "[::ffff:255.255.255.255]:5000",
        ] {
            assert!(!can_be_answered(peer.parse().unwrap()), "{peer}");
        }
        for peer in ["192.168.1.1:5000", "[::1]:5000", "[::ffff:10.0.0.1]:53"] {
            assert!(can_be_answered(peer.parse().unwrap()), "{peer}");
        }
    }
}
