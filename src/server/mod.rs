//! The listeners, and the edge between wire messages and the pipeline.
//!
//! `hickory-proto` reads and writes messages. The sockets are ours rather than
//! `hickory-server`'s, because that offers no way to limit concurrent queries
//! and connections, to count what it rejects, or to finish queries at shutdown.
//!
//! - [`Edge`] turns a request into a response, and holds every protocol rule.
//! - `udp` and `tcp` move bytes to and from it, within the [`limits`].
//! - [`http`] serves metrics and health.

mod access;
mod edge;
pub mod http;
pub mod limits;
mod retry;
mod tcp;
mod udp;

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use socket2::SockRef;
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::watch,
    task::JoinSet,
    time::timeout,
};

use self::limits::{
    ClientSlots, TCP_CONNECTIONS, TCP_CONNECTIONS_PER_CLIENT, UDP_QUERIES, UDP_QUERIES_PER_CLIENT,
};
pub use self::{
    access::{AccessList, DEFAULT_ALLOWED},
    edge::Edge,
};

/// The receive buffer to ask for on each UDP socket, to ride out bursts. Linux
/// grants at most `net.core.rmem_max`, often 208 KiB.
const UDP_RECEIVE_BUFFER: usize = 1024 * 1024;

/// How many times to look for a port that is free on both UDP and TCP when the
/// configuration asks for any port.
const PORT_ATTEMPTS: usize = 16;

/// One listen address, bound on both transports.
#[derive(Debug)]
pub struct DnsSockets {
    /// One socket for now. More of them, sharing the port through
    /// `SO_REUSEPORT`, would spread receiving over several cores. That option
    /// also lets a second process take the port without an error, so it is not
    /// worth it until receiving is the bottleneck.
    udp: Vec<UdpSocket>,
    tcp: TcpListener,
    address: SocketAddr,
}

impl DnsSockets {
    /// Binds UDP and TCP to the same address and port.
    ///
    /// Port 0 picks one port that is free on both, because clients retry a
    /// truncated UDP answer over TCP on the same port.
    pub async fn bind(address: SocketAddr) -> io::Result<Self> {
        let attempts = if address.port() == 0 {
            PORT_ATTEMPTS
        } else {
            1
        };
        let mut attempt = 1;
        loop {
            let tcp = TcpListener::bind(address).await?;
            let bound = tcp.local_addr()?;
            match UdpSocket::bind(bound).await {
                Ok(udp) => {
                    enlarge_receive_buffer(&udp);
                    return Ok(Self {
                        udp: vec![udp],
                        tcp,
                        address: bound,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse && attempt < attempts => {
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// The address actually bound.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

fn enlarge_receive_buffer(socket: &UdpSocket) {
    let socket = SockRef::from(socket);
    let result = socket
        .set_recv_buffer_size(UDP_RECEIVE_BUFFER)
        .and_then(|()| socket.recv_buffer_size());
    match result {
        // Linux reports twice the usable size.
        Ok(granted) => tracing::info!(
            requested = UDP_RECEIVE_BUFFER,
            granted = granted / 2,
            "UDP receive buffer in bytes"
        ),
        Err(error) => tracing::warn!(%error, "cannot enlarge the UDP receive buffer"),
    }
}

/// Tells tasks that the server is stopping.
#[derive(Clone, Debug)]
pub struct StopSignal(watch::Receiver<bool>);

impl StopSignal {
    /// Resolves once the server is stopping, however often it is asked.
    async fn stopped(&mut self) {
        // An error means the sender is gone, which is also a reason to stop.
        let _ = self.0.wait_for(|stopping| *stopping).await;
    }
}

/// The running DNS listeners.
pub struct DnsServer {
    listeners: JoinSet<io::Result<()>>,
    stop: watch::Sender<bool>,
    udp_queries: Arc<ClientSlots>,
    tcp_connections: Arc<ClientSlots>,
}

impl DnsServer {
    /// Starts answering on the given sockets. The limits apply to all of them
    /// together.
    pub fn start(sockets: Vec<DnsSockets>, edge: Edge) -> Self {
        let edge = Arc::new(edge);
        let udp_queries = ClientSlots::new(UDP_QUERIES, UDP_QUERIES_PER_CLIENT);
        let tcp_connections = ClientSlots::new(TCP_CONNECTIONS, TCP_CONNECTIONS_PER_CLIENT);
        let (stop, stopping) = watch::channel(false);
        let stopping = StopSignal(stopping);
        let mut listeners = JoinSet::new();
        for DnsSockets { udp, tcp, .. } in sockets {
            for socket in udp {
                listeners.spawn(udp::serve(
                    Arc::new(socket),
                    Arc::clone(&edge),
                    Arc::clone(&udp_queries),
                    stopping.clone(),
                ));
            }
            listeners.spawn(tcp::serve(
                tcp,
                Arc::clone(&edge),
                Arc::clone(&tcp_connections),
                stopping.clone(),
            ));
        }
        Self {
            listeners,
            stop,
            udp_queries,
            tcp_connections,
        }
    }

    /// Waits until a listener fails, and says why. One is enough: a server that
    /// answers on UDP but not on TCP should be restarted, not left like that.
    pub async fn failed(&mut self) -> String {
        match self.listeners.join_next().await {
            Some(Ok(Err(error))) => error.to_string(),
            Some(Err(error)) => error.to_string(),
            Some(Ok(Ok(()))) | None => "no error reported".to_owned(),
        }
    }

    /// Stops accepting queries and finishes those in progress. Returns whether
    /// all were finished within the time given.
    pub async fn stop(mut self, within: Duration) -> bool {
        self.stop.send_replace(true);
        let finished = async {
            while self.listeners.join_next().await.is_some() {}
            self.udp_queries.all_free().await;
            self.tcp_connections.all_free().await;
        };
        timeout(within, finished).await.is_ok()
    }
}
