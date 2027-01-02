//! The listeners, and the edge between wire messages and the pipeline.
//!
//! `hickory-proto` reads and writes messages. The sockets are ours rather than
//! `hickory-server`'s, because that offers no way to limit concurrent queries
//! and connections, to count what it rejects, or to finish queries at shutdown.
//!
//! - [`Edge`] turns a request into a response, and holds every protocol rule.
//! - `udp` and `tcp` move bytes to and from it, within the [`limits`].
//! - `doh` does the same for DNS over HTTPS, behind a proxy.
//! - [`tls`] has the certificate and the settings for DNS over TLS.
//! - [`http`] serves metrics and health.

mod access;
mod doh;
mod edge;
pub mod http;
pub mod limits;
mod retry;
mod tcp;
pub mod tls;
mod udp;

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use socket2::SockRef;
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use self::limits::{
    ClientSlots, DOH_CLOSE_TIMEOUT, DOH_CONNECTIONS, DOH_QUERIES, DOH_QUERIES_PER_CLIENT,
    TCP_CONNECTIONS, TCP_CONNECTIONS_PER_CLIENT, TLS_CONNECTIONS, TLS_CONNECTIONS_PER_CLIENT,
    UDP_QUERIES, UDP_QUERIES_PER_CLIENT,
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
            let tcp = TcpListener::bind(address).await.map_err(explain_bind)?;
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
                Err(error) => return Err(explain_bind(error)),
            }
        }
    }

    /// The address actually bound.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

/// Adds what to do about it to the usual reasons why an address cannot be bound.
/// The kind of the error stays the same.
pub fn explain_bind(error: io::Error) -> io::Error {
    let advice = match error.kind() {
        io::ErrorKind::PermissionDenied => {
            "ports below 1024 are reserved; choose a higher one, or grant the CAP_NET_BIND_SERVICE \
             capability"
        }
        io::ErrorKind::AddrInUse => {
            "another program has this port; on many systems that is systemd-resolved, or it is a \
             second copy of this server. `ss -lntup` lists programs and ports"
        }
        io::ErrorKind::AddrNotAvailable => "no network interface has this address",
        _ => return error,
    };
    io::Error::new(error.kind(), format!("{error}; {advice}"))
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
    /// Those for DNS over HTTPS. Apart, because they end only with their last
    /// connection, and one may have nothing to say and stay open.
    doh_listeners: JoinSet<io::Result<()>>,
    edge: Arc<Edge>,
    stop: watch::Sender<bool>,
    udp_queries: Arc<ClientSlots>,
    tcp_connections: Arc<ClientSlots>,
    tls_connections: Arc<ClientSlots>,
    doh_queries: Arc<ClientSlots>,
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
                None,
                Arc::clone(&edge),
                Arc::clone(&tcp_connections),
                stopping.clone(),
            ));
        }
        Self {
            listeners,
            doh_listeners: JoinSet::new(),
            edge,
            stop,
            udp_queries,
            tcp_connections,
            tls_connections: ClientSlots::new(TLS_CONNECTIONS, TLS_CONNECTIONS_PER_CLIENT),
            doh_queries: ClientSlots::new(DOH_QUERIES, DOH_QUERIES_PER_CLIENT),
        }
    }

    /// Answers on these as well, inside TLS. See [`tls::acceptor`].
    pub fn serve_tls(&mut self, listeners: Vec<TcpListener>, tls: &TlsAcceptor) {
        for listener in listeners {
            self.listeners.spawn(tcp::serve(
                listener,
                Some(tls.clone()),
                Arc::clone(&self.edge),
                Arc::clone(&self.tls_connections),
                StopSignal(self.stop.subscribe()),
            ));
        }
    }

    /// Answers DNS over HTTPS on these as well, in plain HTTP and only for `proxies`.
    /// Whoever is on that list can speak in the name of any client.
    pub fn serve_https(&mut self, listeners: Vec<TcpListener>, proxies: AccessList) {
        let service = doh::Service {
            edge: Arc::clone(&self.edge),
            proxies: Arc::new(proxies),
            connections: ClientSlots::new(DOH_CONNECTIONS, DOH_CONNECTIONS),
            queries: Arc::clone(&self.doh_queries),
            stop: StopSignal(self.stop.subscribe()),
        };
        for listener in listeners {
            self.doh_listeners
                .spawn(doh::serve(listener, service.clone()));
        }
    }

    /// Waits until a listener fails, and says why. One is enough: a server that
    /// answers on UDP but not on TCP should be restarted, not left like that.
    pub async fn failed(&mut self) -> String {
        let ended = tokio::select! {
            ended = self.listeners.join_next() => ended,
            Some(ended) = self.doh_listeners.join_next() => Some(ended),
        };
        match ended {
            Some(Ok(Err(error))) => error.to_string(),
            Some(Err(error)) => error.to_string(),
            Some(Ok(Ok(()))) | None => "no error reported".to_owned(),
        }
    }

    /// Stops accepting queries and finishes those in progress. Returns whether
    /// all were finished within the time given. If so, every socket is closed and
    /// the addresses can be bound again.
    pub async fn stop(mut self, within: Duration) -> bool {
        self.stop.send_replace(true);
        let finished = async {
            while self.listeners.join_next().await.is_some() {}
            self.udp_queries.all_free().await;
            self.tcp_connections.all_free().await;
            self.tls_connections.all_free().await;
            self.doh_queries.all_free().await;
        };
        let finished = timeout(within, finished).await.is_ok();
        // The last answers may still be on their way out.
        let closed = async { while self.doh_listeners.join_next().await.is_some() {} };
        if timeout(DOH_CLOSE_TIMEOUT, closed).await.is_err() {
            tracing::debug!("dropped open connections for DNS over HTTPS");
        }
        finished
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn any_port_is_the_same_on_both_transports_and_a_taken_one_is_an_error() {
        let first = DnsSockets::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let address = first.address();
        assert_ne!(address.port(), 0);
        assert_eq!(first.tcp.local_addr().unwrap(), address);
        for udp in &first.udp {
            assert_eq!(udp.local_addr().unwrap(), address);
        }

        // Both ways: the port is taken for TCP, then for UDP only.
        let error = DnsSockets::bind(address).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        let DnsSockets { udp, tcp, .. } = first;
        drop(tcp);
        let error = DnsSockets::bind(address).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        drop(udp);
        DnsSockets::bind(address).await.unwrap();
    }

    #[test]
    fn bind_errors_say_what_to_do() {
        for (code, cause, advice) in [
            (13, "Permission denied", "CAP_NET_BIND_SERVICE"),
            (98, "Address already in use", "ss -lntup"),
            (
                99,
                "Cannot assign requested address",
                "no network interface",
            ),
        ] {
            let error = io::Error::from_raw_os_error(code);
            let kind = error.kind();
            let explained = explain_bind(error);
            assert_eq!(explained.kind(), kind);
            let text = explained.to_string();
            assert!(text.contains(cause) && text.contains(advice), "{text}");
        }
        let other = explain_bind(io::Error::from_raw_os_error(24));
        assert_eq!(other.raw_os_error(), Some(24));
    }
}
