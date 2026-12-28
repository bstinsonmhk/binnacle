//! How Hickory's recursor connects to name servers.
//!
//! `Recursor` takes root servers as bare IP addresses and always uses the
//! standard port, so the port has to be replaced where connections are made.
//!
//! Also, Hickory leaves its UDP sockets unconnected, so it never hears that a port
//! is closed or an address unreachable, and waits for the timeout. [`Runtime`]
//! connects them.

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use hickory_resolver::{
    ConnectionProvider, PoolContext,
    config::ConnectionConfig,
    net::{
        NetError,
        runtime::{DnsUdpSocket, RuntimeProvider, TokioHandle, TokioRuntimeProvider, TokioTime},
    },
};
use tokio::{
    io::{Interest, ReadBuf},
    net::UdpSocket,
};

/// Opens connections through Tokio, on a fixed port if one is set.
#[derive(Clone, Default)]
pub struct UpstreamPort {
    runtime: Runtime,
    port: Option<u16>,
}

impl UpstreamPort {
    /// Uses `port` for every connection, or the standard port if `None`.
    pub fn new(port: Option<u16>) -> Self {
        Self {
            runtime: Runtime {
                tokio: TokioRuntimeProvider::default(),
                port,
            },
            port,
        }
    }
}

impl ConnectionProvider for UpstreamPort {
    type Conn = <Runtime as ConnectionProvider>::Conn;
    type FutureConn = <Runtime as ConnectionProvider>::FutureConn;
    type RuntimeProvider = Runtime;

    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        context: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        let mut config = config.clone();
        if let Some(port) = self.port {
            config.port = port;
        }
        self.runtime.new_connection(ip, &config, context)
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        &self.runtime
    }
}

/// Hickory's Tokio runtime, except that UDP sockets are connected and that TCP goes
/// to the fixed port, if there is one.
#[derive(Clone, Default)]
pub struct Runtime {
    tokio: TokioRuntimeProvider,
    port: Option<u16>,
}

type Connecting<T> = Pin<Box<dyn Send + Future<Output = io::Result<T>>>>;

impl RuntimeProvider for Runtime {
    type Handle = TokioHandle;
    type Timer = TokioTime;
    type Udp = ConnectedUdp;
    type Tcp = <TokioRuntimeProvider as RuntimeProvider>::Tcp;

    fn create_handle(&self) -> Self::Handle {
        self.tokio.create_handle()
    }

    fn connect_tcp(
        &self,
        mut server: SocketAddr,
        local: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> Connecting<Self::Tcp> {
        server.set_port(self.port.unwrap_or(server.port()));
        self.tokio.connect_tcp(server, local, timeout)
    }

    fn bind_udp(&self, local: SocketAddr, server: SocketAddr) -> Connecting<Self::Udp> {
        Box::pin(async move {
            let socket = UdpSocket::bind(local).await?;
            socket.connect(server).await?;
            Ok(ConnectedUdp { socket, server })
        })
    }
}

/// A UDP socket that talks to one server only.
#[derive(Debug)]
pub struct ConnectedUdp {
    socket: UdpSocket,
    server: SocketAddr,
}

impl DnsUdpSocket for ConnectedUdp {
    type Time = TokioTime;

    fn poll_recv_from(
        &self,
        context: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut buffer = ReadBuf::new(buffer);
        ready!(self.socket.poll_recv(context, &mut buffer))?;
        Poll::Ready(Ok((buffer.filled().len(), self.server)))
    }

    /// Hickory calls only this, not `poll_recv_from`.
    ///
    /// Tokio's own `recv` waits for data only. Linux reports a refused connection
    /// as an error without data, which would go unnoticed.
    fn recv_from<'a, 'b, 'c>(
        &'a self,
        buffer: &'b mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'c>>
    where
        'a: 'c,
        'b: 'c,
        Self: 'c,
    {
        Box::pin(async move {
            let receive = || match self.socket.try_recv(buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    Err(self.socket.take_error()?.unwrap_or(error))
                }
                received => received,
            };
            let interest = Interest::READABLE | Interest::ERROR;
            let length = self.socket.async_io(interest, receive).await?;
            Ok((length, self.server))
        })
    }

    /// Hickory passes the same address as to `bind_udp`. Naming the target of a
    /// connected socket is an error on some systems.
    fn poll_send_to(
        &self,
        context: &mut Context<'_>,
        buffer: &[u8],
        _target: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.socket.poll_send(context, buffer)
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::Instant};

    use hickory_proto::{
        op::{Message, Query},
        rr::{Name, RData, Record, RecordType, rdata},
    };
    use hickory_resolver::recursor::{Recursor, RecursorError, RecursorOptions};
    use tokio::net::UdpSocket;

    use super::*;

    const ROOT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
    const ZONE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
    const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    fn name(name: &str) -> Name {
        name.parse().unwrap()
    }

    /// Answers every query on `socket` with whatever `respond` adds to it.
    fn serve(socket: UdpSocket, respond: impl Fn(&Query, &mut Message) + Send + 'static) {
        tokio::spawn(async move {
            let mut buffer = [0; 1500];
            loop {
                let (length, client) = socket.recv_from(&mut buffer).await.unwrap();
                let mut message = Message::from_vec(&buffer[..length])
                    .unwrap()
                    .into_response();
                let query = message.queries[0].clone();
                respond(&query, &mut message);
                socket
                    .send_to(&message.to_vec().unwrap(), client)
                    .await
                    .unwrap();
            }
        });
    }

    /// Resolves www.test. from a fake root and a fake test. zone, which share a
    /// port and differ by loopback address.
    async fn resolve(options: RecursorOptions) -> Result<Message, RecursorError> {
        let root = UdpSocket::bind((ROOT, 0)).await.unwrap();
        let port = root.local_addr().unwrap().port();
        let zone = UdpSocket::bind((ZONE, port)).await.unwrap();
        serve(root, |_, message| {
            let ns = RData::NS(rdata::NS(name("ns.test.")));
            message.add_authority(Record::from_rdata(name("test."), 60, ns));
            let glue = RData::A(ZONE.into());
            message.add_additional(Record::from_rdata(name("ns.test."), 60, glue));
        });
        serve(zone, |query, message| {
            message.metadata.authoritative = true;
            if query.query_type() == RecordType::A {
                let address = RData::A(ANSWER.into());
                message.add_answer(Record::from_rdata(query.name().clone(), 60, address));
            }
        });
        Recursor::with_options(&[ROOT.into()], options, UpstreamPort::new(Some(port)))
            .unwrap()
            .resolve(
                Query::query(name("www.test."), RecordType::A),
                Instant::now(),
                false,
            )
            .await
    }

    #[tokio::test]
    async fn a_closed_port_is_reported_at_once() {
        let closed = UdpSocket::bind((ROOT, 0)).await.unwrap();
        let server = closed.local_addr().unwrap();
        drop(closed);
        let any = SocketAddr::from(([0, 0, 0, 0], 0));
        let socket = Runtime::default().bind_udp(any, server).await.unwrap();
        socket.send_to(b"hello", server).await.unwrap();
        let mut buffer = [0; 16];
        let received = socket.recv_from(&mut buffer);
        let received = tokio::time::timeout(Duration::from_millis(500), received).await;
        let error = received.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn recursion_works_on_another_port_when_loopback_is_allowed() {
        let options = RecursorOptions {
            allow_server: vec!["127.0.0.0/8".parse().unwrap()],
            ..RecursorOptions::default()
        };
        let message = resolve(options).await.unwrap();
        assert_eq!(message.answers[0].data, RData::A(ANSWER.into()));
    }

    #[tokio::test]
    async fn loopback_name_servers_are_refused_by_default() {
        let error = resolve(RecursorOptions::default()).await.unwrap_err();
        assert!(error.to_string().contains("test."), "{error}");
    }
}
