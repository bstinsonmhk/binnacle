//! Lets Hickory's recursor query name servers on a port other than 53.
//!
//! `Recursor` takes root servers as bare IP addresses and always uses the
//! standard port, so the port has to be replaced where connections are made.

use std::net::IpAddr;

use hickory_resolver::{
    ConnectionProvider, PoolContext,
    config::ConnectionConfig,
    net::{NetError, runtime::TokioRuntimeProvider},
};

/// Opens connections through Tokio, on a fixed port if one is set.
#[derive(Clone, Default)]
pub struct UpstreamPort {
    tokio: TokioRuntimeProvider,
    port: Option<u16>,
}

impl UpstreamPort {
    /// Uses `port` for every connection, or the standard port if `None`.
    pub fn new(port: Option<u16>) -> Self {
        Self {
            tokio: TokioRuntimeProvider::default(),
            port,
        }
    }
}

impl ConnectionProvider for UpstreamPort {
    type Conn = <TokioRuntimeProvider as ConnectionProvider>::Conn;
    type FutureConn = <TokioRuntimeProvider as ConnectionProvider>::FutureConn;
    type RuntimeProvider = TokioRuntimeProvider;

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
        self.tokio.new_connection(ip, &config, context)
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        &self.tokio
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
