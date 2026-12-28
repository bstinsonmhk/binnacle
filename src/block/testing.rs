//! Help for the tests of this module.

use std::{
    collections::HashMap,
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
    time::Duration,
};

use async_trait::async_trait;
use hickory_proto::{
    op::ResponseCode,
    rr::{Name, RData, Record, RecordType},
};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    task::JoinSet,
};

use crate::{
    cache::CachingResolver,
    dns::{DnssecStatus, Question, Reply},
    resolve::{ResolveError, ResolveStats, Resolver},
};

/// A directory of its own for one test, deleted at the end.
pub struct Directory(PathBuf);

impl Directory {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "binnacle-block-{}-{}",
            process::id(),
            NEXT.fetch_add(1, Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Knows the addresses of a few names.
#[derive(Default)]
pub struct Names(HashMap<String, (DnssecStatus, Vec<IpAddr>)>);

impl Names {
    pub fn with(mut self, name: &str, status: DnssecStatus, addresses: &[&str]) -> Self {
        let addresses = addresses.iter().map(|text| text.parse().unwrap());
        self.0
            .insert(format!("{name}."), (status, addresses.collect()));
        self
    }

    pub fn resolver(self) -> CachingResolver {
        CachingResolver::new(Arc::new(self))
    }
}

#[async_trait]
impl Resolver for Names {
    async fn resolve(
        &self,
        question: &Question,
        _: &Arc<ResolveStats>,
    ) -> Result<Reply, ResolveError> {
        let Some((status, addresses)) = self.0.get(&question.name.to_string()) else {
            return Ok(Reply::empty(ResponseCode::NXDomain));
        };
        let mut reply = Reply::empty(ResponseCode::NoError);
        reply.dnssec = *status;
        reply.answers = addresses
            .iter()
            .filter(|address| address.is_ipv4() == (question.record_type == RecordType::A))
            .map(|address| {
                Record::from_rdata(Name::from(&question.name), 60, RData::from(*address))
            })
            .collect();
        Ok(reply)
    }
}

/// What the server sends back.
#[derive(Clone, Debug)]
pub struct Scripted {
    pub bytes: Vec<u8>,
    /// Whether to keep the connection open after that and say nothing more.
    pub hang: bool,
}

impl Scripted {
    /// A response with these header lines and this body.
    pub fn new(status: &str, headers: &[&str], body: &[u8]) -> Self {
        let mut bytes = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
        for header in headers {
            bytes += header;
            bytes += "\r\n";
        }
        bytes += "\r\n";
        Self {
            bytes: [bytes.as_bytes(), body].concat(),
            hang: false,
        }
    }

    pub fn list(body: &str) -> Self {
        Self::new("200 OK", &[], body.as_bytes())
    }

    pub fn redirect(to: &str) -> Self {
        Self::new("302 Found", &[&format!("Location: {to}")], b"")
    }
}

/// Answers a request, given as its head in lower case.
type Handler = dyn Fn(&str) -> Scripted + Send + Sync;

/// A web server on loopback, stopped when dropped.
pub struct ListServer {
    pub address: SocketAddr,
    /// The heads of all requests, in lower case.
    pub requests: Arc<Mutex<Vec<String>>>,
    _tasks: JoinSet<()>,
}

impl ListServer {
    pub async fn http(handler: impl Fn(&str) -> Scripted + Send + Sync + 'static) -> Self {
        Self::start(None, Arc::new(handler)).await
    }

    /// Speaks TLS with a certificate for `name`. Returns who to trust, too.
    pub async fn https(
        name: &str,
        handler: impl Fn(&str) -> Scripted + Send + Sync + 'static,
    ) -> (Self, RootCertStore) {
        let made = rcgen::generate_simple_self_signed([name.to_owned()]).unwrap();
        let certificate = made.cert.der().clone();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        let server = Self::start(Some(Arc::new(config)), Arc::new(handler)).await;
        (server, roots)
    }

    async fn start(tls: Option<Arc<ServerConfig>>, handler: Arc<Handler>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (tls, handler, log) = (tls.clone(), Arc::clone(&handler), Arc::clone(&log));
                connections.spawn(async move {
                    match tls {
                        None => answer(stream, &*handler, &log).await,
                        Some(tls) => {
                            let acceptor = tokio_rustls::TlsAcceptor::from(tls);
                            if let Ok(stream) = acceptor.accept(stream).await {
                                answer(stream, &*handler, &log).await;
                            }
                        }
                    }
                });
            }
        });
        Self {
            address,
            requests,
            _tasks: tasks,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }
}

async fn answer(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    handler: &Handler,
    log: &Mutex<Vec<String>>,
) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => return,
        }
    }
    let head = String::from_utf8(head).unwrap().to_lowercase();
    log.lock().unwrap().push(head.clone());
    let Scripted { bytes, hang } = handler(&head);
    // The client may leave early.
    let _ = stream.write_all(&bytes).await;
    let _ = stream.flush().await;
    if hang {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
    let _ = stream.shutdown().await;
}
