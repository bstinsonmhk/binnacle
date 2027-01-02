//! Builds the parts, connects them, and runs until told to stop.

use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

use rustls::sign::SingleCertAndKey;
use tokio::{net::TcpListener, runtime::Handle, sync::oneshot, task::JoinSet, time::timeout};
use tokio_rustls::TlsAcceptor;

use crate::{
    block::Fetcher,
    cache::CachingResolver,
    config::{Config, DotConfig},
    metrics::Metrics,
    pipeline::Pipeline,
    querylog,
    reload::Initial,
    resolve,
    server::{
        AccessList, DnsServer, DnsSockets, Edge, explain_bind,
        http::{self, LimitedListener, Readiness},
        tls::{self, CertificateError},
    },
};

/// The log message that announces each bound socket. The fields `service` and
/// `address` follow it. Tests find the chosen ports by it.
pub const LISTENING: &str = "listening";

/// How long queries in progress may take to finish at shutdown. Nearly the time
/// that a client waits, and far below the 30 seconds after which Kubernetes kills
/// a pod.
const DNS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(4);

/// How long the query log may take to write what it still holds after that.
const LOG_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// How long HTTP requests may take to finish after that.
const HTTP_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

/// Why the server could not start or did not keep running.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// A listen address could not be bound.
    #[error("cannot listen on {address} for {service}: {source}")]
    Bind {
        /// What the address was for.
        service: &'static str,
        /// The configured address.
        address: SocketAddr,
        /// The operating system's reason.
        source: std::io::Error,
    },
    /// The resolver rejected its configuration.
    #[error(transparent)]
    Resolver(#[from] resolve::BuildError),
    /// The configuration could not be loaded because of a mistake in this program.
    #[error("internal error while loading the configuration: {0}")]
    Loading(String),
    /// The blocklists cannot be downloaded.
    #[error("cannot start blocking: {0}")]
    Blocking(String),
    /// The DNS listeners ended without being asked to.
    #[error("DNS listeners stopped unexpectedly: {0}")]
    DnsStopped(String),
    /// The HTTP listener ended without being asked to.
    #[error("HTTP listener stopped unexpectedly: {0}")]
    HttpStopped(String),
}

/// Runs the server until `shutdown` resolves.
///
/// Resolutions run on the runtime of `resolutions`, which should not be this one:
/// see [`CachingResolver::with_runtime`]. The caller owns both, because a runtime
/// must not be dropped inside async code.
pub async fn run(
    config: Config,
    resolutions: Handle,
    shutdown: impl Future<Output = ()>,
) -> Result<(), AppError> {
    warn_about(&config);
    // Before the listeners, so that nothing gets past a list that was saved.
    let for_loading = config.clone();
    let initial = tokio::task::spawn_blocking(move || Initial::load(for_loading))
        .await
        .map_err(|error| AppError::Loading(error.to_string()))?;
    let answers = CachingResolver::with_runtime(
        resolve::build(&config.recursion)?,
        resolutions,
        initial.effective.cache,
    );
    let fetcher = Fetcher::new(config.blocking.fetch.clone(), answers.clone())
        .map_err(|error| AppError::Blocking(error.to_string()))?;
    let mut metrics = Metrics::new(answers.clone()).with_blocklists(initial.blocklists());
    let seed_metrics = initial.register(&mut metrics);
    let pipeline = Arc::new(Pipeline::with_stages(answers, initial.stages()));

    // Bind everything before serving anything, so that a taken port is a clean
    // startup failure.
    let listeners = Listeners::bind(&config, &mut metrics).await?;

    let logs = querylog::start(
        config.instance.as_deref(),
        config.state_dir.as_deref(),
        &config.query_log,
        metrics.registry_mut(),
    );
    let metrics = Arc::new(metrics);
    let edge = Edge::new(
        AccessList::new(config.allow_clients),
        Arc::clone(&pipeline),
        metrics.clone(),
    )
    .with_query_sink(logs.sink());
    let (mut dns, http) = listeners.serve_dns(edge);
    // Stops when this function returns.
    let _updating = initial.start(pipeline, Arc::clone(&metrics), seed_metrics, fetcher);
    let readiness = Arc::new(Readiness::default());
    let (stop_http, http_stopping) = oneshot::channel::<()>();
    // A set of one, because it aborts its task when this function returns.
    let mut http_task = JoinSet::new();
    http_task.spawn(
        axum::serve(
            LimitedListener::new(http),
            http::router(metrics, readiness.clone()),
        )
        .with_graceful_shutdown(async {
            // An error means the sender is gone, which is also a reason to stop.
            let _ = http_stopping.await;
        })
        .into_future(),
    );

    tokio::select! {
        () = shutdown => {}
        reason = dns.failed() => {
            logs.stop(LOG_SHUTDOWN_TIMEOUT).await;
            return Err(AppError::DnsStopped(reason));
        }
        Some(result) = http_task.join_next() => {
            let reason = match result {
                Ok(Ok(())) => "no error reported".to_owned(),
                Ok(Err(error)) => error.to_string(),
                Err(error) => error.to_string(),
            };
            logs.stop(LOG_SHUTDOWN_TIMEOUT).await;
            return Err(AppError::HttpStopped(reason));
        }
    }

    // HTTP goes last, to report that this instance is not ready meanwhile.
    tracing::info!("shutting down");
    readiness.stop();
    if !dns.stop(DNS_SHUTDOWN_TIMEOUT).await {
        tracing::warn!("some queries took too long to finish and were dropped");
    }
    logs.stop(LOG_SHUTDOWN_TIMEOUT).await;
    let _ = stop_http.send(());
    if timeout(HTTP_SHUTDOWN_TIMEOUT, http_task.join_next())
        .await
        .is_err()
    {
        tracing::debug!("dropped open HTTP connections");
    }
    Ok(())
}

/// Mentions settings that are dangerous in the wrong place.
fn warn_about(config: &Config) {
    if config.recursion.is_overridden() {
        tracing::warn!(
            overrides = ?config.recursion,
            "recursion overrides are active; they are meant for testing"
        );
    }
    let proxies = config.doh.iter().flat_map(|doh| &doh.trusted_proxies);
    for network in proxies.filter(|net| net.prefix_len() == 0) {
        tracing::warn!(
            %network,
            "everybody is a trusted proxy for DNS over HTTPS, so everybody can claim to be any \
             client"
        );
    }
    for network in config
        .allow_clients
        .iter()
        .filter(|net| net.prefix_len() == 0)
    {
        tracing::warn!(
            %network,
            "everybody may use this server; if it can be reached from the internet, it will be \
             abused to attack others"
        );
    }
}

/// A listener and the address that it got.
type Bound = (TcpListener, SocketAddr);

/// Every socket, bound and not served yet.
struct Listeners {
    dns: Vec<DnsSockets>,
    dot: Vec<Bound>,
    /// What makes the connections to `dot` TLS. There if and only if that is on.
    tls: Option<TlsAcceptor>,
    doh: Vec<Bound>,
    proxies: AccessList,
    http: TcpListener,
}

impl Listeners {
    /// Binds everything, and says in the log where.
    async fn bind(config: &Config, metrics: &mut Metrics) -> Result<Self, AppError> {
        // Without a usable certificate, the port stays closed, so that clients notice at
        // once, and the rest goes on: a mistake in a certificate should not take the
        // names from everybody.
        let dot = config.dot.as_ref();
        let dot = dot.and_then(|dot| Some((dot, usable_tls(dot, metrics)?)));
        let (dot, tls) = dot.unzip();
        let mut dns = Vec::new();
        for &address in &config.dns_listen {
            let bound = DnsSockets::bind(address).await;
            dns.push(bound.map_err(bind_error("dns", address))?);
        }
        let dot = dot.map(|dot| &*dot.listen);
        let dot = bind_all("dns over tls", dot.unwrap_or_default()).await?;
        let doh = config.doh.as_ref().map(|doh| &*doh.listen);
        let doh = bind_all("dns over https", doh.unwrap_or_default()).await?;
        let http = bind_tcp(config.http_listen).await;
        let (http, http_address) = http.map_err(bind_error("http", config.http_listen))?;

        for socket in &dns {
            tracing::info!(service = "dns", address = %socket.address(), "{LISTENING}");
        }
        for (_, address) in &dot {
            tracing::info!(service = "dot", %address, "{LISTENING}");
        }
        for (_, address) in &doh {
            tracing::info!(service = "doh", %address, "{LISTENING}");
        }
        tracing::info!(service = "http", address = %http_address, "{LISTENING}");
        let proxies = config.doh.as_ref().map(|doh| doh.trusted_proxies.clone());
        Ok(Self {
            dns,
            dot,
            tls,
            doh,
            // An empty list lets nobody in.
            proxies: AccessList::new(proxies.unwrap_or_default()),
            http,
        })
    }

    /// Starts answering on all but the HTTP listener, which comes back.
    fn serve_dns(self, edge: Edge) -> (DnsServer, TcpListener) {
        let only_listeners = |bound: Vec<Bound>| bound.into_iter().map(|(it, _)| it).collect();
        let mut server = DnsServer::start(self.dns, edge);
        if let Some(tls) = self.tls {
            server.serve_tls(only_listeners(self.dot), &tls);
        }
        server.serve_https(only_listeners(self.doh), self.proxies);
        (server, self.http)
    }
}

/// Gets the TLS side of DNS over TLS ready, or says loudly that it is off.
fn usable_tls(config: &DotConfig, metrics: &mut Metrics) -> Option<TlsAcceptor> {
    let up = metrics.dot_up();
    match load_tls(config) {
        Ok(acceptor) => {
            up.set(1);
            Some(acceptor)
        }
        Err(error) => {
            tracing::error!(
                %error,
                "DNS over TLS is OFF, because its certificate cannot be used; correct it and \
                 restart. Plain DNS goes on, and clients may use that instead without saying so"
            );
            None
        }
    }
}

fn load_tls(config: &DotConfig) -> Result<TlsAcceptor, CertificateError> {
    let certificate = tls::read_certificate(&config.certificate, &config.key)?;
    let certificates = Arc::new(SingleCertAndKey::from(certificate));
    tls::acceptor(certificates).map_err(CertificateError::Settings)
}

fn bind_error(
    service: &'static str,
    address: SocketAddr,
) -> impl FnOnce(std::io::Error) -> AppError {
    move |source| AppError::Bind {
        service,
        address,
        source,
    }
}

async fn bind_all(service: &'static str, addresses: &[SocketAddr]) -> Result<Vec<Bound>, AppError> {
    let mut listeners = Vec::new();
    for &address in addresses {
        let bound = bind_tcp(address).await;
        listeners.push(bound.map_err(bind_error(service, address))?);
    }
    Ok(listeners)
}

async fn bind_tcp(address: SocketAddr) -> std::io::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(address).await.map_err(explain_bind)?;
    let bound = listener.local_addr()?;
    Ok((listener, bound))
}
