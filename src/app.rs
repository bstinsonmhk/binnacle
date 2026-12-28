//! Builds the parts, connects them, and runs until told to stop.

use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{net::TcpListener, sync::oneshot, time::timeout};

use crate::{
    cache::CachingResolver,
    config::Config,
    metrics::{self, Metrics},
    pipeline::Pipeline,
    resolve,
    server::{DnsHandler, DnsServer, DnsSockets},
};

/// The log message that announces each bound socket. The fields `service` and
/// `address` follow it. Tests find the chosen ports by it.
pub const LISTENING: &str = "listening";

/// How long shutdown may take before remaining connections are dropped.
/// Kubernetes kills a pod after 30 seconds.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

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
    /// The DNS listeners ended without being asked to.
    #[error("DNS listeners stopped unexpectedly: {0}")]
    DnsStopped(String),
    /// The HTTP listener ended without being asked to.
    #[error("HTTP listener stopped unexpectedly: {0}")]
    HttpStopped(String),
}

/// Runs the server until `shutdown` resolves.
pub async fn run(config: Config, shutdown: impl Future<Output = ()>) -> Result<(), AppError> {
    if config.recursion.is_overridden() {
        tracing::warn!(
            overrides = ?config.recursion,
            "recursion overrides are active; they are meant for testing"
        );
    }
    let answers = CachingResolver::new(resolve::build(&config.recursion)?);
    let metrics = Arc::new(Metrics::new(answers.clone()));
    let pipeline = Arc::new(Pipeline::new(answers));

    // Bind everything before serving anything, so that a taken port is a clean
    // startup failure.
    let mut sockets = Vec::new();
    for address in config.dns_listen {
        let bound = DnsSockets::bind(address)
            .await
            .map_err(|source| AppError::Bind {
                service: "dns",
                address,
                source,
            })?;
        sockets.push(bound);
    }
    let (http, http_address) =
        bind_http(config.http_listen)
            .await
            .map_err(|source| AppError::Bind {
                service: "http",
                address: config.http_listen,
                source,
            })?;
    for socket in &sockets {
        tracing::info!(service = "dns", address = %socket.address(), "{LISTENING}");
    }
    tracing::info!(service = "http", address = %http_address, "{LISTENING}");

    let mut dns = DnsServer::start(sockets, DnsHandler::new(pipeline, metrics.clone()));
    let (stop_http, http_stopping) = oneshot::channel::<()>();
    let mut http = tokio::spawn(
        axum::serve(http, metrics::router(metrics))
            .with_graceful_shutdown(async {
                // An error means the sender is gone, which is also a reason to stop.
                let _ = http_stopping.await;
            })
            .into_future(),
    );

    tokio::select! {
        () = shutdown => {}
        result = dns.wait() => return Err(AppError::DnsStopped(describe(result))),
        result = &mut http => return Err(AppError::HttpStopped(describe(result))),
    }

    tracing::info!("shutting down");
    let _ = stop_http.send(());
    let stopped = timeout(SHUTDOWN_TIMEOUT, async {
        if let Err(error) = dns.stop().await {
            tracing::warn!(%error, "DNS listeners did not stop cleanly");
        }
        let _ = http.await;
    })
    .await;
    if stopped.is_err() {
        tracing::warn!("shutdown timed out; dropping remaining connections");
    }
    Ok(())
}

async fn bind_http(address: SocketAddr) -> std::io::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(address).await?;
    let bound = listener.local_addr()?;
    Ok((listener, bound))
}

fn describe<T: std::fmt::Debug, E: std::fmt::Display>(result: Result<T, E>) -> String {
    match result {
        Ok(_) => "no error reported".to_owned(),
        Err(error) => error.to_string(),
    }
}
