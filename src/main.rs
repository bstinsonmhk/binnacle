//! The `binnacle-dns` binary.
#![forbid(unsafe_code)]

use std::{env, io::Write, num::NonZeroUsize, process::ExitCode, thread};

use binnacle_dns::{
    PROJECT_NAME, app,
    config::{self, Config, Invocation},
};
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::{filter::Targets, layer::SubscriberExt, util::SubscriberInitExt};

/// Hickory warns about every upstream hiccup, with the query name in it. By
/// default the log must not say who looks up what.
const DEFAULT_LOG_FILTER: &str =
    "info,hickory_net=error,hickory_proto=error,hickory_resolver=error";

/// The most worker threads to start unless told otherwise. A home needs no more,
/// and a node with 32 cores should not get 32 threads that do nothing.
const MAX_WORKER_THREADS: usize = 4;

fn main() -> ExitCode {
    let invocation = config::load(env::args().skip(1), |name| env::var(name).ok());
    match invocation {
        Ok(Invocation::Run(config)) => serve(config),
        Ok(Invocation::Help) => print(config::USAGE),
        Ok(Invocation::Version) => print(&format!(
            "{PROJECT_NAME} ({} {})\n",
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION")
        )),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn print(text: &str) -> ExitCode {
    match std::io::stdout().write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn serve(config: Config) -> ExitCode {
    if let Err(error) = start_logging() {
        eprintln!("{error}");
        return ExitCode::from(2);
    }
    let threads = config.worker_threads.map_or_else(
        || {
            // Takes a container's CPU limit into account.
            thread::available_parallelism().map_or(1, |cores| cores.get().min(MAX_WORKER_THREADS))
        },
        NonZeroUsize::get,
    );
    let result = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .map_err(|error| format!("cannot start the async runtime: {error}"))
        .and_then(|runtime| runtime.block_on(run(config)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: Config) -> Result<(), String> {
    let handler = |kind| signal(kind).map_err(|error| format!("cannot handle signals: {error}"));
    let mut terminate = handler(SignalKind::terminate())?;
    let mut interrupt = handler(SignalKind::interrupt())?;
    let shutdown = async {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    };
    app::run(config, shutdown)
        .await
        .map_err(|error| error.to_string())
}

/// Logs to stderr. Stdout is reserved for the JSON event stream of milestone 2.
fn start_logging() -> Result<(), String> {
    let filter = env::var("RUST_LOG").unwrap_or_else(|_| DEFAULT_LOG_FILTER.to_owned());
    let filter: Targets = filter
        .parse()
        .map_err(|error| format!("RUST_LOG: cannot use {filter:?}: {error}"))?;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(false),
        )
        .with(filter)
        .init();
    Ok(())
}
