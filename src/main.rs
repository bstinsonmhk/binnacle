//! The `binnacle-dns` binary.
#![forbid(unsafe_code)]

use std::{
    env,
    io::Write,
    num::NonZeroUsize,
    panic::{self, PanicHookInfo},
    path::Path,
    process::ExitCode,
    thread,
};

use binnacle_dns::{
    PROJECT_NAME, app,
    config::{self, Config, Invocation},
    seed::watch,
};
use tokio::{
    runtime::{self, Handle, Runtime},
    signal::unix::{SignalKind, signal},
};
use tracing_subscriber::{
    filter::{LevelFilter, ParseError, Targets},
    layer::SubscriberExt,
    util::SubscriberInitExt,
};

/// What to log if `RUST_LOG` is not set.
const DEFAULT_LOG_FILTER: &str = "info";

/// Crates that write query names to the log, even at the error level: a name
/// server can cause that with a record of the wrong class. The log must not say
/// who looks up what unless somebody asks for it, so a general level such as
/// `RUST_LOG=info` or `debug` does not apply to them.
const CRATES_THAT_LOG_NAMES: [&str; 3] = ["hickory_net", "hickory_proto", "hickory_resolver"];

/// The most worker threads to start unless told otherwise. A home needs no more,
/// and a node with 32 cores should not get 32 threads that do nothing.
const MAX_WORKER_THREADS: usize = 4;

/// Threads that resolve names, on a runtime of their own because checking
/// signatures can keep a thread busy for a long time.
///
/// Two, so that one long computation leaves a thread for the next name, and so
/// that a small node with four cores keeps two for cached answers whatever name
/// servers send. A home does not have enough new names to need more.
const RESOLUTION_THREADS: usize = 2;

/// Stack for each thread of both runtimes. Validation recurses, and a forged
/// reply can drive it past Tokio's 2 MiB in a debug build. The memory is used
/// only when it is touched.
const THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;

fn main() -> ExitCode {
    let invocation = config::load(env::args_os().skip(1), |name| env::var_os(name));
    match invocation {
        Ok(Invocation::Run(config)) => serve(config),
        Ok(Invocation::CheckSeed(path)) => check_seed(&path),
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

/// Reports what is wrong with a seed file, or what a server would make of it.
fn check_seed(path: &Path) -> ExitCode {
    let seed = match watch::parse(&watch::read(path), path) {
        Ok(seed) => seed,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    for warning in seed.warnings() {
        eprintln!("{}: warning: {warning}", path.display());
    }
    let mut rules = seed.rules().join("\n");
    if !rules.is_empty() {
        rules.push('\n');
    }
    print(&format!(
        "{}: good, hash {}: {} zones, {} records, {} allows, {} blocklists\n{rules}",
        path.display(),
        seed.hash(),
        seed.zones().len(),
        seed.records(),
        seed.allow().len(),
        seed.blocklists().len(),
    ))
}

fn print(text: &str) -> ExitCode {
    match std::io::stdout().write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn serve(config: Config) -> ExitCode {
    panic::set_hook(Box::new(|info| {
        // Nothing can be done if that fails, and a panic in here would abort.
        let _ = writeln!(std::io::stderr(), "{}", panic_report(info));
    }));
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
    let result = start_runtimes(threads)
        .map_err(|error| format!("cannot start the async runtime: {error}"))
        .and_then(|(main, resolutions)| {
            let result = main.block_on(run(config, resolutions.handle().clone()));
            // Do not wait for a resolution that is in the middle of computing.
            resolutions.shutdown_background();
            result
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// The runtime for everything but resolutions, and the one for those.
fn start_runtimes(threads: usize) -> std::io::Result<(Runtime, Runtime)> {
    let start = |name, threads| {
        runtime::Builder::new_multi_thread()
            .thread_name(name)
            .worker_threads(threads)
            .thread_stack_size(THREAD_STACK_BYTES)
            .enable_all()
            .build()
    };
    Ok((
        start("serve", threads)?,
        start("resolve", RESOLUTION_THREADS)?,
    ))
}

async fn run(config: Config, resolutions: Handle) -> Result<(), String> {
    let handler = |kind| signal(kind).map_err(|error| format!("cannot handle signals: {error}"));
    let mut terminate = handler(SignalKind::terminate())?;
    let mut interrupt = handler(SignalKind::interrupt())?;
    let shutdown = async {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    };
    app::run(config, resolutions, shutdown)
        .await
        .map_err(|error| error.to_string())
}

/// What to print about a panic: where it was, and the message only if that is fixed
/// text. One that was put together may contain the name that somebody looked up,
/// which the log must not (see [`CRATES_THAT_LOG_NAMES`]).
fn panic_report(info: &PanicHookInfo<'_>) -> String {
    let message = info.payload().downcast_ref::<&'static str>();
    let message = message.unwrap_or(&"(message withheld, it may contain a query name)");
    let place = info.location().map(ToString::to_string);
    let place = place.as_deref().unwrap_or("an unknown place");
    format!("internal error, please report it: panic at {place}: {message}")
}

/// Logs to stderr. Stdout is reserved for the JSON event stream of milestone 2.
fn start_logging() -> Result<(), String> {
    let filter = match env::var("RUST_LOG") {
        Ok(filter) => filter,
        Err(env::VarError::NotPresent) => DEFAULT_LOG_FILTER.to_owned(),
        Err(error) => return Err(format!("RUST_LOG: {error}")),
    };
    let filter =
        log_filter(&filter).map_err(|error| format!("RUST_LOG: cannot use {filter:?}: {error}"))?;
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

/// Reads a filter, and silences the [`CRATES_THAT_LOG_NAMES`] that it does not
/// name.
fn log_filter(text: &str) -> Result<Targets, ParseError> {
    let filter: Targets = text.parse()?;
    // Targets match by prefix, so `hickory=debug` names all of them.
    let named = |krate: &str| filter.iter().any(|(target, _)| krate.starts_with(target));
    let silent: Vec<_> = CRATES_THAT_LOG_NAMES
        .into_iter()
        .filter(|krate| !named(krate))
        .map(|krate| (krate, LevelFilter::OFF))
        .collect();
    Ok(filter.with_targets(silent))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::sync::mpsc;

    use tracing::Level;

    use super::*;

    #[test]
    fn a_panic_does_not_print_query_names() {
        let (sender, reports) = mpsc::channel();
        let before = panic::take_hook();
        let here = thread::current().id();
        panic::set_hook(Box::new(move |info| {
            if thread::current().id() == here {
                sender.send(panic_report(info)).unwrap();
            } else {
                before(info);
            }
        }));
        let name = "secret.example.com.";
        panic::catch_unwind(|| panic!("no zone for {name}")).unwrap_err();
        panic::catch_unwind(|| panic!("fixed text")).unwrap_err();
        let _ = panic::take_hook();

        let (put_together, fixed) = (reports.recv().unwrap(), reports.recv().unwrap());
        assert!(!put_together.contains("secret"), "{put_together}");
        assert!(put_together.contains("main.rs:"), "{put_together}");
        assert!(fixed.ends_with(": fixed text"), "{fixed}");
    }

    #[test]
    fn libraries_that_log_names_are_silent_unless_named() {
        for (text, target, enabled) in [
            (DEFAULT_LOG_FILTER, "hickory_net::udp", false),
            ("trace", "hickory_resolver::recursor", false),
            ("info,binnacle_dns=debug", "hickory_proto::op", false),
            ("info,hickory_net=error", "hickory_net::dnssec", true),
            ("info,hickory_net=error", "hickory_resolver", false),
            ("hickory=error", "hickory_resolver", true),
            // Only the module that was named.
            ("hickory_net::udp=warn", "hickory_net::udp", true),
            ("hickory_net::udp=warn", "hickory_net::dnssec", false),
            ("info", "binnacle_dns::app", true),
        ] {
            let filter = log_filter(text).unwrap();
            let found = filter.would_enable(target, &Level::ERROR);
            assert_eq!(found, enabled, "{target} with {text:?}");
        }
    }
}
