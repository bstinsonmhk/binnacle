//! Startup configuration.
//!
//! Two sources, kept apart on purpose:
//!
//! - **Environment variables** hold listener addresses and the name of the
//!   instance, and until there is a seed file the blocklists, the allowed names,
//!   the state directory and the cache settings ([`CacheConfig`]).
//! - **Command-line flags** hold the client access list, which belongs to an
//!   instance as its listen addresses do, everything about blocking (see
//!   [`BlockingConfig`]), what the query log keeps, the cache settings again, and
//!   the recursion overrides in [`RecursionConfig`]. The overrides exist so that
//!   tests can run against fake root servers on loopback. Some of them weaken
//!   security, so they are flags rather than environment variables: a flag is
//!   visible in the process list and the pod spec, and cannot be inherited from a
//!   parent environment by accident.
//!
//! The [seed file](crate::seed) holds zones, blocklists, allows and a few settings.
//! [`Effective`] is what it makes together with the flags and variables.

mod blocking;
mod cache;
mod effective;

use std::{
    ffi::OsString,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    path::PathBuf,
    time::Duration,
};

use ipnet::IpNet;

use self::cache::CacheSettings;
pub use self::{
    blocking::BlockingConfig,
    cache::CacheConfig,
    effective::{Effective, Given, GivenBy},
};
use crate::{PROJECT_NAME, server::DEFAULT_ALLOWED};

/// Usage text for `--help`.
pub const USAGE: &str = "\
Usage: binnacle-dns [OPTIONS]

Environment:
  BINNACLE_DNS_LISTEN    Comma-separated ip:port list for DNS over UDP and TCP
                         [default: 0.0.0.0:53]
  BINNACLE_DOT_CERT, BINNACLE_DOT_KEY
                         Files with a certificate and its private key, in PEM
                         form. With both, clients can use DNS over TLS. A new
                         certificate needs a restart. [default: none]
  BINNACLE_DOT_LISTEN    Comma-separated ip:port list for DNS over TLS
                         [default: 0.0.0.0:853, if there is a certificate]
  BINNACLE_DOH_LISTEN    Comma-separated ip:port list for DNS over HTTPS. Speaks
                         plain HTTP, for a proxy in front that does the HTTPS.
                         [default: none]
  BINNACLE_DOH_TRUSTED_PROXIES
                         Comma-separated networks or addresses of that proxy.
                         Nobody else can connect. Whoever is in them can claim to
                         be any client, so name as few as you can.
  BINNACLE_HTTP_LISTEN   ip:port for /metrics, /livez and /readyz, which anybody
                         who can reach it may read [default: 127.0.0.1:8080]
  BINNACLE_INSTANCE_NAME The same as --instance-name, which wins if both are set
  BINNACLE_BLOCKLISTS    Blocklists, as for --blocklist, separated by spaces or
                         commas. Added to those of the flags.
  BINNACLE_ALLOW         Allowed names, as for --allow, likewise
  BINNACLE_SEED          The same as --seed, which wins
  BINNACLE_STATE_DIR     The same as --state-dir, which wins
  BINNACLE_QUERY_LOG     true does the same as --query-log [default: false]
  BINNACLE_PREFETCH      true does the same as --prefetch [default: false]
  BINNACLE_SERVE_STALE, BINNACLE_CACHE_MAX_MIB, BINNACLE_CACHE_MIN_TTL,
  BINNACLE_CACHE_MAX_TTL, BINNACLE_CACHE_MAX_NEGATIVE_TTL and
  BINNACLE_CACHE_MAX_FAILURE_TTL
                         The same as the flags with these names, which win
  RUST_LOG               Log filter, for example info,binnacle_dns=debug. Libraries
                         that log query names are silent unless named, for
                         example with hickory_resolver=warn.

Options:
  --allow-client NET     Answer clients in this network and refuse everybody not
                         named (repeatable). [default: loopback, private, shared
                         (100.64.0.0/10) and link-local networks]. Devices with
                         global IPv6 addresses need this; name your private
                         networks too, because the default no longer applies.

  --seed FILE            Read local zones, blocklists, allowed names and a few
                         settings from this YAML file, and again whenever it
                         changes. docs/seed.md describes it. A flag or variable
                         wins over a setting in the file; lists and names add up.
  --check-seed FILE      Report everything that is wrong with such a file, and exit
  --state-dir DIR        Keep the last good copy of each blocklist and of the seed
                         file here, so that a restart without a network still
                         blocks. The query log
                         goes here too, if it is on. [default: none]
  --instance-name NAME   What to call this instance in the query log and in events
                         [default: the host name]
  --query-log            Keep a log of all queries in the state directory, with
                         the addresses of the clients. Needs --state-dir. Off by
                         default, because it shows who looks up what.
  --query-log-days N     Delete queries from the log after N days [default: 30]
  --query-log-max-mib N  Delete the oldest queries once the log takes N MiB; at
                         least 16 [default: 1024]
  --query-events         Print one JSON object per query on stdout. Off by default
                         for the same reason.
  --anonymise-clients    Shorten client addresses in the query log and in events to
                         their network: /24 for IPv4, /48 for IPv6

  --serve-stale SECONDS  If a fresh lookup fails or takes over 1.8 seconds, use an
                         answer that expired up to this long ago; 0 never does
                         [default: 86400, one day]
  --prefetch             Look up a name again when it is asked for shortly before
                         its answer expires. Off by default: it costs queries.

Options for the cache. Times are in seconds:
  --cache-max-mib N             Memory for answers, by estimate [default: 32]
  --cache-min-ttl SECONDS       Keep answers for at least this long, although their
                                owner asked for less; at most 300 [default: 0]
  --cache-max-ttl SECONDS       Keep answers for at most this long [default: 86400]
  --cache-max-negative-ttl SECONDS
                                The same for \"does not exist\" [default: 900]
  --cache-max-failure-ttl SECONDS
                                Longest pause before a name that keeps failing is
                                tried again, 1 to 300 [default: 30]

Options for blocking. Nothing is blocked unless you name a list:
  --blocklist [FORMAT=]URL    Block the names in this list (repeatable). FORMAT
                              says what a name stands for: hosts, just itself, or
                              domains, itself and everything under it. [default:
                              hosts for hosts files, domains for lists of domains]
  --allow NAME                Never block this name (repeatable). *.example.com
                              stands for example.com and everything under it.
  --block-response FORM       null: answer with 0.0.0.0 or ::, and with no records
                              for other types. nxdomain: the name does not exist.
                              [default: null]
  --block-ttl SECONDS         How long clients may keep that answer [default: 2]
  --blocklist-refresh TIME    Time between downloads, such as 24h [default: 24h]
  --blocklist-timeout TIME    Longest time for one download [default: 5m]
  --blocklist-max-bytes N     Largest list to accept [default: 67108864]
  --blocklist-max-names N     Most names to accept in a list [default: 2000000]
  --blocklist-min-percent N   Keep the old copy if the new one has less than this
                              share of its names; 0 accepts any [default: 50]
  --allow-http-blocklists     Permit http:// URLs. Whoever can change the traffic
                              on the way then decides what is blocked.
  --allow-blocklist-net NET   Permit list servers in this network, although it is
                              not public, such as 192.168.1.0/24 (repeatable)

Options, for testing against private DNS servers:
  --root-hints FILE           Zone file of root server addresses to start from
  --trust-anchor FILE         DNSKEY records to trust instead of the IANA root keys
  --upstream-port PORT        Port to use for every authoritative server [default: 53]
  --allow-nameserver-net NET  Allow name servers in this normally refused network,
                              such as 127.0.0.0/8 (repeatable)
  The last two need both of the first two, so that they cannot weaken recursion
  on the real internet.

  -h, --help                  Print this help
  -V, --version               Print the version
";

/// Everything the process needs to start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Addresses that serve DNS, each on UDP and TCP. Never empty.
    pub dns_listen: Vec<SocketAddr>,
    /// DNS over TLS. `None` means that it is off.
    pub dot: Option<DotConfig>,
    /// DNS over HTTPS behind a proxy. `None` means that it is off.
    pub doh: Option<DohConfig>,
    /// Address of the HTTP listener that serves metrics and health.
    pub http_listen: SocketAddr,
    /// Networks whose DNS queries are answered. Never empty.
    pub allow_clients: Vec<IpNet>,
    /// Size of the async runtime. `None` means a choice based on the machine.
    /// Set by `--worker-threads`, which is for benchmarks and therefore not in
    /// the usage text.
    pub worker_threads: Option<NonZeroUsize>,
    /// What to call this instance where the logs of several are put together.
    /// `None` means the host name.
    pub instance: Option<String>,
    /// What to keep about each query, and where to report it.
    pub query_log: QueryLogConfig,
    /// How much the cache may hold, and for how long.
    pub cache: CacheConfig,
    /// Overrides for recursive resolution.
    pub recursion: RecursionConfig,
    /// Blocklists, allowed names and how to treat both.
    pub blocking: BlockingConfig,
    /// Where to keep what should survive a restart. `None` keeps nothing.
    pub state_dir: Option<PathBuf>,
    /// The seed file, if there is one.
    pub seed: Option<PathBuf>,
    /// Which of the settings that the seed file can hold were given in another way.
    pub given: Given,
}

/// Where to serve DNS over TLS, and with what.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DotConfig {
    /// The addresses. Never empty.
    pub listen: Vec<SocketAddr>,
    /// The file of the certificate, followed by those that vouch for it.
    pub certificate: PathBuf,
    /// The file of its private key.
    pub key: PathBuf,
}

/// Where to serve DNS over HTTPS, and for whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DohConfig {
    /// The addresses, which speak plain HTTP. Never empty.
    pub listen: Vec<SocketAddr>,
    /// The only networks that may connect, and that are believed when they say who
    /// the client is. Never empty.
    pub trusted_proxies: Vec<IpNet>,
}

/// The query log, which needs [`Config::state_dir`], and the events on stdout,
/// which do not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryLogConfig {
    /// Whether to keep a query log. If so, there is a state directory.
    pub enabled: bool,
    /// How long to keep queries.
    pub retention: Duration,
    /// How much disk space the log may take, in bytes.
    pub max_bytes: u64,
    /// Whether to shorten client addresses to their network, in the log and in the
    /// events.
    pub anonymise: bool,
    /// Whether to print one JSON event per query on stdout.
    pub events: bool,
}

impl Default for QueryLogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            retention: 30 * DAY,
            max_bytes: 1024 * MIB,
            anonymise: false,
            events: false,
        }
    }
}

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const MIB: u64 = 1024 * 1024;

/// The smallest query log. Below this, SQLite's write-ahead log would leave no
/// room for queries.
const MIN_QUERY_LOG_MIB: u64 = 16;

/// Overrides for recursive resolution. The default is normal internet operation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecursionConfig {
    /// Zone file listing root server addresses. `None` means the built-in hints.
    pub root_hints: Option<PathBuf>,
    /// File of DNSKEY records to trust. `None` means the built-in IANA anchors.
    pub trust_anchor: Option<PathBuf>,
    /// Port for every authoritative server. `None` means 53.
    ///
    /// One port, not one per server, because neither NS records nor Hickory's
    /// root list can carry a port. Fake servers therefore share a port and
    /// differ by loopback address: 127.0.0.2, 127.0.0.3 and so on.
    pub upstream_port: Option<u16>,
    /// Networks to query even though Hickory refuses them by default.
    pub allow_nameserver_nets: Vec<IpNet>,
}

/// What the command line asked for. There is only ever one of these, so its size
/// does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    /// Run the server.
    Run(Config),
    /// Check this seed file and exit.
    CheckSeed(PathBuf),
    /// Print the usage text and exit.
    Help,
    /// Print the version and exit.
    Version,
}

/// A configuration the server refuses to start with.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    /// An environment variable or flag has a value that does not parse.
    #[error("{name}: cannot use {value:?}: {reason}")]
    InvalidValue {
        /// The variable or flag.
        name: String,
        /// The value as given.
        value: String,
        /// Why it was refused.
        reason: String,
    },
    /// A flag that needs a value has none.
    #[error("{0} needs a value")]
    MissingValue(String),
    /// A flag we do not know.
    #[error("unknown argument {0:?}; --help lists those there are")]
    UnknownArgument(String),
    /// A flag that would weaken recursion on the real internet.
    #[error("{0} is for testing and needs both --root-hints and --trust-anchor")]
    NeedsPrivateRoot(&'static str),
    /// The query log has nowhere to go.
    #[error(
        "the query log needs a directory: set --state-dir or {}",
        env_name("STATE_DIR")
    )]
    NeedsStateDir,
    /// Only a part of what DNS over TLS needs.
    #[error(
        "DNS over TLS needs a certificate and its key: set both {} and {}",
        env_name("DOT_CERT"),
        env_name("DOT_KEY")
    )]
    NeedsCertificate,
    /// Only a part of what DNS over HTTPS needs.
    #[error(
        "DNS over HTTPS needs an address and a proxy in front of it: set both {} and {}",
        env_name("DOH_LISTEN"),
        env_name("DOH_TRUSTED_PROXIES")
    )]
    NeedsProxy,
}

impl RecursionConfig {
    /// Whether any override is active, which deserves a warning at startup.
    pub fn is_overridden(&self) -> bool {
        *self != Self::default()
    }

    /// Refuses combinations that are only safe against a private DNS tree.
    ///
    /// Allowing name servers on private addresses, or on another port, lets any
    /// zone on the internet aim our queries at the local network. Both are
    /// harmless once recursion starts from somebody's own root servers and trusts
    /// only their keys, so both of those are required. Replacing the root hints or
    /// the trust anchor alone is allowed: validation still protects the answers.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.root_hints.is_some() && self.trust_anchor.is_some() {
            return Ok(());
        }
        if self.upstream_port.is_some() {
            return Err(ConfigError::NeedsPrivateRoot("--upstream-port"));
        }
        if !self.allow_nameserver_nets.is_empty() {
            return Err(ConfigError::NeedsPrivateRoot("--allow-nameserver-net"));
        }
        Ok(())
    }
}

/// Builds the configuration from command-line arguments (without the program
/// name) and an environment lookup.
#[allow(clippy::too_many_lines)] // One step per setting.
pub fn load<A, V>(
    args: impl IntoIterator<Item = A>,
    env: impl Fn(&str) -> Option<V>,
) -> Result<Invocation, ConfigError>
where
    A: Into<OsString>,
    V: Into<OsString>,
{
    let mut recursion = RecursionConfig::default();
    let mut allow_clients = Vec::new();
    let mut worker_threads = None;
    let mut instance = None;
    let mut query_log = QueryLogConfig::default();
    let mut cache = CacheSettings::default();
    let mut blocking = BlockingConfig::default();
    let mut state_dir = None;
    let mut seed = None;
    let mut given = Given::default();
    // Before anything else, so that a bad argument is never taken for a missing
    // value.
    let args = args
        .into_iter()
        .map(|arg| unicode("argument", arg.into()))
        .collect::<Result<Vec<_>, _>>()?;
    let env = |name: &str| {
        env(name)
            .map(|value| unicode(name, value.into()))
            .transpose()
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        // Accept both `--flag value` and `--flag=value`.
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) => (flag.to_owned(), Some(value.to_owned())),
            None => (arg, None),
        };
        let mut value = || {
            inline
                .clone()
                .or_else(|| args.next())
                .filter(|value| !value.is_empty())
                .ok_or_else(|| ConfigError::MissingValue(flag.clone()))
        };
        match flag.as_str() {
            "-h" | "--help" => return Ok(Invocation::Help),
            "-V" | "--version" => return Ok(Invocation::Version),
            "--allow-client" => {
                let value = value()?;
                allow_clients.push(parse_client_net(&flag, &value)?);
            }
            "--worker-threads" => {
                let value = value()?;
                worker_threads = Some(parse(&flag, &value)?);
            }
            "--instance-name" => {
                let value = value()?;
                instance = Some(parse_instance(&flag, &value)?);
            }
            "--query-log" | "--query-events" | "--anonymise-clients" => {
                // `--query-events=false` must not turn it on.
                if let Some(value) = &inline {
                    return Err(invalid(&flag, value, "it takes no value"));
                }
                match flag.as_str() {
                    "--query-log" => query_log.enabled = true,
                    "--query-events" => query_log.events = true,
                    _ => query_log.anonymise = true,
                }
            }
            "--query-log-days" => {
                let value = value()?;
                let days: u16 = parse(&flag, &value)?;
                if days == 0 {
                    let advice = "to keep no log, leave out --query-log";
                    return Err(invalid(&flag, &value, advice));
                }
                query_log.retention = u32::from(days) * DAY;
            }
            "--query-log-max-mib" => {
                let value = value()?;
                let mib: u32 = parse(&flag, &value)?;
                if u64::from(mib) < MIN_QUERY_LOG_MIB {
                    let least = format!("it has to be at least {MIN_QUERY_LOG_MIB}");
                    return Err(invalid(&flag, &value, least));
                }
                query_log.max_bytes = u64::from(mib) * MIB;
            }
            "--prefetch" => {
                if let Some(value) = &inline {
                    return Err(invalid(&flag, value, "it takes no value"));
                }
                cache.config.prefetch = true;
            }
            "--root-hints" => recursion.root_hints = Some(value()?.into()),
            "--trust-anchor" => recursion.trust_anchor = Some(value()?.into()),
            "--upstream-port" => {
                let value = value()?;
                let port: u16 = parse(&flag, &value)?;
                if port == 0 {
                    return Err(invalid(&flag, &value, "port 0 cannot be queried"));
                }
                recursion.upstream_port = Some(port);
            }
            "--allow-nameserver-net" => {
                let value = value()?;
                recursion.allow_nameserver_nets.push(parse(&flag, &value)?);
            }
            "--state-dir" => state_dir = Some(value()?.into()),
            "--seed" => seed = Some(value()?.into()),
            "--check-seed" => return Ok(Invocation::CheckSeed(value()?.into())),
            "--allow-http-blocklists" => {
                if let Some(value) = &inline {
                    return Err(invalid(&flag, value, "it takes no value"));
                }
                blocking.fetch.allow_http = true;
            }
            _ if blocking.flag(&flag, &mut value)? => match flag.as_str() {
                "--block-response" => given.block_response = Some(GivenBy::Flag),
                "--block-ttl" => given.block_ttl = Some(GivenBy::Flag),
                _ => {}
            },
            _ if cache.flag(&flag, &mut value)? => {}
            // Perhaps the address of a list, which may contain a secret.
            _ if flag.contains("://") => {
                return Err(ConfigError::UnknownArgument("a URL".to_owned()));
            }
            _ => return Err(ConfigError::UnknownArgument(flag)),
        }
    }
    recursion.validate()?;
    blocking.finish(env)?;
    let (cache, given_for_cache) = cache.finish(env)?;
    given.serve_stale = given_for_cache.serve_stale;
    given.prefetch = given_for_cache.prefetch;
    for (path, name) in [(&mut state_dir, "STATE_DIR"), (&mut seed, "SEED")] {
        if path.is_none() {
            *path = env(&env_name(name))?
                .filter(|path| !path.is_empty())
                .map(PathBuf::from);
        }
    }
    let log_var = env_name("QUERY_LOG");
    query_log.enabled |= parse_switch(&log_var, env(&log_var)?.as_deref())?;
    if query_log.enabled && state_dir.is_none() {
        return Err(ConfigError::NeedsStateDir);
    }

    let dns_var = env_name("DNS_LISTEN");
    let dns_listen = match env(&dns_var)? {
        Some(value) => parse_listen_list(&dns_var, &value)?,
        None => vec![SocketAddr::from((Ipv4Addr::UNSPECIFIED, 53))],
    };
    let dot = load_dot(env)?;
    let doh = load_doh(env)?;
    let http_var = env_name("HTTP_LISTEN");
    let http_listen = match env(&http_var)? {
        Some(value) => parse_listen(&http_var, &value)?,
        // Only this machine, because the metrics have no access control.
        None => SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)),
    };

    let instance_var = env_name("INSTANCE_NAME");
    let instance = match (instance, env(&instance_var)?) {
        (Some(flag), _) => Some(flag),
        (None, Some(value)) => Some(parse_instance(&instance_var, &value)?),
        (None, None) => None,
    };

    if allow_clients.is_empty() {
        for network in DEFAULT_ALLOWED {
            allow_clients.push(parse("--allow-client", network)?);
        }
    }

    Ok(Invocation::Run(Config {
        dns_listen,
        dot,
        doh,
        http_listen,
        allow_clients,
        worker_threads,
        instance,
        query_log,
        cache,
        recursion,
        blocking,
        state_dir,
        seed,
        given,
    }))
}

/// Refuses text that is not Unicode, rather than ignoring or altering it.
fn unicode(name: &str, value: OsString) -> Result<String, ConfigError> {
    value
        .into_string()
        .map_err(|value| invalid(name, &value.to_string_lossy(), "it is not valid Unicode"))
}

/// Reads a variable that turns something on. Unset and empty mean no.
fn parse_switch(name: &str, value: Option<&str>) -> Result<bool, ConfigError> {
    match value {
        None | Some("" | "false") => Ok(false),
        Some("true") => Ok(true),
        Some(value) => Err(invalid(name, value, "it has to be true or false")),
    }
}

/// Reads the settings of DNS over TLS. An empty path counts as none.
fn load_dot(
    env: impl Fn(&str) -> Result<Option<String>, ConfigError>,
) -> Result<Option<DotConfig>, ConfigError> {
    let file = |name| Ok(env(&env_name(name))?.filter(|path| !path.is_empty()));
    let listen_var = env_name("DOT_LISTEN");
    let listen = env(&listen_var)?;
    let (certificate, key) = match (file("DOT_CERT")?, file("DOT_KEY")?) {
        (Some(certificate), Some(key)) => (certificate.into(), key.into()),
        (None, None) if listen.is_none() => return Ok(None),
        // Not silently off: somebody believes that their queries are encrypted.
        _ => return Err(ConfigError::NeedsCertificate),
    };
    let listen = match listen {
        Some(value) => parse_listen_list(&listen_var, &value)?,
        None => vec![SocketAddr::from((Ipv4Addr::UNSPECIFIED, 853))],
    };
    Ok(Some(DotConfig {
        listen,
        certificate,
        key,
    }))
}

/// Reads the settings of DNS over HTTPS. Empty counts as not set.
fn load_doh(
    env: impl Fn(&str) -> Result<Option<String>, ConfigError>,
) -> Result<Option<DohConfig>, ConfigError> {
    let (listen_var, proxies_var) = (env_name("DOH_LISTEN"), env_name("DOH_TRUSTED_PROXIES"));
    let value = |name| Ok(env(name)?.filter(|value| !value.trim().is_empty()));
    let (listen, proxies) = match (value(&listen_var)?, value(&proxies_var)?) {
        (None, None) => return Ok(None),
        (Some(listen), Some(proxies)) => (listen, proxies),
        _ => return Err(ConfigError::NeedsProxy),
    };
    let proxies = proxies.split(',');
    Ok(Some(DohConfig {
        listen: parse_listen_list(&listen_var, &listen)?,
        trusted_proxies: proxies
            .map(|network| parse_client_net(&proxies_var, network.trim()))
            .collect::<Result<_, _>>()?,
    }))
}

/// Reads addresses to listen on, separated by commas.
fn parse_listen_list(name: &str, value: &str) -> Result<Vec<SocketAddr>, ConfigError> {
    let addresses = value.split(',');
    addresses
        .map(|address| parse_listen(name, address))
        .collect()
}

/// Reads an address to listen on.
fn parse_listen(name: &str, value: &str) -> Result<SocketAddr, ConfigError> {
    let value = value.trim();
    value.parse().map_err(|_| {
        let form = "it has to be ip:port, such as 192.168.1.1:53, 0.0.0.0:53 or [fd00::1]:53";
        invalid(name, value, form)
    })
}

/// Reads the name of this instance, which ends up in logs and tables.
fn parse_instance(name: &str, value: &str) -> Result<String, ConfigError> {
    if (1..=253).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Ok(value.to_owned());
    }
    let form = "it has to be 1 to 253 ASCII characters without spaces";
    Err(invalid(name, value, form))
}

/// Reads a network, or a single address as the network that holds just that.
fn parse_client_net(flag: &str, value: &str) -> Result<IpNet, ConfigError> {
    let network = match value.parse::<IpAddr>() {
        Ok(address) => IpNet::from(address),
        Err(_) => parse(flag, value)?,
    };
    // Clients with such an address are treated as IPv4, so this could never match.
    if matches!(network.addr(), IpAddr::V6(address) if address.to_ipv4_mapped().is_some()) {
        return Err(invalid(flag, value, "write it as an IPv4 network"));
    }
    Ok(network)
}

/// The full name of one of our environment variables.
fn env_name(suffix: &str) -> String {
    format!("{}_{suffix}", PROJECT_NAME.to_ascii_uppercase())
}

fn parse<T>(name: &str, value: &str) -> Result<T, ConfigError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    value
        .parse()
        .map_err(|error: T::Err| invalid(name, value, error))
}

fn invalid(name: &str, value: &str, reason: impl std::fmt::Display) -> ConfigError {
    ConfigError::InvalidValue {
        name: name.to_owned(),
        value: value.to_owned(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_with(args: &[&str], env: &[(&str, &str)]) -> Result<Invocation, ConfigError> {
        load(args.iter().map(|arg| (*arg).to_owned()), |name| {
            env.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        })
    }

    fn config(args: &[&str], env: &[(&str, &str)]) -> Config {
        match load_with(args, env).unwrap() {
            Invocation::Run(config) => config,
            other => panic!("expected a configuration, got {other:?}"),
        }
    }

    #[test]
    fn defaults_are_normal_internet_operation() {
        let config = config(&[], &[]);
        assert_eq!(config.dns_listen, ["0.0.0.0:53".parse().unwrap()]);
        assert_eq!(config.http_listen, "127.0.0.1:8080".parse().unwrap());
        assert!(!config.recursion.is_overridden());
        assert_eq!(config.allow_clients.len(), DEFAULT_ALLOWED.len());
        assert_eq!(config.worker_threads, None);
    }

    #[test]
    fn allowed_clients_replace_the_default() {
        let config = config(
            &["--allow-client", "2001:db8::/56", "--allow-client=10.0.0.9"],
            &[],
        );
        assert_eq!(
            config.allow_clients,
            [
                "2001:db8::/56".parse().unwrap(),
                "10.0.0.9/32".parse().unwrap()
            ]
        );
    }

    #[test]
    fn the_number_of_threads_can_be_set() {
        let config = config(&["--worker-threads", "2"], &[]);
        assert_eq!(config.worker_threads, NonZeroUsize::new(2));
    }

    #[test]
    fn an_instance_can_be_named() {
        const ENV: &[(&str, &str)] = &[("BINNACLE_INSTANCE_NAME", "node-1")];
        assert_eq!(config(&[], &[]).instance, None);
        assert_eq!(config(&[], ENV).instance.as_deref(), Some("node-1"));
        let both = config(&["--instance-name=node-2"], ENV);
        assert_eq!(both.instance.as_deref(), Some("node-2"));
        for bad in ["", "two words", "é", &"x".repeat(254)] {
            let error = load_with(&[], &[("BINNACLE_INSTANCE_NAME", bad)]).unwrap_err();
            assert!(error.to_string().contains("INSTANCE_NAME"), "{error}");
        }
    }

    #[test]
    fn the_query_log_is_private_and_bounded_unless_told_otherwise() {
        let log = config(&[], &[]).query_log;
        assert!(!log.enabled && !log.events && !log.anonymise);
        assert_eq!(log.retention, Duration::from_secs(2_592_000));
        assert_eq!(log.max_bytes, 1_073_741_824);

        let args = [
            "--state-dir=/state",
            "--query-log",
            "--query-events",
            "--anonymise-clients",
            "--query-log-days=7",
            "--query-log-max-mib",
            "16",
        ];
        let expected = QueryLogConfig {
            enabled: true,
            retention: Duration::from_secs(604_800),
            max_bytes: 16_777_216,
            anonymise: true,
            events: true,
        };
        assert_eq!(config(&args, &[]).query_log, expected);

        for (arg, reason) in [
            ("--query-events=false", "takes no value"),
            ("--query-log=false", "takes no value"),
            ("--query-log-days=0", "leave out --query-log"),
            ("--query-log-days=65536", "--query-log-days"),
            ("--query-log-max-mib=15", "at least 16"),
        ] {
            let error = load_with(&[arg], &[]).unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
        }
    }

    #[test]
    fn the_query_log_has_a_switch_of_its_own_and_needs_a_directory() {
        const STATE: (&str, &str) = ("BINNACLE_STATE_DIR", "/state");
        const LOG: &str = "BINNACLE_QUERY_LOG";
        // A directory alone is for the blocklists.
        for value in ["", "false"] {
            assert!(!config(&[], &[STATE, (LOG, value)]).query_log.enabled);
        }
        assert!(!config(&["--state-dir=/state"], &[]).query_log.enabled);
        assert!(config(&["--query-log"], &[STATE]).query_log.enabled);
        assert!(config(&[], &[STATE, (LOG, "true")]).query_log.enabled);
        // The flag wins.
        let both = config(&["--query-log"], &[STATE, (LOG, "false")]);
        assert!(both.query_log.enabled);

        let empty = ("BINNACLE_STATE_DIR", "");
        for (args, env) in [
            (&["--query-log"][..], &[][..]),
            (&["--query-log"], &[empty]),
            (&[], &[(LOG, "true")]),
        ] {
            let error = load_with(args, env).unwrap_err();
            assert_eq!(error, ConfigError::NeedsStateDir);
            let error = error.to_string();
            assert!(
                error.contains("--state-dir or BINNACLE_STATE_DIR"),
                "{error}"
            );
        }
        let error = load_with(&[], &[STATE, (LOG, "yes")]).unwrap_err();
        assert!(error.to_string().contains("true or false"), "{error}");
    }

    #[test]
    fn listeners_come_from_the_environment() {
        let config = config(
            &[],
            &[
                ("BINNACLE_DNS_LISTEN", "192.168.1.1:53, [::1]:5300"),
                ("BINNACLE_HTTP_LISTEN", "127.0.0.1:9000"),
            ],
        );
        assert_eq!(
            config.dns_listen,
            [
                "192.168.1.1:53".parse().unwrap(),
                "[::1]:5300".parse().unwrap()
            ]
        );
        assert_eq!(config.http_listen, "127.0.0.1:9000".parse().unwrap());
    }

    #[test]
    fn dns_over_tls_needs_a_certificate_and_a_key() {
        const CERT: (&str, &str) = ("BINNACLE_DOT_CERT", "/tls/tls.crt");
        const KEY: (&str, &str) = ("BINNACLE_DOT_KEY", "/tls/tls.key");
        const LISTEN: (&str, &str) = ("BINNACLE_DOT_LISTEN", "127.0.0.1:8853, [::1]:8853");
        const NO_CERT: (&str, &str) = ("BINNACLE_DOT_CERT", "");
        const NO_KEY: (&str, &str) = ("BINNACLE_DOT_KEY", "");
        for env in [&[][..], &[NO_CERT, NO_KEY]] {
            assert_eq!(config(&[], env).dot, None);
        }
        let dot = config(&[], &[CERT, KEY]).dot.unwrap();
        assert_eq!(dot.listen, ["0.0.0.0:853".parse().unwrap()]);
        assert_eq!(dot.certificate, PathBuf::from("/tls/tls.crt"));
        assert_eq!(dot.key, PathBuf::from("/tls/tls.key"));
        let dot = config(&[], &[CERT, KEY, LISTEN]).dot.unwrap();
        let expected = ["127.0.0.1:8853", "[::1]:8853"].map(|it| it.parse().unwrap());
        assert_eq!(dot.listen, expected);

        for env in [
            &[CERT][..],
            &[KEY],
            &[LISTEN],
            &[CERT, NO_KEY],
            &[LISTEN, NO_CERT, NO_KEY],
        ] {
            let error = load_with(&[], env).unwrap_err();
            assert_eq!(error, ConfigError::NeedsCertificate, "{env:?}");
            let error = error.to_string();
            assert!(
                error.contains("BINNACLE_DOT_CERT and BINNACLE_DOT_KEY"),
                "{error}"
            );
        }
        let error = load_with(&[], &[CERT, KEY, ("BINNACLE_DOT_LISTEN", "853")]).unwrap_err();
        assert!(error.to_string().contains("DOT_LISTEN"), "{error}");
    }

    #[test]
    fn dns_over_https_needs_a_trusted_proxy() {
        const LISTEN: (&str, &str) = ("BINNACLE_DOH_LISTEN", "0.0.0.0:8053");
        const PROXIES: (&str, &str) = ("BINNACLE_DOH_TRUSTED_PROXIES", "10.42.0.7, fd00::/64");
        const NO_LISTEN: (&str, &str) = ("BINNACLE_DOH_LISTEN", "");
        const NO_PROXIES: (&str, &str) = ("BINNACLE_DOH_TRUSTED_PROXIES", " ");
        for env in [&[][..], &[NO_LISTEN, NO_PROXIES]] {
            assert_eq!(config(&[], env).doh, None);
        }
        let doh = config(&[], &[LISTEN, PROXIES]).doh.unwrap();
        assert_eq!(doh.listen, ["0.0.0.0:8053".parse().unwrap()]);
        let expected = ["10.42.0.7/32", "fd00::/64"].map(|it| it.parse().unwrap());
        assert_eq!(doh.trusted_proxies, expected);

        for env in [&[LISTEN][..], &[PROXIES], &[LISTEN, NO_PROXIES]] {
            let error = load_with(&[], env).unwrap_err();
            assert_eq!(error, ConfigError::NeedsProxy, "{env:?}");
        }
        for bad in [
            "10.42.0.7,",
            "traefik",
            "10.0.0.0/33",
            "::ffff:10.0.0.0/104",
        ] {
            let env = [LISTEN, ("BINNACLE_DOH_TRUSTED_PROXIES", bad)];
            let error = load_with(&[], &env).unwrap_err().to_string();
            assert!(error.contains("DOH_TRUSTED_PROXIES"), "{error}");
        }
    }

    #[test]
    fn recursion_overrides_come_from_flags() {
        let config = config(
            &[
                "--root-hints=/hints",
                "--trust-anchor",
                "/anchor",
                "--upstream-port",
                "5300",
                "--allow-nameserver-net",
                "127.0.0.0/8",
                "--allow-nameserver-net=::1/128",
            ],
            &[],
        );
        assert!(config.recursion.is_overridden());
        assert_eq!(config.recursion.root_hints, Some("/hints".into()));
        assert_eq!(config.recursion.trust_anchor, Some("/anchor".into()));
        assert_eq!(config.recursion.upstream_port, Some(5300));
        assert_eq!(config.recursion.allow_nameserver_nets.len(), 2);
    }

    #[test]
    fn loosened_recursion_needs_a_private_root_and_anchor() {
        const PORT: &str = "--upstream-port=5300";
        const NET: &str = "--allow-nameserver-net=127.0.0.0/8";
        const HINTS: &str = "--root-hints=/hints";
        const ANCHOR: &str = "--trust-anchor=/anchor";
        for (args, refused) in [
            (&[PORT][..], "--upstream-port"),
            (&[NET], "--allow-nameserver-net"),
            (&[PORT, HINTS], "--upstream-port"),
            (&[NET, HINTS], "--allow-nameserver-net"),
            (&[PORT, ANCHOR], "--upstream-port"),
            (&[NET, ANCHOR], "--allow-nameserver-net"),
        ] {
            let error = load_with(args, &[]).unwrap_err();
            assert_eq!(error, ConfigError::NeedsPrivateRoot(refused), "{args:?}");
        }
        for args in [
            &[HINTS][..],
            &[ANCHOR],
            &[HINTS, ANCHOR],
            &[HINTS, ANCHOR, PORT, NET],
        ] {
            assert!(load_with(args, &[]).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn bad_values_name_their_source() {
        for (args, env, source) in [
            (&[][..], &[("BINNACLE_DNS_LISTEN", "")][..], "DNS_LISTEN"),
            (&[], &[("BINNACLE_HTTP_LISTEN", "eth0")], "HTTP_LISTEN"),
            (&["--upstream-port", "0"], &[], "--upstream-port"),
            (&["--root-hints"], &[], "--root-hints"),
            (&["--root-hints="], &[], "--root-hints"),
            (&["--nonsense"], &[], "--nonsense"),
            (&["--allow-client", ""], &[], "--allow-client"),
            (&["--allow-client", "lan"], &[], "--allow-client"),
            (&["--allow-client", "10.0.0.0/33"], &[], "--allow-client"),
            (
                &["--allow-client", "::ffff:10.0.0.0/104"],
                &[],
                "--allow-client",
            ),
            (&["--worker-threads", "0"], &[], "--worker-threads"),
            // What to do instead is part of the message.
            (&["--nonsense"], &[], "--help"),
            (&[], &[("BINNACLE_DNS_LISTEN", "localhost:53")], "ip:port"),
            (&[], &[("BINNACLE_DNS_LISTEN", "127.0.0.1:53,")], "ip:port"),
            (&[], &[("BINNACLE_HTTP_LISTEN", "8080")], "ip:port"),
        ] {
            let error = load_with(args, env).unwrap_err().to_string();
            assert!(error.contains(source), "{error}");
        }
    }

    /// Falling back to the default would listen on every address.
    #[test]
    fn text_that_is_not_unicode_is_refused() {
        use std::os::unix::ffi::OsStringExt;
        let broken = || OsString::from_vec(b"127.0.0.1:53\xff".to_vec());
        let nothing = || None::<OsString>;
        for name in ["BINNACLE_DNS_LISTEN", "BINNACLE_HTTP_LISTEN"] {
            let error = load([] as [OsString; 0], |asked| (asked == name).then(broken))
                .unwrap_err()
                .to_string();
            assert!(error.contains(name) && error.contains("Unicode"), "{error}");
        }
        for args in [vec![broken()], vec!["--root-hints".into(), broken()]] {
            let error = load(args, |_| nothing()).unwrap_err().to_string();
            assert!(error.contains("Unicode"), "{error}");
        }
    }

    #[test]
    fn usage_names_the_real_environment_variables() {
        assert!(USAGE.contains(&env_name("DNS_LISTEN")));
        assert!(USAGE.contains(&env_name("HTTP_LISTEN")));
        assert!(USAGE.contains(&env_name("DOT_LISTEN")));
        assert!(USAGE.contains(&env_name("DOT_CERT")));
        assert!(USAGE.contains(&env_name("DOT_KEY")));
        assert!(USAGE.contains(&env_name("DOH_LISTEN")));
        assert!(USAGE.contains(&env_name("DOH_TRUSTED_PROXIES")));
        assert!(USAGE.contains(&env_name("BLOCKLISTS")));
        assert!(USAGE.contains(&env_name("ALLOW")));
        assert!(USAGE.contains(&env_name("STATE_DIR")));
        assert!(USAGE.contains(&env_name("INSTANCE_NAME")));
        assert!(USAGE.contains(&env_name("QUERY_LOG")));
    }
}
