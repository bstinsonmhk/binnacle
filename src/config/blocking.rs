//! The settings for blocklists and allowed names.
//!
//! Lists and allows come from flags and environment variables until the seed file
//! arrives in milestone 4. What is given in both places adds up.

use std::{collections::HashSet, time::Duration};

use ipnet::IpNet;

use super::{ConfigError, env_name, invalid, parse};
use crate::{
    block::{AllowRule, FetchPolicy, RefreshPolicy, Source},
    pipeline::{BlockedAnswer, BlockedForm},
};

/// The longest time between refreshes.
const MAX_REFRESH: Duration = Duration::from_secs(30 * 24 * 3600);

/// The longest time for one download.
const MAX_TIMEOUT: Duration = Duration::from_secs(3600);

/// The largest list that can be permitted: 1 GiB. It has to fit in memory.
const MAX_BYTES: usize = 1 << 30;

/// The most names that can be permitted.
const MAX_NAMES: usize = 50_000_000;

/// The longest TTL of a blocked answer: a day.
const MAX_TTL: u32 = 86_400;

/// What to block, what to allow, and how to fetch lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockingConfig {
    /// The lists, each with a different URL.
    pub sources: Vec<Source>,
    /// Names that are never blocked.
    pub allow: Vec<AllowRule>,
    /// What clients hear about a blocked name.
    pub answer: BlockedAnswer,
    /// When to refresh the lists and what to accept.
    pub refresh: RefreshPolicy,
    /// How to download them.
    pub fetch: FetchPolicy,
}

impl Default for BlockingConfig {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            allow: Vec::new(),
            answer: BlockedAnswer::default(),
            refresh: RefreshPolicy {
                every: Duration::from_secs(24 * 3600),
                max_names: 2_000_000,
                min_percent: 50,
            },
            fetch: FetchPolicy {
                max_bytes: 64 << 20,
                timeout: Duration::from_secs(300),
                allow_http: false,
                allow_nets: Vec::new(),
            },
        }
    }
}

impl BlockingConfig {
    /// Takes a flag that has a value. Returns `false` if it is not one of ours.
    pub(super) fn flag(
        &mut self,
        flag: &str,
        value: &mut dyn FnMut() -> Result<String, ConfigError>,
    ) -> Result<bool, ConfigError> {
        match flag {
            "--blocklist" => {
                let number = self.sources.len() + 1;
                self.sources.push(source(flag, &value()?, number)?);
            }
            "--allow" => self.allow.push(parse(flag, &value()?)?),
            "--block-response" => {
                let value = value()?;
                self.answer.form = match value.as_str() {
                    "null" => BlockedForm::NullAddress,
                    "nxdomain" => BlockedForm::NxDomain,
                    _ => return Err(invalid(flag, &value, "it has to be null or nxdomain")),
                };
            }
            "--block-ttl" => self.answer.ttl = number(flag, &value()?, 0, MAX_TTL)?,
            "--blocklist-refresh" => {
                self.refresh.every = duration(flag, &value()?, MAX_REFRESH)?;
            }
            "--blocklist-timeout" => self.fetch.timeout = duration(flag, &value()?, MAX_TIMEOUT)?,
            "--blocklist-max-bytes" => {
                self.fetch.max_bytes = number(flag, &value()?, 1, MAX_BYTES)?;
            }
            "--blocklist-max-names" => {
                self.refresh.max_names = number(flag, &value()?, 1, MAX_NAMES)?;
            }
            "--blocklist-min-percent" => {
                self.refresh.min_percent = number(flag, &value()?, 0, 100)?;
            }
            "--allow-blocklist-net" => {
                let network: IpNet = parse(flag, &value()?)?;
                self.fetch.allow_nets.push(network);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Adds what the environment names, and checks the whole.
    pub(super) fn finish(
        &mut self,
        env: impl Fn(&str) -> Result<Option<String>, ConfigError>,
    ) -> Result<(), ConfigError> {
        let lists = env_name("BLOCKLISTS");
        for (number, text) in (1..).zip(split(env(&lists)?.as_deref())) {
            self.sources.push(source(&lists, text, number)?);
        }
        let allow = env_name("ALLOW");
        for text in split(env(&allow)?.as_deref()) {
            self.allow.push(parse(&allow, text)?);
        }
        let mut seen = HashSet::new();
        for source in &self.sources {
            if !seen.insert(&source.url) {
                let label = source.label();
                return Err(invalid("--blocklist", &label, "it is listed twice"));
            }
        }
        Ok(())
    }
}

/// The entries of a variable, separated by white space or commas.
fn split(value: Option<&str>) -> impl Iterator<Item = &str> {
    value
        .unwrap_or_default()
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|entry| !entry.is_empty())
}

/// Reads a list. The error does not repeat the text, which may contain a password
/// or token and would end up in a log.
fn source(name: &str, value: &str, number: usize) -> Result<Source, ConfigError> {
    value
        .parse()
        .map_err(|error| invalid(name, &format!("list number {number}"), error))
}

pub(super) fn number<T>(flag: &str, value: &str, min: T, max: T) -> Result<T, ConfigError>
where
    T: std::str::FromStr<Err: std::fmt::Display> + PartialOrd + std::fmt::Display,
{
    let number: T = parse(flag, value)?;
    if number < min || number > max {
        let reason = format!("it has to be between {min} and {max}");
        return Err(invalid(flag, value, reason));
    }
    Ok(number)
}

/// Reads a time such as `24h`. The unit is required, because people expect
/// different ones.
fn duration(flag: &str, value: &str, max: Duration) -> Result<Duration, ConfigError> {
    let units = [("s", 1), ("m", 60), ("h", 3600), ("d", 86_400)];
    units
        .into_iter()
        .find_map(|(unit, seconds)| {
            let count: u64 = value.strip_suffix(unit)?.parse().ok()?;
            Some(Duration::from_secs(count.checked_mul(seconds)?))
        })
        .filter(|time| !time.is_zero() && *time <= max)
        .ok_or_else(|| {
            let hours = max.as_secs() / 3600;
            let form = format!("it has to be a time such as 90s, 30m, 24h or 7d, at most {hours}h");
            invalid(flag, value, form)
        })
}

#[cfg(test)]
mod tests {
    use super::super::{Config, Invocation, load};
    use super::*;
    use crate::block::Format;

    fn try_config(args: &[&str], env: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let found = load(args.iter().map(|arg| (*arg).to_owned()), |name| {
            let found = env.iter().find(|(key, _)| *key == name);
            found.map(|(_, value)| (*value).to_owned())
        })?;
        match found {
            Invocation::Run(config) => Ok(config),
            other => panic!("expected a configuration, got {other:?}"),
        }
    }

    #[test]
    fn nothing_is_blocked_by_default() {
        let config = try_config(&[], &[]).unwrap();
        assert_eq!(config.blocking, BlockingConfig::default());
        assert!(config.blocking.sources.is_empty() && config.blocking.allow.is_empty());
        assert_eq!(config.state_dir, None);
    }

    #[test]
    fn flags_and_variables_add_up() {
        let config = try_config(
            &[
                "--blocklist",
                "hosts=https://a.example/x?y=z",
                "--blocklist=domains=https://b.example/",
                "--allow",
                "one.example",
                "--state-dir=/flag",
            ],
            &[
                (
                    "BINNACLE_BLOCKLISTS",
                    "https://c.example/, hosts=https://d.example/\n",
                ),
                ("BINNACLE_ALLOW", "*.two.example three.example"),
                ("BINNACLE_STATE_DIR", "/variable"),
            ],
        )
        .unwrap();
        let sources: Vec<_> = config
            .blocking
            .sources
            .iter()
            .map(|source| (source.url.as_str(), source.format))
            .collect();
        assert_eq!(
            sources,
            [
                ("https://a.example/x?y=z", Format::Hosts),
                ("https://b.example/", Format::Domains),
                ("https://c.example/", Format::Auto),
                ("https://d.example/", Format::Hosts),
            ]
        );
        let allow = config.blocking.allow.iter().map(ToString::to_string);
        assert_eq!(
            allow.collect::<Vec<_>>(),
            ["one.example", "*.two.example", "three.example"]
        );
        assert_eq!(config.state_dir, Some("/flag".into()));
        let config = try_config(&[], &[("BINNACLE_STATE_DIR", "/variable")]).unwrap();
        assert_eq!(config.state_dir, Some("/variable".into()));
    }

    #[test]
    fn every_setting_has_a_flag() {
        let config = try_config(
            &[
                "--block-response=nxdomain",
                "--block-ttl=60",
                "--blocklist-refresh=7d",
                "--blocklist-timeout=90s",
                "--blocklist-max-bytes=1000",
                "--blocklist-max-names=10",
                "--blocklist-min-percent=0",
                "--allow-http-blocklists",
                "--allow-blocklist-net=127.0.0.0/8",
            ],
            &[],
        )
        .unwrap();
        assert_eq!(
            config.blocking,
            BlockingConfig {
                sources: Vec::new(),
                allow: Vec::new(),
                answer: BlockedAnswer {
                    form: BlockedForm::NxDomain,
                    ttl: 60,
                },
                refresh: RefreshPolicy {
                    every: Duration::from_secs(7 * 86_400),
                    max_names: 10,
                    min_percent: 0,
                },
                fetch: FetchPolicy {
                    max_bytes: 1000,
                    timeout: Duration::from_secs(90),
                    allow_http: true,
                    allow_nets: vec!["127.0.0.0/8".parse().unwrap()],
                },
            }
        );
    }

    #[test]
    fn bad_values_name_their_source() {
        for (args, env, source) in [
            (&["--blocklist", "a.example"][..], &[][..], "--blocklist"),
            (&["--blocklist"], &[], "--blocklist"),
            (&["--allow", "*"], &[], "--allow"),
            (&["--block-response", "refused"], &[], "nxdomain"),
            (&["--block-ttl", "86401"], &[], "86400"),
            (&["--blocklist-refresh", "24"], &[], "24h"),
            (&["--blocklist-refresh", "0s"], &[], "24h"),
            (&["--blocklist-refresh", "31d"], &[], "720h"),
            (&["--blocklist-refresh", "999999999999999999d"], &[], "720h"),
            (&["--blocklist-timeout", "é"], &[], "--blocklist-timeout"),
            (&["--blocklist-max-names", "0"], &[], "between 1"),
            (&["--blocklist-min-percent", "101"], &[], "100"),
            (&["--allow-blocklist-net", "lan"], &[], "--allow-blocklist"),
            // Must not be taken for "yes".
            (&["--allow-http-blocklists=false"], &[], "no value"),
            (&[], &[("BINNACLE_ALLOW", "a..b")], "BINNACLE_ALLOW"),
            (&[], &[("BINNACLE_BLOCKLISTS", "x")], "BINNACLE_BLOCKLISTS"),
            (
                &["--blocklist=https://a.example"],
                &[("BINNACLE_BLOCKLISTS", "hosts=https://a.example/")],
                "twice",
            ),
        ] {
            let error = try_config(args, env).unwrap_err().to_string();
            assert!(error.contains(source), "{error}");
        }
    }

    #[test]
    fn errors_about_lists_do_not_repeat_what_may_be_secret() {
        let good = "https://a.example/s3cret?s3cret";
        for (args, env, shown) in [
            (vec![good, good], "", "https://a.example#"),
            (vec![good, "https://me:s3cret@a.example/"], "", "number 2"),
            (
                vec![],
                "https://b.example,ftp://a.example/s3cret",
                "number 2",
            ),
        ] {
            let args: Vec<_> = args.iter().flat_map(|url| ["--blocklist", url]).collect();
            let env = [("BINNACLE_BLOCKLISTS", env)];
            let error = try_config(&args, &env).unwrap_err().to_string();
            assert!(error.contains(shown), "{error}");
            assert!(!error.contains("s3cret"), "{error}");
        }
        // Without a flag in front of it.
        let error = try_config(&[good], &[]).unwrap_err().to_string();
        assert!(error.contains("a URL") && !error.contains("s3cret"));
    }
}
