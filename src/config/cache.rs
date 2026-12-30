//! The settings for the cache.

use std::time::Duration;

use super::{
    ConfigError, DAY, Given, GivenBy, MIB, blocking::number, env_name, invalid, parse_switch,
};

/// The settings that have a value: `--serve-stale` and `BINNACLE_SERVE_STALE`, and
/// so on. The variable counts only if the flag is not given.
const WITH_VALUE: [&str; 6] = [
    "cache-max-mib",
    "cache-min-ttl",
    "cache-max-ttl",
    "cache-max-negative-ttl",
    "cache-max-failure-ttl",
    SERVE_STALE,
];

const SERVE_STALE: &str = "serve-stale";

/// How much the cache may hold, and for how long.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheConfig {
    /// Memory for stored replies, in bytes, by estimate.
    ///
    /// The default has room for some 20,000 ordinary answers. In a simulated home
    /// with 100,000 queries a day, that was as good as no limit.
    pub max_bytes: u64,
    /// Raises shorter TTLs to this, but not those of negative answers.
    ///
    /// Zero, the default, does what the owner of a zone asked for. Names that are
    /// meant to move quickly, such as dynamic DNS, have short TTLs.
    pub min_ttl: Duration,
    /// Lowers longer TTLs to this. The default limits how long a mistake that its
    /// owner has corrected can stay.
    pub max_ttl: Duration,
    /// Lowers longer TTLs of negative answers to this.
    ///
    /// The default is lower than that of other resolvers. Somebody who looks up a
    /// name before creating it should not have to wait for hours.
    pub max_negative_ttl: Duration,
    /// The longest pause before a question that keeps failing is tried again. The
    /// first pause is at most five seconds.
    pub max_failure_ttl: Duration,
    /// How long after expiry an answer may still be used if there is no fresh one.
    /// Zero turns that off.
    pub serve_stale: Duration,
    /// Whether to look up a name again if it is asked for in the last tenth of its
    /// answer's life.
    pub prefetch: bool,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_bytes: 32 * MIB,
            min_ttl: Duration::ZERO,
            max_ttl: DAY,
            max_negative_ttl: Duration::from_secs(900),
            max_failure_ttl: Duration::from_secs(30),
            serve_stale: DAY,
            prefetch: false,
        }
    }
}

/// Collects the settings from both sources.
#[derive(Default)]
pub(super) struct CacheSettings {
    pub(super) config: CacheConfig,
    given: Vec<String>,
}

impl CacheSettings {
    /// Takes a flag that has a value. Returns `false` if it is not one of ours.
    pub(super) fn flag(
        &mut self,
        flag: &str,
        value: &mut dyn FnMut() -> Result<String, ConfigError>,
    ) -> Result<bool, ConfigError> {
        let setting = flag.strip_prefix("--").unwrap_or_default();
        if !WITH_VALUE.contains(&setting) {
            return Ok(false);
        }
        self.config.set(setting, flag, &value()?)?;
        self.given.push(setting.to_owned());
        Ok(true)
    }

    /// Adds what the environment says, and checks the whole.
    pub(super) fn finish(
        mut self,
        env: impl Fn(&str) -> Result<Option<String>, ConfigError>,
    ) -> Result<(CacheConfig, Given), ConfigError> {
        let mut variables = Vec::new();
        for setting in WITH_VALUE {
            let name = env_name(&setting.to_ascii_uppercase().replace('-', "_"));
            if let Some(value) = env(&name)?.filter(|value| !value.is_empty())
                && !self.given.iter().any(|given| given == setting)
            {
                self.config.set(setting, &name, &value)?;
                variables.push(setting);
            }
        }
        let name = env_name("PREFETCH");
        let variable = env(&name)?.filter(|value| !value.is_empty());
        let by_flag = self.config.prefetch;
        self.config.prefetch |= parse_switch(&name, variable.as_deref())?;
        let given = Given {
            serve_stale: GivenBy::either(
                self.given.iter().any(|given| given == SERVE_STALE),
                variables.contains(&SERVE_STALE),
            ),
            prefetch: GivenBy::either(by_flag, variable.is_some()),
            ..Given::default()
        };

        let CacheConfig {
            min_ttl, max_ttl, ..
        } = self.config;
        if min_ttl > max_ttl {
            let min = min_ttl.as_secs().to_string();
            let reason = format!("it is more than --cache-max-ttl, {}", max_ttl.as_secs());
            return Err(invalid("--cache-min-ttl", &min, reason));
        }
        Ok((self.config, given))
    }
}

impl CacheConfig {
    /// `name` is where the value comes from, for the error.
    fn set(&mut self, setting: &str, name: &str, value: &str) -> Result<(), ConfigError> {
        let seconds = |min, max| number(name, value, min, max).map(Duration::from_secs);
        match setting {
            "cache-max-mib" => self.max_bytes = number(name, value, 1, 65_536)? * MIB,
            // More would keep names that move on purpose at a dead address.
            "cache-min-ttl" => self.min_ttl = seconds(0, 300)?,
            "cache-max-ttl" => self.max_ttl = seconds(1, 604_800)?,
            "cache-max-negative-ttl" => self.max_negative_ttl = seconds(0, 86_400)?,
            // RFC 9520 asks for at least one second and at most five minutes.
            "cache-max-failure-ttl" => self.max_failure_ttl = seconds(1, 300)?,
            _ => {
                let form = "it has to be a whole number of seconds; 0 turns it off";
                let seconds: u32 = value.parse().map_err(|_| invalid(name, value, form))?;
                self.serve_stale = Duration::from_secs(seconds.into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Invocation, load};
    use super::*;

    fn try_cache(args: &[&str], env: &[(&str, &str)]) -> Result<CacheConfig, ConfigError> {
        let found = load(args.iter().map(|arg| (*arg).to_owned()), |name| {
            let found = env.iter().find(|(key, _)| *key == name);
            found.map(|(_, value)| (*value).to_owned())
        })?;
        match found {
            Invocation::Run(config) => Ok(config.cache),
            other => panic!("expected a configuration, got {other:?}"),
        }
    }

    /// Spelled out, so that a slip of the finger cannot hide.
    #[test]
    fn the_defaults_are_the_agreed_ones() {
        let expected = CacheConfig {
            max_bytes: 33_554_432,
            min_ttl: Duration::ZERO,
            max_ttl: Duration::from_secs(86_400),
            max_negative_ttl: Duration::from_secs(900),
            max_failure_ttl: Duration::from_secs(30),
            serve_stale: Duration::from_secs(86_400),
            prefetch: false,
        };
        assert_eq!(try_cache(&[], &[]).unwrap(), expected);
        let empty = [("BINNACLE_CACHE_MAX_MIB", ""), ("BINNACLE_PREFETCH", "")];
        assert_eq!(try_cache(&[], &empty).unwrap(), expected);
    }

    #[test]
    fn each_setting_has_a_flag_and_a_variable_and_the_flag_wins() {
        let flags = [
            "--cache-max-mib=64",
            "--cache-min-ttl=1",
            "--cache-max-ttl",
            "2",
            "--cache-max-negative-ttl=3",
            "--cache-max-failure-ttl=4",
            "--serve-stale=5",
            "--prefetch",
        ];
        let variables = [
            ("BINNACLE_CACHE_MAX_MIB", "128"),
            ("BINNACLE_CACHE_MIN_TTL", "11"),
            ("BINNACLE_CACHE_MAX_TTL", "12"),
            ("BINNACLE_CACHE_MAX_NEGATIVE_TTL", "13"),
            ("BINNACLE_CACHE_MAX_FAILURE_TTL", "14"),
            ("BINNACLE_SERVE_STALE", "15"),
            ("BINNACLE_PREFETCH", "true"),
        ];
        let expected = |mib: u64, start: u64| {
            let after = |more: u64| Duration::from_secs(start + more);
            CacheConfig {
                max_bytes: mib * 1_048_576,
                min_ttl: after(1),
                max_ttl: after(2),
                max_negative_ttl: after(3),
                max_failure_ttl: after(4),
                serve_stale: after(5),
                prefetch: true,
            }
        };
        assert_eq!(try_cache(&flags, &[]).unwrap(), expected(64, 0));
        assert_eq!(try_cache(&[], &variables).unwrap(), expected(128, 10));
        assert_eq!(try_cache(&flags, &variables).unwrap(), expected(64, 0));
        let off = [("BINNACLE_PREFETCH", "false")];
        assert!(try_cache(&["--prefetch"], &off).unwrap().prefetch);
    }

    #[test]
    fn values_out_of_range_are_refused() {
        let most = try_cache(&["--cache-min-ttl=300"], &[]).unwrap();
        assert_eq!(most.min_ttl.as_secs(), 300);
        for (args, env, reason) in [
            (&["--cache-max-mib=0"][..], &[][..], "between 1 and 65536"),
            (&["--cache-min-ttl=301"], &[], "between 0 and 300"),
            (
                &[],
                &[("BINNACLE_CACHE_MIN_TTL", "301")],
                "between 0 and 300",
            ),
            (&["--cache-max-ttl=0"], &[], "between 1 and 604800"),
            (&["--cache-max-negative-ttl=86401"], &[], "86400"),
            (&["--cache-max-failure-ttl=301"], &[], "between 1 and 300"),
            (
                &["--cache-min-ttl=60", "--cache-max-ttl=59"],
                &[],
                "more than --cache-max-ttl, 59",
            ),
            (&["--serve-stale=1d"], &[], "number of seconds"),
            (&["--serve-stale=-1"], &[], "number of seconds"),
            (&["--serve-stale"], &[], "needs a value"),
            (&["--prefetch=false"], &[], "takes no value"),
            (&["--cache"], &[], "unknown argument"),
            (
                &[],
                &[("BINNACLE_SERVE_STALE", "off")],
                "BINNACLE_SERVE_STALE",
            ),
            (&[], &[("BINNACLE_PREFETCH", "yes")], "true or false"),
        ] {
            let error = try_cache(args, env).unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
        }
    }
}
