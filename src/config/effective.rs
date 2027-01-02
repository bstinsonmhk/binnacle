//! What the seed file makes together with the flags and variables.
//!
//! For a single setting a flag wins, then a variable, then the file. Lists add up. So a
//! flag can override the file on one instance without a change in Git. Changes made while
//! running come on top of all three, see [`crate::runtime`].

use std::{collections::HashSet, fmt, time::Duration};

use super::{CacheConfig, Config};
use crate::{
    block::{AllowRule, Source},
    pipeline::BlockedAnswer,
    runtime::{Change, Override},
    seed::Seed,
};

const RESPONSE: &str = "blocking.response";
const TTL: &str = "blocking.ttl";

/// Where a setting outside the seed file was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GivenBy {
    /// A flag.
    Flag,
    /// An environment variable.
    Variable,
}

impl GivenBy {
    pub(super) fn either(flag: bool, variable: bool) -> Option<Self> {
        match (flag, variable) {
            (true, _) => Some(Self::Flag),
            (false, true) => Some(Self::Variable),
            (false, false) => None,
        }
    }
}

/// Which of the settings that the seed file can hold were given in another way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Given {
    /// `--block-response`.
    pub block_response: Option<GivenBy>,
    /// `--block-ttl`.
    pub block_ttl: Option<GivenBy>,
    /// `--serve-stale`.
    pub serve_stale: Option<GivenBy>,
    /// `--prefetch`.
    pub prefetch: Option<GivenBy>,
}

/// Where the value in use comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum From {
    Override,
    Given(GivenBy),
    Seed,
    Default,
}

impl fmt::Display for From {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Override => "override",
            Self::Given(GivenBy::Flag) => "flag",
            Self::Given(GivenBy::Variable) => "variable",
            Self::Seed => "seed",
            Self::Default => "default",
        })
    }
}

/// The settings in use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effective {
    /// The blocklists, each with a different URL.
    pub sources: Vec<Source>,
    /// Names that are never blocked.
    pub allow: Vec<AllowRule>,
    /// Names whose public answers may have private addresses.
    pub private_answers: Vec<AllowRule>,
    /// What clients hear about a blocked name.
    pub answer: BlockedAnswer,
    /// The cache. A change has an effect after a restart only.
    pub cache: CacheConfig,
    /// How many of `sources` and `allow` are not from the seed file.
    outside: (usize, usize),
    /// Settings, their values and where those come from.
    origins: [(&'static str, String, From); 4],
}

impl Effective {
    /// Puts the two together.
    pub fn new(config: &Config, seed: Option<&Seed>) -> Self {
        let mut sources = config.blocking.sources.clone();
        let mut allow = config.blocking.allow.clone();
        let outside = (sources.len(), allow.len());
        let from_seed = seed.map(Seed::blocklists).unwrap_or_default();
        let mut known: HashSet<_> = sources.iter().map(|source| source.url.clone()).collect();
        for list in from_seed {
            // The format of the flag wins, like any other setting.
            if known.insert(list.source.url.clone()) {
                sources.push(list.source.clone());
            }
        }
        let mut known: HashSet<_> = allow.iter().map(ToString::to_string).collect();
        for rule in seed.map(Seed::allow).unwrap_or_default() {
            if known.insert(rule.rule.to_string()) {
                allow.push(rule.rule.clone());
            }
        }

        let blocking = seed.map(Seed::blocking).unwrap_or_default();
        let resolver = seed.map(Seed::resolver).unwrap_or_default();
        let given = config.given;
        let mut answer = config.blocking.answer;
        let mut cache = config.cache;
        let form = choose(&mut answer.form, given.block_response, blocking.response);
        let ttl = choose(&mut answer.ttl, given.block_ttl, blocking.ttl);
        let stale = choose(
            &mut cache.serve_stale,
            given.serve_stale,
            resolver.serve_stale,
        );
        let prefetch = choose(&mut cache.prefetch, given.prefetch, resolver.prefetch);
        let private_answers = seed.map(Seed::private_answers).unwrap_or_default();
        let private_answers = private_answers.iter().map(|it| it.rule.clone()).collect();
        let origins = [
            (RESPONSE, answer.form.to_string(), form),
            (TTL, answer.ttl.to_string(), ttl),
            ("resolver.serve_stale", seconds(cache.serve_stale), stale),
            ("resolver.prefetch", cache.prefetch.to_string(), prefetch),
        ];
        Self {
            sources,
            allow,
            private_answers,
            answer,
            cache,
            outside,
            origins,
        }
    }

    /// The settings with these overrides on top.
    pub(crate) fn with(&self, overrides: &[Override]) -> Self {
        let mut all = self.clone();
        for Override { change, .. } in overrides {
            match change {
                Change::BlockResponse(form) => {
                    all.answer.form = *form;
                    all.set_origin(RESPONSE, form.to_string());
                }
                Change::BlockTtl(ttl) => {
                    all.answer.ttl = *ttl;
                    all.set_origin(TTL, ttl.to_string());
                }
                Change::Allow { rule, on: true } => all.allow.push(rule.clone()),
                Change::Allow { rule, on: false } => {
                    remove(&mut all.allow, &mut all.outside.1, |it| it == rule);
                }
                Change::PrivateAnswer { rule, on: true } => {
                    all.private_answers.push(rule.clone());
                }
                Change::PrivateAnswer { rule, on: false } => {
                    all.private_answers.retain(|it| it != rule);
                }
                // Those that are configured are on.
                Change::Blocklist { on: true, .. } => {}
                Change::Blocklist { list, on: false } => {
                    remove(&mut all.sources, &mut all.outside.0, |it| {
                        it.label() == **list
                    });
                }
            }
        }
        all
    }

    fn set_origin(&mut self, setting: &str, shown: String) {
        for (name, value, from) in &mut self.origins {
            if *name == setting {
                value.clone_from(&shown);
                *from = From::Override;
            }
        }
    }

    /// Whether these settings already are as the change wants them.
    pub(crate) fn says(&self, change: &Change) -> bool {
        match change {
            Change::BlockResponse(form) => self.answer.form == *form,
            Change::BlockTtl(ttl) => self.answer.ttl == *ttl,
            Change::Allow { rule, on } => self.allow.contains(rule) == *on,
            Change::PrivateAnswer { rule, on } => self.private_answers.contains(rule) == *on,
            Change::Blocklist { list, on } => self.has_list(list) == *on,
        }
    }

    /// Whether there is a blocklist with this label.
    pub(crate) fn has_list(&self, label: &str) -> bool {
        self.sources.iter().any(|source| source.label() == label)
    }

    /// Writes to the log what is in use and where it comes from.
    pub fn log(&self) {
        for (setting, value, from) in &self.origins {
            tracing::info!(setting, value, %from, "using a setting");
        }
        for (index, source) in self.sources.iter().enumerate() {
            let from = if index < self.outside.0 {
                "flag or variable"
            } else {
                "seed"
            };
            // The label hides most of the URL, so say which list it belongs to.
            let number = index + 1;
            tracing::info!(number, list = source.label(), from, "using a blocklist");
        }
        tracing::info!(
            from_flags_and_variables = self.outside.1,
            from_seed = self.allow.len() - self.outside.1,
            "using allowed names"
        );
    }
}

/// Removes what matches, and keeps count of the first `outside` entries.
fn remove<T>(all: &mut Vec<T>, outside: &mut usize, matches: impl Fn(&T) -> bool) {
    let first = all.iter().take(*outside);
    *outside -= first.filter(|it| matches(it)).count();
    all.retain(|it| !matches(it));
}

/// Takes the value of the seed file, if it has one and nothing else was given.
fn choose<T>(value: &mut T, given: Option<GivenBy>, seed: Option<T>) -> From {
    match (given, seed) {
        (Some(given), _) => From::Given(given),
        (None, Some(seed)) => {
            *value = seed;
            From::Seed
        }
        (None, None) => From::Default,
    }
}

fn seconds(time: Duration) -> String {
    format!("{}s", time.as_secs())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        super::{Invocation, load},
        *,
    };
    use crate::{block::Format, pipeline::BlockedForm};

    const SEED: &str = "
version: 1
allow: [{name: seed.example}, {name: both.example}]
blocklists:
  - {url: 'https://seed.example/', format: hosts}
  - {url: 'https://both.example/', format: hosts}
blocking: {response: nxdomain, ttl: 7}
resolver: {serve_stale: 1h, prefetch: true}
";

    fn effective(args: &[&str], env: &[(&str, &str)], seed: &str) -> Effective {
        let found = load(args.iter().map(|arg| (*arg).to_owned()), |name| {
            let found = env.iter().find(|(key, _)| *key == name);
            found.map(|(_, value)| (*value).to_owned())
        });
        let Ok(Invocation::Run(config)) = found else {
            panic!("expected a configuration, got {found:?}")
        };
        let seed = Seed::parse(seed.as_bytes(), Path::new("seed.yaml")).unwrap();
        Effective::new(&config, Some(&seed))
    }

    fn origins(effective: &Effective) -> Vec<String> {
        let origins = effective.origins.iter();
        origins
            .map(|(_, value, from)| format!("{value} {from}"))
            .collect()
    }

    #[test]
    fn the_seed_decides_what_nothing_else_does() {
        let found = effective(&[], &[], SEED);
        assert_eq!(
            origins(&found),
            ["nxdomain seed", "7 seed", "3600s seed", "true seed"]
        );
        assert_eq!(found.cache.serve_stale, Duration::from_secs(3600));
        assert!(found.cache.prefetch);
        assert_eq!(found.answer.ttl, 7);

        let found = effective(&[], &[], "version: 1");
        assert_eq!(found.answer, BlockedAnswer::default());
        assert_eq!(found.cache, CacheConfig::default());
        assert!(origins(&found).iter().all(|it| it.ends_with("default")));
    }

    #[test]
    fn a_flag_or_a_variable_wins_over_the_seed() {
        let found = effective(
            &["--block-response=null", "--block-ttl=9", "--serve-stale=0"],
            &[
                ("BINNACLE_SERVE_STALE", "5"),
                // Not the same as leaving it out.
                ("BINNACLE_PREFETCH", "false"),
            ],
            SEED,
        );
        assert_eq!(
            origins(&found),
            ["null-address flag", "9 flag", "0s flag", "false variable"]
        );
        assert_eq!(found.answer.form, BlockedForm::NullAddress);
        assert!(!found.cache.prefetch && found.cache.serve_stale.is_zero());

        let empty = [("BINNACLE_SERVE_STALE", "5"), ("BINNACLE_PREFETCH", "")];
        let found = effective(&[], &empty, SEED);
        assert_eq!(origins(&found)[2..], ["5s variable", "true seed"]);
        let found = effective(&["--prefetch"], &[], "version: 1");
        assert_eq!(origins(&found)[3], "true flag");
    }

    #[test]
    fn lists_and_allowed_names_add_up() {
        let found = effective(
            &[
                "--blocklist=domains=https://both.example/",
                "--allow=flag.example",
            ],
            &[("BINNACLE_ALLOW", "both.example")],
            SEED,
        );
        let sources = found.sources.iter();
        let sources: Vec<_> = sources.map(|it| (it.url.as_str(), it.format)).collect();
        assert_eq!(
            sources,
            [
                ("https://both.example/", Format::Domains),
                ("https://seed.example/", Format::Hosts),
            ]
        );
        let allow: Vec<_> = found.allow.iter().map(ToString::to_string).collect();
        assert_eq!(allow, ["flag.example", "both.example", "seed.example"]);
    }
}
