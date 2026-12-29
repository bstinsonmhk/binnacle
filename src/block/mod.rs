//! Blocklists and allowed names.
//!
//! [`Blocklists`] holds what every list says right now. Queries read it without
//! taking a lock, while a [`Refresher`] downloads lists in the background and swaps
//! each one in as a whole. A list that cannot be downloaded, or that comes back
//! suspiciously small, leaves the last good copy in force.

mod address;
mod allow;
pub mod fetch;
mod live;
mod name;
mod parse;
mod refresh;
mod saved;
mod store;
#[cfg(test)]
pub(crate) mod testing;

use std::{
    collections::hash_map::RandomState,
    str::FromStr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arc_swap::{ArcSwap, ArcSwapOption};
use data_encoding::HEXLOWER;
use hickory_proto::rr::LowerName;
use ring::digest::{SHA256, digest};
use url::Url;

pub(crate) use self::name::WireName;
pub use self::{
    allow::{AllowRule, AllowRules, InvalidRule},
    fetch::{FetchPolicy, Fetcher},
    live::LiveLists,
    parse::Format,
    refresh::{RefreshPolicy, Refresher},
};
use self::{fetch::is_usable, name::Hashes, parse::Parsed, refresh::Smaller};

/// How many digits of the hash a label has. Enough to tell apart the lists of one
/// server.
const LABEL_HASH: usize = 8;

/// Where a list comes from and how its names match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    /// The address of the list. It may contain a secret, so logs and metrics show
    /// the [label](Self::label) instead.
    pub url: Url,
    /// How its names match.
    pub format: Format,
}

/// Text that is not a [`Source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "it has to be a URL without a user name or password, such as https://example.com/list.txt, \
     with hosts= or domains= in front to choose how names match"
)]
pub struct InvalidSource;

impl FromStr for Source {
    type Err = InvalidSource;

    fn from_str(text: &str) -> Result<Self, InvalidSource> {
        let formats = [
            ("auto=", Format::Auto),
            ("hosts=", Format::Hosts),
            ("domains=", Format::Domains),
        ];
        let (format, url) = formats
            .into_iter()
            .find_map(|(prefix, format)| Some((format, text.strip_prefix(prefix)?)))
            .unwrap_or((Format::Auto, text));
        let mut url = Url::parse(url).map_err(|_| InvalidSource)?;
        url.set_fragment(None);
        if !is_usable(&url) {
            return Err(InvalidSource);
        }
        Ok(Self { url, format })
    }
}

impl Source {
    /// What to call the list where others can read it: the server, and a hash of the
    /// path and query, which may contain a token. It stays the same for as long as
    /// the URL does.
    ///
    /// This keeps a token out of sight and no more. The hash has no key, so that
    /// anybody can compute it with `sha256sum`, and whoever knows the rest of the URL
    /// can try all values of a short secret. Only a long, random one is safe.
    pub fn label(&self) -> String {
        let mut rest = self.url.path().to_owned();
        if let Some(query) = self.url.query() {
            rest.push('?');
            rest += query;
        }
        let mut hash = HEXLOWER.encode(digest(&SHA256, rest.as_bytes()).as_ref());
        hash.truncate(LABEL_HASH);
        format!("{}#{hash}", self.url.origin().ascii_serialization())
    }
}

/// How an attempt to refresh a list ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FetchResult {
    /// There was a new version, and it is in use.
    Updated,
    /// The server said that nothing has changed.
    NotModified,
    /// The list could not be downloaded.
    Failed,
    /// Something was downloaded, but it was not fit to replace the list.
    Refused,
}

impl FetchResult {
    /// All of them.
    pub const ALL: [Self; 4] = [
        Self::Updated,
        Self::NotModified,
        Self::Failed,
        Self::Refused,
    ];
}

/// One list and what is known about it.
struct List {
    source: Source,
    /// Its label, shared with every query that the list blocks.
    id: Arc<str>,
    /// What it says. `None` until there is a copy.
    current: ArcSwapOption<Parsed>,
    /// When the server last confirmed the copy, in seconds since 1970.
    confirmed: AtomicU64,
    /// Attempts by result, in the order of [`FetchResult::ALL`].
    attempts: [AtomicU64; FetchResult::ALL.len()],
    /// The last result as one more than its place in [`FetchResult::ALL`], or 0.
    last: AtomicU8,
    /// How often a new version had more than twice as many names as the one before.
    doubled: AtomicU64,
    /// The smaller versions refused since the last one that was not.
    smaller: Mutex<Option<Smaller>>,
}

/// The state of one list, for metrics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListStatus {
    /// The list's [label](Source::label).
    pub id: Arc<str>,
    /// How many names it has. 0 if there is no copy.
    pub names: usize,
    /// The memory for them, in bytes.
    pub bytes: usize,
    /// How many entries of the copy in use made no sense.
    pub rejected: u64,
    /// Time since the server last confirmed the copy, or `None` if there is none.
    pub age: Option<Duration>,
    /// Attempts to refresh it, by result.
    pub attempts: [(FetchResult, u64); FetchResult::ALL.len()],
    /// The last of these, or `None` before the first.
    pub last: Option<FetchResult>,
    /// How often a new version had more than twice as many names as the one before.
    pub doubled: u64,
}

/// All blocklists, as they are right now.
pub struct Blocklists {
    lists: Vec<Arc<List>>,
    /// Lists that the configuration no longer has, but that still block until all of
    /// `awaited` have a copy. See [`LiveLists`].
    kept: ArcSwap<Vec<Arc<List>>>,
    awaited: Vec<Arc<List>>,
    /// Random keys for the hash tables, the same for every list so that a query
    /// is hashed only once.
    keys: RandomState,
}

impl Blocklists {
    /// Lists that are still empty.
    pub fn new(sources: Vec<Source>) -> Self {
        let lists = sources.into_iter().map(List::new).map(Arc::new).collect();
        Self::with_lists(lists, RandomState::new())
    }

    fn with_lists(lists: Vec<Arc<List>>, keys: RandomState) -> Self {
        Self {
            lists,
            kept: ArcSwap::default(),
            awaited: Vec::new(),
            keys,
        }
    }

    /// Every list that blocks now: first the configured ones, in their order.
    fn active(&self) -> Vec<Arc<List>> {
        let mut active = self.lists.clone();
        active.extend(self.kept.load().iter().cloned());
        active
    }

    /// The labels of all lists that match this name, in the order of the
    /// configuration. Never waits, whatever is being refreshed.
    pub fn matching(&self, name: &LowerName) -> Vec<Arc<str>> {
        let kept = self.kept.load();
        if self.lists.is_empty() && kept.is_empty() {
            return Vec::new();
        }
        let name = WireName::from(name);
        let hashes = Hashes::new(&name, &self.keys);
        self.lists
            .iter()
            .chain(kept.iter())
            .filter(|list| {
                let current = list.current.load();
                current
                    .as_ref()
                    .is_some_and(|current| current.names.matches(&name, &hashes))
            })
            .map(|list| Arc::clone(&list.id))
            .collect()
    }

    /// The state of every list.
    pub fn status(&self) -> Vec<ListStatus> {
        self.active().iter().map(|list| list.status()).collect()
    }
}

impl List {
    /// A list without a copy.
    fn new(source: Source) -> Self {
        Self {
            id: source.label().into(),
            source,
            current: ArcSwapOption::empty(),
            confirmed: AtomicU64::new(0),
            attempts: Default::default(),
            last: AtomicU8::new(0),
            doubled: AtomicU64::new(0),
            smaller: Mutex::new(None),
        }
    }

    /// Swaps in a new version. Queries see the old one or this one, never a mix.
    fn replace(&self, parsed: Parsed, confirmed: SystemTime) {
        self.current.store(Some(Arc::new(parsed)));
        self.confirm(confirmed);
    }

    fn confirm(&self, at: SystemTime) {
        let seconds = at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        self.confirmed.store(seconds, Relaxed);
    }

    /// Counts an attempt to refresh the list.
    fn record(&self, result: FetchResult) {
        for (place, (candidate, count)) in (1..).zip(FetchResult::ALL.iter().zip(&self.attempts)) {
            if *candidate == result {
                count.fetch_add(1, Relaxed);
                self.last.store(place, Relaxed);
            }
        }
    }

    fn status(&self) -> ListStatus {
        let current = self.current.load_full();
        let confirmed = UNIX_EPOCH + Duration::from_secs(self.confirmed.load(Relaxed));
        let last = usize::from(self.last.load(Relaxed));
        ListStatus {
            id: Arc::clone(&self.id),
            names: current.as_ref().map_or(0, |list| list.names.len()),
            bytes: current.as_ref().map_or(0, |list| list.names.bytes()),
            rejected: current.as_ref().map_or(0, |list| list.rejected),
            age: current.map(|_| confirmed.elapsed().unwrap_or_default()),
            attempts: std::array::from_fn(|place| {
                let result = FetchResult::ALL.get(place).copied();
                let count = self.attempts.get(place);
                (
                    result.unwrap_or(FetchResult::Failed),
                    count.map_or(0, |count| count.load(Relaxed)),
                )
            }),
            last: last
                .checked_sub(1)
                .and_then(|place| FetchResult::ALL.get(place).copied()),
            doubled: self.doubled.load(Relaxed),
        }
    }
}

#[cfg(test)]
impl Blocklists {
    /// Lists that hold these texts, for the tests of other modules.
    pub(crate) fn with_content(lists: &[(&str, &str)]) -> Self {
        let sources = lists.iter().map(|(source, _)| source.parse().unwrap());
        let all = Self::new(sources.collect());
        for (list, (_, text)) in all.lists.iter().zip(lists) {
            let format = list.source.format;
            let parsed = parse::parse(text.as_bytes(), format, 1000, &all.keys).unwrap();
            list.replace(parsed, SystemTime::now());
        }
        all
    }

    pub(crate) fn note_doubling(&self, list: usize) {
        self.lists[list].doubled.fetch_add(1, Relaxed);
    }

    pub(crate) fn note_attempt(&self, list: usize, result: FetchResult) {
        self.lists[list].record(result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_a_url_with_an_optional_format() {
        for (text, url, format) in [
            (
                "https://a.example/x?y=z",
                "https://a.example/x?y=z",
                Format::Auto,
            ),
            ("auto=https://a.example", "https://a.example/", Format::Auto),
            (
                "hosts=https://a.example/x",
                "https://a.example/x",
                Format::Hosts,
            ),
            (
                "domains=http://127.0.0.1:81/x#y",
                "http://127.0.0.1:81/x",
                Format::Domains,
            ),
        ] {
            let source: Source = text.parse().unwrap();
            assert_eq!((source.url.as_str(), source.format), (url, format));
        }
        for text in [
            "",
            "a.example/list",
            "ftp://a.example/",
            "file:///etc/hosts",
            "https://",
            "https://user@a.example/",
            "https://:secret@a.example/",
            "adblock=https://a.example/",
        ] {
            assert_eq!(text.parse::<Source>(), Err(InvalidSource), "{text:?}");
        }
    }

    /// The hashes are what `printf %s /x?y=z | sha256sum` says, as documented.
    #[test]
    fn a_label_names_the_server_but_not_the_rest() {
        for (url, label) in [
            ("https://a.example", "https://a.example#8a5edab2"),
            ("https://a.example:443/#x", "https://a.example#8a5edab2"),
            ("http://[::1]:81/", "http://[::1]:81#8a5edab2"),
            ("https://a.example/x?y=z", "https://a.example#ac5b1f14"),
            (
                "domains=https://a.example/x?y=y",
                "https://a.example#0d82d124",
            ),
        ] {
            assert_eq!(url.parse::<Source>().unwrap().label(), label);
        }
    }

    #[test]
    fn every_list_that_matches_is_named_in_order() {
        let lists = Blocklists::with_content(&[
            ("https://1.example/", "0.0.0.0 ads.test\n"),
            ("https://2.example/", "ads.test\n"),
            ("https://3.example/", "other.test\n"),
        ]);
        let ids = |name: &str| -> Vec<String> {
            let found = lists.matching(&name.parse().unwrap());
            found.iter().map(|id| id.to_string()).collect()
        };
        assert_eq!(
            ids("ads.test."),
            ["https://1.example#8a5edab2", "https://2.example#8a5edab2"]
        );
        assert_eq!(ids("www.ads.test."), ["https://2.example#8a5edab2"]);
        assert!(ids("test.").is_empty());
    }

    #[test]
    fn a_list_without_a_copy_has_no_age_and_blocks_nothing() {
        let lists = Blocklists::new(vec!["https://1.example/".parse().unwrap()]);
        assert!(lists.matching(&"ads.test.".parse().unwrap()).is_empty());
        let [status] = &lists.status()[..] else {
            panic!("one list")
        };
        assert_eq!((status.names, status.age, status.last), (0, None, None));
        lists.note_attempt(0, FetchResult::Refused);
        let status = lists.status().remove(0);
        assert_eq!(status.last, Some(FetchResult::Refused));
        assert_eq!(status.attempts[3], (FetchResult::Refused, 1));
        assert_eq!(status.attempts[0], (FetchResult::Updated, 0));
    }
}
