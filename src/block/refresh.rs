//! Loads saved lists at the start, and keeps all lists up to date.

use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
    path::Path,
    sync::{Arc, PoisonError, atomic::Ordering::Relaxed},
    time::{Duration, SystemTime},
};

use tokio::{sync::OwnedSemaphorePermit, task::JoinSet};

use super::{
    Blocklists, FetchResult, Fetcher, List,
    fetch::{FetchError, Fetched, Validators},
    parse::{ParseError, Parsed, parse},
    saved::SavedCopies,
};

/// How long to wait after a first failure. Doubles each time, up to
/// [`LONGEST_RETRY`]. Short, because at the start the network may be a moment
/// away.
const FIRST_RETRY: Duration = Duration::from_secs(10);

/// How often in a row a server has to send a version that is too small before we
/// believe it. Otherwise a version that somebody padded with names would stay for
/// good, because the honest one looks shrunken beside it.
const SMALLER_SEEN: u32 = 3;

/// The longest wait after a failure.
const LONGEST_RETRY: Duration = Duration::from_secs(3600);

/// When to refresh lists and what to accept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshPolicy {
    /// How often to ask for changes. Varied by up to a tenth, so that many
    /// instances do not ask at the same moment.
    pub every: Duration,
    /// The largest list, in names.
    pub max_names: usize,
    /// How large a new version must be, in per cent of the names in use, to
    /// replace them. 0 accepts any size.
    pub min_percent: u8,
}

/// Why a list was not refreshed.
#[derive(Debug, thiserror::Error)]
enum RefreshError {
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error(
        "it shrank from {before} to {after} names, which looks like a mistake; it is accepted if \
         the server still sends it on {left} more refreshes in a row, or at once after a restart \
         with a lower --blocklist-min-percent"
    )]
    Shrunken {
        before: usize,
        after: usize,
        left: u32,
    },
    /// Reading the list panicked, which it never should.
    #[error("internal error: {0}")]
    Internal(String),
}

impl RefreshError {
    fn result(&self) -> FetchResult {
        match self {
            Self::Fetch(FetchError::TooLarge(_) | FetchError::Compressed)
            | Self::Parse(_)
            | Self::Shrunken { .. } => FetchResult::Refused,
            Self::Fetch(_) | Self::Internal(_) => FetchResult::Failed,
        }
    }
}

/// Versions in a row that were refused because they are too small, and similar to
/// each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Smaller {
    seen: u32,
    /// The least and the most names among them.
    least: usize,
    most: usize,
}

impl Smaller {
    /// Adds a version, or starts again if it is not similar to all others.
    fn with(previous: Option<Self>, names: usize, min_percent: u8) -> Self {
        let alone = Self {
            seen: 1,
            least: names,
            most: names,
        };
        let Some(previous) = previous else {
            return alone;
        };
        let least = previous.least.min(names);
        let most = previous.most.max(names);
        if is_too_small(most, least, min_percent) {
            return alone;
        }
        Self {
            seen: previous.seen + 1,
            least,
            most,
        }
    }
}

/// Keeps [`Blocklists`] up to date.
pub struct Refresher {
    lists: Arc<Blocklists>,
    policy: RefreshPolicy,
    max_bytes: usize,
    saved: Option<SavedCopies>,
    /// For each list, what to ask its server for changes with.
    known: Vec<Option<Validators>>,
}

impl Refresher {
    /// Prepares to refresh `lists`. Copies are kept below `state`, or not at all.
    pub fn new(
        lists: Arc<Blocklists>,
        policy: RefreshPolicy,
        max_bytes: usize,
        state: Option<&Path>,
    ) -> Self {
        let known = vec![None; lists.lists.len()];
        Self {
            lists,
            policy,
            max_bytes,
            saved: state.map(SavedCopies::new),
            known,
        }
    }

    /// Reads the saved copies. Call it before answering queries, so that a restart
    /// does not leave a moment in which nothing is blocked. It reads files and
    /// computes, so it must not run on a thread that serves queries.
    pub fn load_saved(&mut self) {
        if let Some(Err(error)) = self.saved.as_ref().map(SavedCopies::make_private) {
            tracing::warn!(
                %error,
                "cannot keep other users from reading the saved copies of the blocklists"
            );
        }
        for (list, known) in self.lists.lists.iter().zip(&mut self.known) {
            let id = &*list.id;
            let copy = match self
                .saved
                .as_ref()
                .map(|saved| saved.load(list.source.url.as_str(), self.max_bytes))
            {
                Some(Ok(Some(copy))) => copy,
                Some(Err(error)) => {
                    tracing::warn!(list = id, %error, "cannot use the saved copy of a blocklist");
                    warn_not_blocking(id);
                    continue;
                }
                Some(Ok(None)) | None => {
                    warn_not_blocking(id);
                    continue;
                }
            };
            let parsed = parse(
                &copy.body,
                list.source.format,
                self.policy.max_names,
                &self.lists.keys,
            );
            match parsed {
                Ok(parsed) => {
                    let age = copy.confirmed.elapsed().unwrap_or_default();
                    tracing::info!(
                        list = id,
                        names = parsed.names.len(),
                        age_hours = age.as_secs() / 3600,
                        "loaded the saved copy of a blocklist"
                    );
                    list.replace(parsed, copy.confirmed);
                    *known = Some(copy.validators);
                }
                Err(error) => {
                    tracing::warn!(list = id, %error, "cannot use the saved copy of a blocklist");
                    warn_not_blocking(id);
                }
            }
        }
    }

    /// Downloads every list now and then on schedule, until the returned set is
    /// dropped.
    pub fn start(self, fetcher: Arc<Fetcher>) -> JoinSet<()> {
        let shared = Arc::new(Shared {
            lists: self.lists,
            policy: self.policy,
            saved: self.saved,
            fetcher,
        });
        let mut tasks = JoinSet::new();
        for (index, known) in self.known.into_iter().enumerate() {
            let shared = Arc::clone(&shared);
            tasks.spawn(async move { shared.keep_fresh(index, known).await });
        }
        tasks
    }
}

fn warn_not_blocking(id: &str) {
    tracing::warn!(
        list = id,
        "there is no copy of this blocklist yet; its names are not blocked until it is downloaded"
    );
}

/// What the tasks of all lists use.
struct Shared {
    lists: Arc<Blocklists>,
    policy: RefreshPolicy,
    saved: Option<SavedCopies>,
    fetcher: Arc<Fetcher>,
}

impl Shared {
    async fn keep_fresh(self: Arc<Self>, index: usize, mut known: Option<Validators>) {
        let Some(list) = self.lists.lists.get(index) else {
            return;
        };
        let mut failures = 0;
        loop {
            let result = self.refresh(index, list, &mut known).await;
            let wait = match &result {
                Ok(_) => self.policy.every,
                Err(error) => match error.result() {
                    // Asking again soon would download the same thing.
                    FetchResult::Refused => self.policy.every,
                    _ => retry_after(failures).min(self.policy.every),
                },
            };
            let wait = vary(wait, random());
            match result {
                Ok(result) => {
                    failures = 0;
                    list.record(result);
                }
                Err(error) => {
                    failures += 1;
                    list.record(error.result());
                    report(list, &error, wait);
                }
            }
            tokio::time::sleep(wait).await;
        }
    }

    /// Asks for one list once.
    async fn refresh(
        self: &Arc<Self>,
        index: usize,
        list: &List,
        known: &mut Option<Validators>,
    ) -> Result<FetchResult, RefreshError> {
        let fetched = self.fetcher.fetch(&list.source.url, known.as_ref()).await;
        let fetched = fetched.map_err(RefreshError::from).inspect_err(|error| {
            // The server sent something else, so the row of smaller versions ends.
            if error.result() == FetchResult::Refused {
                list.set_smaller(None);
            }
        })?;
        let (bytes, validators, place) = match fetched {
            Fetched::NotModified => {
                list.confirm(SystemTime::now());
                list.set_smaller(None);
                self.blocking(index, |list, saved| {
                    if let Some(Err(error)) = saved.map(|saved| saved.confirm(list.source.url.as_str())) {
                        tracing::warn!(list = &*list.id, %error, "cannot note the age of a blocklist");
                    }
                })
                .await?;
                tracing::debug!(list = &*list.id, "a blocklist has not changed");
                return Ok(FetchResult::NotModified);
            }
            Fetched::Body {
                bytes,
                validators,
                place,
            } => (bytes, validators, place),
        };
        let accepted = self.accept(index, bytes, validators, place).await?;
        if let Err(RefreshError::Parse(_)) = &accepted {
            list.set_smaller(None);
        }
        *known = accepted?;
        Ok(FetchResult::Updated)
    }

    /// Reads a downloaded list, puts it to use and saves it. Returns what to ask for
    /// changes with. That is nothing if the list could not be saved: the next
    /// refresh then downloads it again. Otherwise the server would only confirm it
    /// from now on, and we would take that to be about the older copy on the disk.
    async fn accept(
        self: &Arc<Self>,
        index: usize,
        bytes: Vec<u8>,
        validators: Validators,
        place: OwnedSemaphorePermit,
    ) -> Result<Result<Option<Validators>, RefreshError>, RefreshError> {
        let shared = Arc::clone(self);
        self.blocking(index, move |list, saved| {
            // Until the text is gone, even if nobody waits for this any more.
            // Declared first and so dropped last.
            let _place = place;
            let bytes = bytes;
            let RefreshPolicy {
                max_names,
                min_percent,
                ..
            } = shared.policy;
            let parsed = parse(&bytes, list.source.format, max_names, &shared.lists.keys)?;
            let before = list
                .current
                .load()
                .as_ref()
                .map_or(0, |current| current.names.len());
            check_size(list, before, parsed.names.len(), min_percent)?;
            announce(list, before, &parsed);
            list.replace(parsed, SystemTime::now());
            // In use already: a full disk should not stop a list from working.
            let url = list.source.url.as_str();
            if let Some(Err(error)) = saved.map(|saved| saved.save(url, &bytes, &validators)) {
                tracing::warn!(
                    list = &*list.id,
                    %error,
                    "cannot save a blocklist; after a restart an older copy will be used, or none"
                );
                return Ok(None);
            }
            Ok(Some(validators))
        })
        .await
    }

    /// Runs something that computes or uses the disk away from the threads that
    /// serve queries.
    async fn blocking<T: Send + 'static>(
        self: &Arc<Self>,
        index: usize,
        work: impl FnOnce(&List, Option<&SavedCopies>) -> T + Send + 'static,
    ) -> Result<T, RefreshError> {
        let shared = Arc::clone(self);
        let done = tokio::task::spawn_blocking(move || {
            let list = shared.lists.lists.get(index)?;
            Some(work(list, shared.saved.as_ref()))
        });
        match done.await {
            Ok(Some(result)) => Ok(result),
            Ok(None) => Err(RefreshError::Internal("no such list".to_owned())),
            Err(error) => Err(RefreshError::Internal(error.to_string())),
        }
    }
}

fn is_too_small(before: usize, after: usize, min_percent: u8) -> bool {
    (after as u128 * 100) < before as u128 * u128::from(min_percent)
}

/// Refuses a version that lost too many names, unless the server insists on it.
/// That happens when a server sends half a file or a notice in place of the list.
fn check_size(
    list: &List,
    before: usize,
    after: usize,
    min_percent: u8,
) -> Result<(), RefreshError> {
    if is_too_small(before, after, min_percent) {
        let smaller = Smaller::with(list.smaller(), after, min_percent);
        let left = SMALLER_SEEN.saturating_sub(smaller.seen);
        if left > 0 {
            list.set_smaller(Some(smaller));
            return Err(RefreshError::Shrunken {
                before,
                after,
                left,
            });
        }
        tracing::warn!(
            list = &*list.id,
            before,
            after,
            "a blocklist has shrunk, and the server keeps sending it like that, so it is accepted"
        );
    }
    list.set_smaller(None);
    Ok(())
}

impl List {
    fn smaller(&self) -> Option<Smaller> {
        *self.smaller.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_smaller(&self, smaller: Option<Smaller>) {
        *self.smaller.lock().unwrap_or_else(PoisonError::into_inner) = smaller;
    }
}

fn announce(list: &List, before: usize, parsed: &Parsed) {
    let names = parsed.names.len();
    let rejected = parsed.rejected;
    tracing::info!(
        list = &*list.id,
        names,
        rejected,
        subdomains = parsed.names.matches_subdomains(),
        "a blocklist was updated"
    );
    if before > 0 && names > before.saturating_mul(2) {
        list.doubled.fetch_add(1, Relaxed);
        tracing::warn!(
            list = &*list.id,
            before,
            after = names,
            "this blocklist has more than doubled; if names are blocked that should not be, \
             its server may have been attacked"
        );
    }
    if rejected > names as u64 {
        tracing::warn!(
            list = &*list.id,
            "most of this blocklist makes no sense; is it a hosts file or a list of domains?"
        );
    }
}

fn report(list: &List, error: &RefreshError, wait: Duration) {
    let next_attempt_seconds = wait.as_secs();
    match list.status().age {
        Some(age) => tracing::warn!(
            list = &*list.id,
            %error,
            next_attempt_seconds,
            age_hours = age.as_secs() / 3600,
            "cannot refresh a blocklist; the last good copy stays in use"
        ),
        None => tracing::warn!(
            list = &*list.id,
            %error,
            next_attempt_seconds,
            "cannot download a blocklist, and there is no copy; its names are NOT blocked"
        ),
    }
}

fn retry_after(failures: u32) -> Duration {
    FIRST_RETRY
        .saturating_mul(2_u32.saturating_pow(failures))
        .min(LONGEST_RETRY)
}

/// Changes a wait by up to a tenth either way.
fn vary(wait: Duration, random: u64) -> Duration {
    let thousandths = u32::try_from(900 + random % 201).unwrap_or(1000);
    wait * thousandths / 1000
}

/// Good enough to spread requests. The keys of the hasher are random.
fn random() -> u64 {
    RandomState::new().build_hasher().finish()
}

#[cfg(test)]
mod tests;
