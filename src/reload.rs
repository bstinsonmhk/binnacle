//! Puts the seed file to use, at the start and whenever it changes.
//!
//! A new configuration is built completely before anything changes. Then the zones, the
//! allows and the blocklists are swapped at once, so every query sees the old ones or the
//! new ones. If anything is wrong with a file, nothing changes at all.
//!
//! Changes made while running stay on top of a new file, see [`crate::runtime`].

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};

use tokio::{
    task::JoinSet,
    time::{Instant, MissedTickBehavior},
};

use crate::{
    block::{Blocklists, Fetcher, LiveLists},
    config::{CacheConfig, Config, Effective},
    metrics::{Metrics, SeedMetrics},
    pipeline::{Pipeline, Stages},
    runtime::{Base, Runtime},
    seed::{
        Seed,
        watch::{self, Changes, INTERVAL, LastGood, Step},
    },
    zone::Zones,
};

/// The configuration that the server starts with.
pub struct Initial {
    config: Config,
    file: Option<File>,
    base: Base,
    lists: LiveLists,
}

/// The seed file and what is known about it.
struct File {
    path: PathBuf,
    saved: Option<LastGood>,
    changes: Changes,
    in_use: Option<Seed>,
    /// Whether the file itself was good at the start, not only the copy of an earlier one.
    good: bool,
}

impl Initial {
    /// Reads the seed file and the saved copies. This reads files and computes, so it
    /// must not run on a thread that serves queries.
    ///
    /// A broken file does not stop the server, because Kubernetes would start it again
    /// and again while nobody at home can look up a name.
    pub fn load(config: Config) -> Self {
        let state = config.state_dir.as_deref();
        let file = config.seed.as_deref().map(|path| File::open(path, state));
        let seed = file.as_ref().and_then(|file| file.in_use.as_ref());
        let effective = Effective::new(&config, seed);
        effective.log();
        if effective.sources.is_empty() {
            tracing::info!("no blocklists are configured, so nothing is blocked");
        } else if state.is_none() {
            tracing::warn!(
                "there is no --state-dir, so blocklists are kept in memory only; after a restart \
                 nothing is blocked until they are downloaded again"
            );
        }
        let blocking = &config.blocking;
        let mut lists = LiveLists::new(blocking.refresh.clone(), blocking.fetch.max_bytes, state);
        let base = Base {
            zones: zones(seed),
            lists: lists.replace(&effective.sources),
            effective,
        };
        Self {
            config,
            file,
            base,
            lists,
        }
    }

    /// The first three stages of the pipeline.
    pub fn stages(&self) -> Stages {
        self.base.stages()
    }

    /// What the flags, the variables and the seed file say together.
    pub fn effective(&self) -> &Effective {
        &self.base.effective
    }

    /// The blocklists, for the metrics.
    pub fn blocklists(&self) -> Arc<Blocklists> {
        Arc::clone(&self.base.lists)
    }

    /// Registers the metrics of the seed file, if there is one.
    pub fn register(&self, metrics: &mut Metrics) -> Option<SeedMetrics> {
        let file = self.file.as_ref()?;
        let metrics = SeedMetrics::new(metrics.registry_mut());
        if let Some(seed) = &file.in_use {
            metrics.in_use(seed);
        }
        metrics.count(file.good);
        Some(metrics)
    }

    /// Begins to refresh the blocklists and to watch the seed file. Both stop when the
    /// result is dropped. The pipeline has to use [`Self::stages`].
    pub fn start(
        mut self,
        pipeline: Arc<Pipeline>,
        metrics: Arc<Metrics>,
        seed_metrics: Option<SeedMetrics>,
        fetcher: Fetcher,
    ) -> Running {
        let fetcher = Arc::new(fetcher);
        self.lists.refresh(&fetcher);
        let cache = self.base.effective.cache;
        let runtime = Arc::new(Runtime::new(pipeline, self.base));
        let mut task = JoinSet::new();
        let (Some(file), Some(seed_metrics)) = (self.file, seed_metrics) else {
            return Running {
                runtime,
                _lists: Some(self.lists),
                _task: task,
            };
        };
        let reloader = Reloader {
            config: self.config,
            file,
            started_with: cache,
            cache,
            lists: self.lists,
            fetcher,
            runtime: Arc::clone(&runtime),
            metrics,
            seed_metrics,
        };
        task.spawn(watch(reloader));
        Running {
            runtime,
            _lists: None,
            _task: task,
        }
    }
}

/// The work in the background.
pub struct Running {
    runtime: Arc<Runtime>,
    _lists: Option<LiveLists>,
    _task: JoinSet<()>,
}

impl Running {
    /// Where settings can be changed while the server runs.
    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }
}

impl File {
    fn open(path: &Path, state: Option<&Path>) -> Self {
        let saved = state.map(LastGood::new);
        if saved.is_none() {
            tracing::warn!(
                "there is no --state-dir, so no copy of the seed file is kept; if the file is \
                 broken when this server starts, it starts without one"
            );
        }
        let reading = watch::read(path);
        let mut good = true;
        let in_use = match watch::parse(&reading, path) {
            // It is saved when a second reading is the same. Until then it may be half of
            // a file, which must not replace a better copy.
            Ok(seed) => Some(seed),
            Err(error) => {
                good = false;
                report(&error);
                instead(saved.as_ref())
            }
        };
        if let Some(seed) = &in_use {
            announce(seed, None);
        }
        Self {
            path: path.to_owned(),
            saved,
            changes: Changes::after(reading),
            in_use,
            good,
        }
    }
}

/// What to use at the start if the seed file is broken.
fn instead(saved: Option<&LastGood>) -> Option<Seed> {
    match saved.and_then(LastGood::load) {
        Some(Ok(seed)) => {
            tracing::error!(
                hash = &**seed.hash(),
                "the seed file cannot be used, so the last good copy of it is"
            );
            return Some(seed);
        }
        Some(Err(error)) => {
            tracing::error!("the last good copy of the seed file cannot be used either: {error}");
        }
        None => {}
    }
    tracing::error!(
        "STARTING WITHOUT A SEED FILE: it cannot be used, and there is no good copy of an \
         earlier one. There are no local names, and only what flags and variables name is \
         blocked, until the file is corrected"
    );
    None
}

struct Reloader {
    config: Config,
    file: File,
    /// The settings of the cache that is running.
    started_with: CacheConfig,
    /// What the seed file in use makes of them.
    cache: CacheConfig,
    lists: LiveLists,
    fetcher: Arc<Fetcher>,
    runtime: Arc<Runtime>,
    metrics: Arc<Metrics>,
    seed_metrics: SeedMetrics,
}

async fn watch(reloader: Reloader) {
    let reloader = Arc::new(Mutex::new(reloader));
    // The first reading was just now.
    let mut ticks = tokio::time::interval_at(Instant::now() + INTERVAL, INTERVAL);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        let reloader = Arc::clone(&reloader);
        // Away from the threads that serve queries.
        let done = tokio::task::spawn_blocking(move || {
            let mut reloader = reloader.lock().unwrap_or_else(PoisonError::into_inner);
            reloader.look();
        });
        if let Err(error) = done.await {
            tracing::error!(%error, "internal error while reading the seed file");
        }
    }
}

impl Reloader {
    /// Reads the file once and deals with a change.
    fn look(&mut self) {
        self.lists.tidy();
        let path = &self.file.path;
        let reading = match self.file.changes.next(watch::read(path)) {
            Step::Wait => return,
            Step::Confirmed(reading) => {
                if let Ok(content) = reading
                    && self.file.good
                {
                    save(self.file.saved.as_ref(), content);
                }
                return;
            }
            Step::Changed(reading) => reading,
        };
        let seed = match watch::parse(reading, path) {
            Ok(seed) => seed,
            Err(error) => {
                report(&error);
                tracing::error!("the seed file was not loaded; the settings before stay in use");
                self.seed_metrics.count(false);
                return;
            }
        };
        let content = reading.clone().unwrap_or_default();
        if self.file.in_use.as_ref() == Some(&seed) {
            tracing::info!(
                hash = &**seed.hash(),
                "the seed file has changed, but still says the same"
            );
        } else {
            self.apply(seed);
        }
        save(self.file.saved.as_ref(), &content);
        // Last, so that whoever sees them can rely on all the rest.
        self.seed_metrics.count(true);
    }

    fn apply(&mut self, seed: Seed) {
        let effective = Effective::new(&self.config, Some(&seed));
        let blocklists = self.lists.replace(&effective.sources);
        self.runtime.rebase(Base {
            zones: zones(Some(&seed)),
            effective: effective.clone(),
            lists: Arc::clone(&blocklists),
        });
        self.lists.refresh(&self.fetcher);
        self.metrics.watch_blocklists(blocklists);

        announce(&seed, self.file.in_use.as_ref());
        effective.log();
        let needs_restart = effective.cache != self.started_with;
        if needs_restart && effective.cache != self.cache {
            tracing::warn!(
                "the settings under \"resolver\" have changed; they have an effect after a \
                 restart only"
            );
        }
        self.seed_metrics.needs_restart(needs_restart);
        self.seed_metrics.in_use(&seed);
        self.cache = effective.cache;
        self.file.in_use = Some(seed);
    }
}

/// The local zones of a seed file, or those that exist without one.
fn zones(seed: Option<&Seed>) -> Arc<Zones> {
    Arc::new(seed.map_or_else(Zones::without_seed, Zones::new))
}

/// Logs each problem on a line of its own.
fn report(error: &str) {
    for line in error.lines() {
        tracing::error!("seed file: {line}");
    }
}

/// Says what is in the file, and how much there was before: a file that lost half of its
/// records can be a mistake although every line in it is right.
fn announce(seed: &Seed, before: Option<&Seed>) {
    let show = |count: fn(&Seed) -> usize| {
        let now = count(seed);
        match before.map(count) {
            Some(before) => format!("{now} (before: {before})"),
            None => now.to_string(),
        }
    };
    tracing::info!(
        hash = &**seed.hash(),
        zones = show(|seed| seed.zones().len()),
        records = show(Seed::records),
        allows = show(|seed| seed.allow().len()),
        private_answers = show(|seed| seed.private_answers().len()),
        blocklists = show(|seed| seed.blocklists().len()),
        "loaded the seed file"
    );
    for rule in seed.rules() {
        tracing::info!("seed file: {rule}");
    }
    for warning in seed.warnings() {
        tracing::warn!("seed file: {warning}");
    }
}

fn save(saved: Option<&LastGood>, content: &[u8]) {
    if let Some(Err(error)) = saved.map(|saved| saved.save(content)) {
        tracing::warn!(
            %error,
            "cannot keep a copy of the seed file; if the file is broken at the next start, an \
             older copy will be used, or none"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use hickory_proto::rr::{DNSClass, RData, RecordType};

    use super::*;
    use crate::{
        block::testing::{Directory, Names},
        config::{Invocation, load},
        dns::{DnssecStatus, QueryFlags, Question},
        pipeline::{QueryContext, Transport},
        runtime::{Change, Done},
    };

    /// The TTL of the refusal of a private address, which is that of blocked answers.
    async fn ttl_seen(pipeline: &Pipeline) -> u32 {
        let question = Question {
            name: "rebind.example.".parse().unwrap(),
            record_type: RecordType::A,
            class: DNSClass::IN,
        };
        let client = "127.0.0.1".parse().unwrap();
        let context = QueryContext::new(client, Transport::Udp, question, QueryFlags::default());
        let (reply, _) = pipeline.run(context).await;
        match &reply.authorities[0].data {
            RData::SOA(_) => reply.authorities[0].ttl,
            other => panic!("expected an SOA record, got {other}"),
        }
    }

    /// The whole way: a real file, and the task that watches it.
    #[tokio::test]
    async fn an_override_outlives_other_seed_files_and_ends_with_one_that_says_the_same() {
        let directory = Directory::new();
        let path = directory.path().join("seed.yaml");
        let write = |ttl: u32, note: &str| {
            let new = directory.path().join("new");
            let text = format!("version: 1\nallow: [{{name: {note}}}]\nblocking: {{ttl: {ttl}}}\n");
            fs::write(&new, text).unwrap();
            fs::rename(new, &path).unwrap();
        };
        write(10, "first.example");
        let args = [format!("--seed={}", path.display())];
        let Ok(Invocation::Run(config)) = load(args, |_| None::<String>) else {
            panic!("expected a configuration")
        };
        let answers = Names::default()
            .with("rebind.example", DnssecStatus::Insecure, &["10.0.0.1"])
            .resolver();
        let fetcher = Fetcher::new(config.blocking.fetch.clone(), answers.clone()).unwrap();
        let initial = Initial::load(config);
        let mut metrics = Metrics::new(answers.clone()).with_blocklists(initial.blocklists());
        let seed_metrics = initial.register(&mut metrics);
        let pipeline = Arc::new(Pipeline::with_stages(answers, initial.stages()));
        let running = initial.start(
            Arc::clone(&pipeline),
            Arc::new(metrics),
            seed_metrics,
            fetcher,
        );
        let runtime = running.runtime();
        let loaded = async |note: &str| {
            let rule = note.parse().unwrap();
            for _ in 0..600 {
                if runtime.effective().allow.contains(&rule) {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            panic!("the file with {note} was not loaded in 30 seconds");
        };

        assert_eq!(ttl_seen(&pipeline).await, 10);
        assert_eq!(
            runtime.set(Change::BlockTtl(20), "me"),
            Ok(Done::Overridden)
        );
        assert_eq!(ttl_seen(&pipeline).await, 20);

        write(30, "second.example");
        loaded("second.example").await;
        assert_eq!(ttl_seen(&pipeline).await, 20);
        assert_eq!(runtime.overrides().len(), 1);

        write(20, "third.example");
        loaded("third.example").await;
        assert_eq!(ttl_seen(&pipeline).await, 20);
        assert!(runtime.overrides().is_empty());

        // From now on, Git decides again.
        write(40, "fourth.example");
        loaded("fourth.example").await;
        assert_eq!(ttl_seen(&pipeline).await, 40);
    }
}
