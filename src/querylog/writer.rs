//! The thread that owns the database.

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use super::{
    Event, Run,
    clock::Clock,
    metrics::LogMetrics,
    schema::{self, StoreError},
    store::{Files, Limits, Store},
    worker::{self, Intake, Queue, Worker},
};

/// The most queries to store in one transaction.
const BATCH_ROWS: usize = 1000;

/// How long a query may wait for its batch to fill. Each batch rewrites a handful
/// of 4 KiB pages however few queries it has, so shorter waits cost an SD card more.
/// This is also what a crash can lose, and how old the newest query in the log is.
const BATCH_TIME: Duration = Duration::from_secs(5);

/// How often to look for old queries and update the gauges when nothing happens.
const TICK: Duration = Duration::from_secs(10);

/// How long to wait after a failure. Doubles up to the second value, which is
/// therefore how long the log may stay off once there is space on the disk again.
const RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);

/// How often to say in the log that queries are being dropped.
const DROP_NOTICE: Duration = Duration::from_secs(60);

/// What the thread needs to know.
pub struct Settings {
    /// The database file.
    pub path: PathBuf,
    /// How much to keep.
    pub limits: Limits,
    /// Whether to shorten client addresses.
    pub anonymise: bool,
    /// Who is writing.
    pub run: Run,
}

/// Starts the thread.
pub fn start(
    settings: Settings,
    metrics: LogMetrics,
    capacity: usize,
) -> io::Result<(Queue, Worker)> {
    let dropped = metrics.dropped.clone();
    worker::spawn("query-log", capacity, dropped, move |intake| {
        // Also if the thread panics.
        let _down = Down(metrics.clone());
        Writer::new(settings, metrics).run(intake);
    })
}

/// Reports the log as not working once the thread ends.
struct Down(LogMetrics);

impl Drop for Down {
    fn drop(&mut self) {
        self.0.up.set(0);
    }
}

struct Writer {
    settings: Settings,
    /// Outlives the store, which is opened anew after every failure.
    clock: Clock,
    metrics: LogMetrics,
    /// `None` until it could be opened, and again after a failure.
    store: Option<Store>,
    /// Taken from the queue and not stored yet. Kept after a failure, to try again.
    batch: Vec<Arc<Event>>,
    /// In a row.
    failures: u32,
    /// Whether there is no room for new queries. The batch then waits, the queue fills
    /// up, and what does not fit into it is dropped and counted.
    full: bool,
    reported_drops: u64,
    next_notice: Instant,
}

impl Writer {
    fn new(settings: Settings, metrics: LogMetrics) -> Self {
        Self {
            clock: Clock::new(&settings.path),
            settings,
            metrics,
            store: None,
            batch: Vec::new(),
            failures: 0,
            full: false,
            reported_drops: 0,
            next_notice: Instant::now(),
        }
    }

    fn run(mut self, intake: &Intake) {
        // Before the first query, so that a problem shows at startup.
        let mut again = self.round(intake, true);
        let mut tick = Instant::now() + TICK;
        // When to store the batch, if it is not empty.
        let mut due = None;
        while !intake.stopping() {
            // With work left, take only what is there already.
            let until = if again {
                Instant::now()
            } else {
                due.unwrap_or(tick)
            };
            intake.collect(&mut self.batch, BATCH_ROWS, until);
            let now = Instant::now();
            if !self.batch.is_empty() && due.is_none() {
                due = Some(now + BATCH_TIME);
            }
            let write = self.batch.len() >= BATCH_ROWS
                || self.failures > 0
                || due.is_some_and(|due| due <= now);
            if write || again || tick <= now {
                again = self.round(intake, write);
                if self.batch.is_empty() {
                    due = None;
                }
                tick = Instant::now() + TICK;
            }
        }
        self.finish(intake);
    }

    /// Stores what is left. Gives up at the first failure, because there is no time
    /// to wait for better days.
    fn finish(mut self, intake: &Intake) {
        loop {
            intake.take(&mut self.batch, BATCH_ROWS);
            if self.batch.is_empty() {
                return;
            }
            let written = if self.full { Ok(()) } else { self.write() };
            match written.and_then(|()| self.maintain()) {
                Ok(more) if self.full && !more => break,
                Ok(_) => {}
                Err(error) => {
                    self.failed(&error);
                    break;
                }
            }
        }
        self.metrics.dropped.inc_by(self.batch.len() as u64);
        tracing::warn!("the last queries could not be written to the query log");
    }

    /// Stores the batch if asked to, and deletes some old queries. Returns whether
    /// to come back at once. After a failure, waits before it returns.
    fn round(&mut self, intake: &Intake, write: bool) -> bool {
        let result = if write && !self.full {
            self.write()
        } else {
            Ok(())
        };
        let error = match result.and_then(|()| self.maintain()) {
            Ok(more) => {
                self.worked();
                if self.full && !more {
                    // Only a reader can be in the way.
                    intake.sleep(Instant::now() + RETRY);
                    return true;
                }
                return more;
            }
            Err(error) => error,
        };
        self.failed(&error);
        if error.is_corrupt() && self.set_aside() && self.failures == 1 {
            // Nothing to wait for.
            return true;
        }
        intake.sleep(Instant::now() + retry_delay(self.failures));
        true
    }

    /// Stores the batch. Keeps it if that fails for a reason that may pass.
    fn write(&mut self) -> Result<(), StoreError> {
        let store = open(&mut self.store, &self.settings.path)?;
        if self.batch.is_empty() {
            return Ok(());
        }
        let started = Instant::now();
        let result = store.write(&self.settings.run, &self.batch, self.settings.anonymise);
        match &result {
            Ok(()) => {
                let took = started.elapsed().as_secs_f64();
                self.metrics.batch_duration.observe(took);
                self.metrics.written.inc_by(self.batch.len() as u64);
                self.batch.clear();
            }
            // It would fail for ever, and hold up all that come after.
            Err(error) if !error.may_pass() => {
                self.metrics.dropped.inc_by(self.batch.len() as u64);
                self.batch.clear();
            }
            Err(_) => {}
        }
        result
    }

    /// Deletes some old queries and updates the gauges. Returns whether there are
    /// more to delete.
    fn maintain(&mut self) -> Result<bool, StoreError> {
        match self.store.as_ref().map(|store| (store.files(), store)) {
            Some((Files::Gone, _)) => {
                tracing::warn!("the query log was deleted while it was in use; starting a new one");
                self.store = None;
            }
            // Somebody deletes the files one by one, and we started a new log in
            // between. What is in the lost write-ahead log can still be saved.
            Some((Files::Detached, store)) => {
                if !store.checkpoint()? {
                    // Not while somebody reads it. Until then, add nothing to a file
                    // that has no name, and whose size we cannot see.
                    self.full = true;
                    return Ok(false);
                }
                tracing::warn!("a file beside the query log was deleted; opening the log again");
                self.store = None;
            }
            Some((Files::Intact, _)) | None => {}
        }
        let store = open(&mut self.store, &self.settings.path)?;
        let now = SystemTime::now();
        let trust = self.clock.trusts(now, Instant::now());
        let done = store.maintain(now, trust, &self.settings.limits)?;
        self.full = done.full;
        if let Some((reason, rows)) = done.pruned {
            self.metrics.prune(reason, rows);
        }
        let usage = store.usage()?;
        let gauge = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
        self.metrics.size.set(gauge(usage.file_bytes));
        let age = usage
            .oldest
            .and_then(|oldest| now.duration_since(oldest).ok())
            .unwrap_or_default();
        self.metrics.oldest_age.set(gauge(age.as_secs()));
        Ok(done.more)
    }

    /// Takes note that the log could be used, and says what is missing from it.
    fn worked(&mut self) {
        self.metrics.up.set(1);
        let dropped = self.metrics.dropped.get();
        let missing = dropped - self.reported_drops;
        if self.failures > 0 {
            tracing::info!(dropped = missing, "the query log works again");
        } else if missing > 0 && Instant::now() >= self.next_notice {
            tracing::warn!(
                dropped = missing,
                "the query log cannot keep up; some queries are missing from it"
            );
        } else {
            return;
        }
        self.failures = 0;
        self.reported_drops = dropped;
        self.next_notice = Instant::now() + DROP_NOTICE;
    }

    /// Takes note that it could not. Says so in the log once, not at every attempt.
    fn failed(&mut self, error: &StoreError) {
        // Closing rolls back whatever was half done. The next attempt starts anew.
        self.store = None;
        self.failures = self.failures.saturating_add(1);
        self.metrics.errors.inc();
        self.metrics.up.set(0);
        if self.failures == 1 {
            tracing::error!(
                %error,
                path = %self.settings.path.display(),
                "cannot use the query log; DNS goes on without it, and it is tried again"
            );
        } else {
            tracing::debug!(%error, attempt = self.failures, "still cannot use the query log");
        }
    }

    /// Moves a damaged file away. Returns whether that worked.
    fn set_aside(&self) -> bool {
        match schema::set_aside(&self.settings.path) {
            Ok(aside) => {
                tracing::error!(
                    moved_to = %aside.display(),
                    "the query log was damaged and moved away; a new one starts empty"
                );
                true
            }
            Err(error) => {
                tracing::error!(%error, "cannot move the damaged query log away");
                false
            }
        }
    }
}

/// How long to wait after this many failures in a row.
fn retry_delay(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    RETRY.saturating_mul(1 << doublings).min(MAX_RETRY)
}

/// The open database. A function rather than a method, because it must not borrow
/// all of the writer.
fn open<'s>(store: &'s mut Option<Store>, path: &Path) -> Result<&'s mut Store, StoreError> {
    match store {
        Some(store) => Ok(store),
        None => Ok(store.insert(Store::open(path)?)),
    }
}

#[cfg(test)]
mod tests;
