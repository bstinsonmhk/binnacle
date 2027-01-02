//! Writing to the database: batches in, old queries out.

use std::{
    collections::BTreeSet,
    fs,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use rusqlite::{Connection, ErrorCode, OptionalExtension, Statement, Transaction, params};

use super::{
    Event, Run,
    metrics::Pruned,
    schema::{self, BUSY_TIMEOUT, StoreError, beside},
    text,
};
use crate::{
    cache::CacheLookup,
    dns::DnssecStatus,
    pipeline::{Outcome, Transport},
};

/// How many bits of an id tell queries of the same millisecond apart.
const COUNTER_BITS: u32 = 20;

/// The last millisecond that fits into an id, in the year 2248.
const MAX_MILLISECOND: i64 = i64::MAX >> COUNTER_BITS;

/// How many ids to try. A taken one means that another process wrote in the same
/// millisecond, or that the clock was set back, so the next is most likely free.
const ID_ATTEMPTS: u64 = 64;

/// How many queries to delete in one transaction. Small, so that new queries get
/// their turn in between.
const PRUNE_ROWS: i64 = 500;

/// How many free pages to give back to the file system at a time: 1 MiB.
const VACUUM_PAGES: i64 = 256;

/// The part of the size limit that is left for the write-ahead log. It grows to
/// about 4 MiB before SQLite moves it into the database, and up to this while a slow
/// reader is in the way. One batch of queries fits as well.
const WAL_ALLOWANCE: u64 = 8 * 1024 * 1024;

/// How far ahead of the clock a query may be. More means that the clock was wrong
/// when it was stored.
const AHEAD: Duration = Duration::from_secs(24 * 60 * 60);

/// When to delete old queries.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// How long to keep a query.
    pub retention: Duration,
    /// The size of all files of the log, in bytes.
    pub max_bytes: u64,
}

impl Limits {
    /// The size at which to start deleting, and where to stop. The gap makes for
    /// fewer and larger deletions, which are kinder to an SD card.
    fn sizes(&self) -> (u64, u64) {
        let start = self
            .max_bytes
            .saturating_sub(WAL_ALLOWANCE)
            .max(self.max_bytes / 2);
        (start, start - start / 100)
    }

    /// How much longer than the retention a query may stay, for the same reason: an
    /// hour, or less if the retention is short.
    fn grace(&self) -> Duration {
        (self.retention / 100).min(Duration::from_secs(3600))
    }
}

/// The first id of a millisecond, for a time that may be out of range.
pub fn first_id(time: SystemTime) -> i64 {
    let since_1970 = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let milliseconds = i64::try_from(since_1970.as_millis()).unwrap_or(i64::MAX);
    milliseconds.min(MAX_MILLISECOND) << COUNTER_BITS
}

/// The time in an id.
pub fn time_of(id: i64) -> SystemTime {
    let milliseconds = u64::try_from(id >> COUNTER_BITS).unwrap_or(0);
    SystemTime::UNIX_EPOCH + Duration::from_millis(milliseconds)
}

/// The number of an outcome in the database. Part of the schema, as are the
/// numbers below: never change one.
pub fn outcome_code(outcome: Outcome) -> i64 {
    match outcome {
        Outcome::Answered => 0,
        Outcome::Blocked => 1,
        Outcome::Allowed => 2,
        Outcome::Cached => 3,
        Outcome::Failed => 4,
    }
}

/// The number of a transport.
pub fn transport_code(transport: Transport) -> i64 {
    match transport {
        Transport::Udp => 0,
        Transport::Tcp => 1,
        Transport::Dot => 2,
        Transport::Doh => 3,
    }
}

/// The number of a cache result.
pub fn cache_code(lookup: CacheLookup) -> i64 {
    match lookup {
        CacheLookup::Hit => 0,
        CacheLookup::Stale => 1,
        CacheLookup::Miss => 2,
        CacheLookup::RememberedFailure => 3,
    }
}

/// The number of a validation result.
pub fn dnssec_code(status: DnssecStatus) -> i64 {
    match status {
        DnssecStatus::Secure => 0,
        DnssecStatus::Insecure => 1,
        DnssecStatus::Bogus => 2,
        DnssecStatus::Unchecked => 3,
    }
}

/// How large the log is, and how old.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    /// Bytes on disk, with SQLite's extra files and a damaged log that was set aside.
    pub file_bytes: u64,
    /// The part of `file_bytes` that is the damaged log.
    aside_bytes: u64,
    /// Bytes of the main file. More than `database_bytes` while the write-ahead log
    /// holds the news that the database has shrunk.
    main_bytes: u64,
    /// Bytes of the write-ahead log.
    wal_bytes: u64,
    /// Bytes of the database that hold something.
    live_bytes: u64,
    /// Bytes of the database, free pages included.
    database_bytes: u64,
    /// When the oldest query arrived.
    pub oldest: Option<SystemTime>,
    /// When the newest one did.
    newest: Option<SystemTime>,
}

/// What one round of [`Store::maintain`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Maintained {
    /// Queries deleted, and why.
    pub pruned: Option<(Pruned, u64)>,
    /// Whether there is more to do.
    pub more: bool,
    /// Whether there is no room for new queries.
    pub full: bool,
}

/// What became of the files of an open database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Files {
    /// They are where they were.
    Intact,
    /// The database itself was deleted or replaced.
    Gone,
    /// The database is there, but not the files beside it. We still see what is in
    /// the write-ahead log, and nobody else does.
    Detached,
}

/// Identifies the database and the two files that SQLite keeps beside it for as long
/// as it is open.
fn inodes(path: &Path) -> std::io::Result<[u64; 3]> {
    let inode = |end| fs::metadata(beside(path, end)).map(|file| file.ino());
    Ok([inode("")?, inode("-wal")?, inode("-shm")?])
}

/// The open database.
pub struct Store {
    connection: Connection,
    path: PathBuf,
    /// Tell whether the files at `path` are still those we have open.
    inodes: [u64; 3],
    /// What to delete until the lower mark is reached.
    pruning: Option<Pruned>,
}

impl Store {
    /// Opens the log, and creates it if there is none.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let connection = schema::open(path)?;
        Ok(Self {
            connection,
            inodes: inodes(path)?,
            path: path.to_owned(),
            pruning: None,
        })
    }

    /// Whether the files were deleted or replaced. Writing to them would then succeed,
    /// and lead nowhere.
    pub fn files(&self) -> Files {
        let [main, wal, shm] = self.inodes;
        let same = |end, inode| match fs::metadata(beside(&self.path, end)) {
            Ok(now) => now.ino() == inode,
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        };
        if !same("", main) {
            Files::Gone
        } else if same("-wal", wal) && same("-shm", shm) {
            Files::Intact
        } else {
            Files::Detached
        }
    }

    /// Stores the queries, all or none.
    pub fn write(
        &mut self,
        run: &Run,
        events: &[Arc<Event>],
        anonymise: bool,
    ) -> Result<(), StoreError> {
        let transaction = self.connection.transaction()?;
        {
            let mut insert = Insert::new(&transaction, run)?;
            for event in events {
                insert.event(event, anonymise)?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Measures the log.
    pub fn usage(&self) -> Result<Usage, StoreError> {
        let number = |name| {
            self.connection
                .pragma_query_value(None, name, |row| row.get::<_, i64>(0))
                .map(|number| u64::try_from(number).unwrap_or(0))
        };
        let page = number("page_size")?;
        let (pages, free) = (number("page_count")?, number("freelist_count")?);
        // Two statements, because SQLite finds only one end of the table at a time.
        let end = |sql| {
            self.connection
                .query_row(sql, (), |row| row.get::<_, Option<i64>>(0))
        };
        let oldest = end("SELECT min(id) FROM queries")?;
        let newest = end("SELECT max(id) FROM queries")?;
        let size = |path: &Path| fs::metadata(path).map_or(0, |file| file.len());
        let aside = schema::aside(&self.path);
        let aside_bytes = size(&aside) + size(&beside(&aside, "-wal"));
        let main_bytes = size(&self.path);
        let wal_bytes = size(&beside(&self.path, "-wal"));
        let shm_bytes = size(&beside(&self.path, "-shm"));
        Ok(Usage {
            file_bytes: main_bytes + wal_bytes + shm_bytes + aside_bytes,
            aside_bytes,
            main_bytes,
            wal_bytes,
            live_bytes: pages.saturating_sub(free) * page,
            database_bytes: pages * page,
            oldest: oldest.map(time_of),
            newest: newest.map(time_of),
        })
    }

    /// Deletes some of what the limits do not allow. Call again while there is
    /// `more` to do; each call is one short transaction. Deletes nothing for its age
    /// without `trust` in the clock.
    pub fn maintain(
        &mut self,
        now: SystemTime,
        trust: bool,
        limits: &Limits,
    ) -> Result<Maintained, StoreError> {
        let mut usage = self.usage()?;
        if usage.aside_bytes > 0 && self.forget_aside(&usage, now, trust, limits)? {
            usage = self.usage()?;
        }
        // Not before every deletion, because each time waits for the disk: a write-ahead
        // log this short is not what makes the files too large.
        if usage.file_bytes > limits.max_bytes && usage.wal_bytes > WAL_ALLOWANCE / 2 {
            let blocked = !self.checkpoint()?;
            usage = self.usage()?;
            if blocked && usage.wal_bytes > WAL_ALLOWANCE {
                // Deleting would only make it longer.
                return Ok(Maintained {
                    full: true,
                    ..Maintained::default()
                });
            }
        }
        let expiry = |age| now.checked_sub(age).unwrap_or(SystemTime::UNIX_EPOCH);
        let cutoff = expiry(limits.retention);
        let older_than = |time| usage.oldest.is_some_and(|oldest| oldest < time);
        let (start, stop) = limits.sizes();

        // Until there is room, nothing may be added: somebody who asks faster than we
        // delete could otherwise fill the disk.
        let full = |pruning| {
            pruning == Some(Pruned::Size)
                || usage.live_bytes > start
                || usage.file_bytes > limits.max_bytes
        };
        if trust && usage.newest.is_some_and(|newest| newest > now + AHEAD) {
            let rows = self.delete_oldest(first_id(now + AHEAD), i64::MAX)?;
            return Ok(Maintained {
                pruned: Some((Pruned::Age, rows)),
                more: rows > 0,
                full: full(None),
            });
        }
        let continuing = self.pruning;
        self.pruning = if trust
            && (older_than(expiry(limits.retention + limits.grace()))
                || continuing == Some(Pruned::Age) && older_than(cutoff))
        {
            Some(Pruned::Age)
        } else if usage.live_bytes > start
            || continuing == Some(Pruned::Size) && usage.live_bytes > stop
        {
            Some(Pruned::Size)
        } else {
            None
        };
        if let Some(reason) = self.pruning {
            let before = match reason {
                Pruned::Age => first_id(cutoff),
                Pruned::Size => i64::MAX,
            };
            let rows = self.delete_oldest(0, before)?;
            return Ok(Maintained {
                pruned: Some((reason, rows)),
                more: rows > 0,
                full: full(Some(reason)),
            });
        }

        // Normally the file keeps its size and new queries fill the free pages. It
        // is too large only if the limit was lowered.
        let more = usage.database_bytes > start && usage.database_bytes > usage.live_bytes && {
            self.shrink()?;
            let before = usage.database_bytes;
            usage = self.usage()?;
            usage.database_bytes < before
        };
        let too_large = usage.file_bytes > limits.max_bytes;
        if !more && (too_large || usage.main_bytes > usage.database_bytes) {
            self.checkpoint()?;
            usage = self.usage()?;
        }
        Ok(Maintained {
            pruned: None,
            more,
            full: usage.file_bytes > limits.max_bytes,
        })
    }

    /// Deletes a damaged log that was set aside, if it is too old or takes space that
    /// the current one needs. Returns whether it did.
    fn forget_aside(
        &self,
        usage: &Usage,
        now: SystemTime,
        trust: bool,
        limits: &Limits,
    ) -> Result<bool, StoreError> {
        let aside = schema::aside(&self.path);
        let expired = || {
            let written = fs::metadata(&aside).and_then(|file| file.modified());
            written.is_ok_and(|written| {
                now.duration_since(written)
                    .is_ok_and(|age| age > limits.retention)
            })
        };
        if usage.file_bytes <= limits.max_bytes && !(trust && expired()) {
            return Ok(false);
        }
        for file in [beside(&aside, "-wal"), aside] {
            match fs::remove_file(&file) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error.into());
                }
                _ => {}
            }
        }
        tracing::info!("deleted the damaged query log that was set aside");
        Ok(true)
    }

    /// Deletes the oldest queries with ids in this range, as many as one transaction
    /// should.
    fn delete_oldest(&mut self, from: i64, before: i64) -> Result<u64, StoreError> {
        let transaction = self.connection.transaction()?;
        let mut rows = 0;
        {
            let (mut clients, mut names) = (BTreeSet::new(), BTreeSet::new());
            let mut delete = transaction.prepare(
                "DELETE FROM queries WHERE id IN
                     (SELECT id FROM queries WHERE id >= ?1 AND id < ?2 ORDER BY id LIMIT ?3)
                 RETURNING client, name",
            )?;
            let mut deleted = delete.query(params![from, before, PRUNE_ROWS])?;
            while let Some(row) = deleted.next()? {
                rows += 1;
                clients.insert(row.get::<_, i64>(0)?);
                names.insert(row.get::<_, i64>(1)?);
            }
            let mut forget_name = transaction.prepare(
                "DELETE FROM names WHERE id = ?1
                     AND NOT EXISTS (SELECT 1 FROM queries WHERE name = ?1)",
            )?;
            for name in names {
                forget_name.execute([name])?;
            }
            let mut forget_client = transaction.prepare(
                "DELETE FROM clients WHERE id = ?1
                     AND NOT EXISTS (SELECT 1 FROM queries WHERE client = ?1)",
            )?;
            for client in clients {
                forget_client.execute([client])?;
            }
        }
        transaction.commit()?;
        Ok(rows)
    }

    /// Moves the write-ahead log into the database and empties it. Only this makes
    /// the files smaller; SQLite does it by itself only after another 4 MiB.
    ///
    /// Does not wait for readers. If one is in the way, SQLite moves what it can, and
    /// the next round of maintenance tries again. Returns whether it is empty now.
    pub fn checkpoint(&self) -> Result<bool, StoreError> {
        self.connection.busy_timeout(Duration::ZERO)?;
        let blocked = self
            .connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", (), |row| {
                row.get::<_, bool>(0)
            });
        self.connection.busy_timeout(BUSY_TIMEOUT)?;
        let blocked = blocked?;
        if blocked {
            tracing::debug!("a reader keeps the query log from giving back disk space");
        }
        Ok(!blocked)
    }

    /// Gives some free pages up. The files shrink at the next checkpoint.
    fn shrink(&self) -> Result<(), StoreError> {
        // The pragma takes no parameters, but this number is ours. It does its work
        // while its rows are read.
        let sql = format!("PRAGMA incremental_vacuum({VACUUM_PAGES})");
        let mut statement = self.connection.prepare(&sql)?;
        let mut rows = statement.query(())?;
        while rows.next()?.is_some() {}
        Ok(())
    }

    #[cfg(test)]
    pub fn connection(&self) -> &Connection {
        &self.connection
    }
}

/// The statements that store a query.
struct Insert<'t> {
    run: i64,
    find_name: Statement<'t>,
    add_name: Statement<'t>,
    find_client: Statement<'t>,
    add_client: Statement<'t>,
    find_rule: Statement<'t>,
    add_rule: Statement<'t>,
    add_query: Statement<'t>,
}

impl<'t> Insert<'t> {
    fn new(transaction: &'t Transaction, run: &Run) -> rusqlite::Result<Self> {
        let prepare = |sql| transaction.prepare(sql);
        let known = find(
            &mut prepare("SELECT id FROM runs WHERE token = ?1")?,
            &run.token,
        )?;
        let run = match known {
            Some(id) => id,
            None => transaction.query_row(
                "INSERT INTO runs (token, instance) VALUES (?1, ?2) RETURNING id",
                [&run.token, &run.instance],
                |row| row.get(0),
            )?,
        };
        Ok(Self {
            run,
            find_name: prepare("SELECT id FROM names WHERE reversed = ?1")?,
            add_name: prepare("INSERT INTO names (reversed, name) VALUES (?1, ?2) RETURNING id")?,
            find_client: prepare("SELECT id FROM clients WHERE address = ?1")?,
            add_client: prepare("INSERT INTO clients (address) VALUES (?1) RETURNING id")?,
            find_rule: prepare("SELECT id FROM rules WHERE name = ?1")?,
            add_rule: prepare("INSERT INTO rules (name) VALUES (?1) RETURNING id")?,
            add_query: prepare(
                "INSERT INTO queries (id, run, sequence, client, name, outcome, protocol, type,
                     rcode, dnssec, cache, list, allow, total, upstream, failure)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            )?,
        })
    }

    fn event(&mut self, event: &Event, anonymise: bool) -> rusqlite::Result<()> {
        let record = &event.record;
        let client = self.client(text::client(record.client, anonymise))?;
        let reversed = text::stored_reversed(&record.question.name);
        let name = match find(&mut self.find_name, &reversed)? {
            Some(id) => id,
            None => {
                let name = text::stored(&record.question.name);
                self.add_name
                    .query_row([&reversed, &name], |row| row.get(0))?
            }
        };
        let list = self.rule(record.list.as_deref())?;
        let allow = self.rule(record.allow.as_deref())?;
        let first_id = first_id(record.received);
        let integer = |number| i64::try_from(number).unwrap_or(i64::MAX);
        let microseconds = |time: Duration| integer(time.as_micros());

        let mut attempt = 1;
        loop {
            // Counts up from the event's own number, within its millisecond.
            let counter = event.sequence.wrapping_add(attempt) & ((1 << COUNTER_BITS) - 1);
            let result = self.add_query.execute(params![
                first_id | integer(counter.into()),
                self.run,
                integer(event.sequence.into()),
                client,
                name,
                outcome_code(record.outcome),
                transport_code(record.transport),
                u16::from(record.question.record_type),
                u16::from(record.response_code),
                dnssec_code(record.dnssec),
                record.cache.map(cache_code),
                list,
                allow,
                microseconds(record.total),
                record.upstream.map(microseconds),
                record.failure_reason(),
            ]);
            match result {
                Err(error)
                    if error.sqlite_error_code() == Some(ErrorCode::ConstraintViolation)
                        && attempt < ID_ATTEMPTS =>
                {
                    attempt += 1;
                }
                result => return result.map(drop),
            }
        }
    }

    fn client(&mut self, address: IpAddr) -> rusqlite::Result<i64> {
        let address = address.to_string();
        match find(&mut self.find_client, &address)? {
            Some(id) => Ok(id),
            None => self.add_client.query_row([&address], |row| row.get(0)),
        }
    }

    fn rule(&mut self, name: Option<&str>) -> rusqlite::Result<Option<i64>> {
        let Some(name) = name else {
            return Ok(None);
        };
        match find(&mut self.find_rule, name)? {
            Some(id) => Ok(Some(id)),
            None => self.add_rule.query_row([name], |row| row.get(0)).map(Some),
        }
    }
}

fn find(statement: &mut Statement, key: &str) -> rusqlite::Result<Option<i64>> {
    statement.query_row([key], |row| row.get(0)).optional()
}

#[cfg(test)]
mod tests;
