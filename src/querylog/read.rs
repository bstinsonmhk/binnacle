//! Looking things up in the log.
//!
//! For the web interface and the MCP server of later milestones. Everything here
//! reads from disk and blocks: call it from `tokio::task::spawn_blocking`, never
//! from a task that answers DNS. Readers do not hold up the writer.
//!
//! **Several instances.** Each has its own log. To show them as one list, ask each
//! for a page and merge by [`LogEntry::time`], then
//! [`LogEntry::event_id`]. Keep one [`Cursor`] per instance, set to the last entry
//! that was shown from it ([`LogEntry::cursor`]); the rest of each page is asked for
//! again. The top names of several instances are only as good as the lists that are
//! merged: ask each for more than you show.

use std::{
    fmt,
    net::IpAddr,
    path::Path,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant, SystemTime},
};

use hickory_proto::{
    op::ResponseCode,
    rr::{LowerName, Name, RecordType},
};
use rusqlite::{
    Connection, ErrorCode, OptionalExtension, Row, ToSql,
    types::{FromSql, FromSqlError, FromSqlResult, Type, ValueRef},
};

use super::{
    schema::{self, StoreError},
    store::{cache_code, dnssec_code, first_id, outcome_code, time_of, transport_code},
    text,
};
use crate::{
    cache::CacheLookup,
    dns::DnssecStatus,
    pipeline::{Outcome, Transport},
};

/// The most entries in one answer. Asking for more gets this many.
pub const MAX_LIMIT: usize = 1000;

/// How long one read may take. While somebody reads, SQLite cannot reuse the space
/// of its write-ahead log, so a read without an end would fill the disk.
const TIMEOUT: Duration = Duration::from_secs(10);

/// How many steps of SQLite's virtual machine to take between looks at the clock.
const STEPS: i32 = 10_000;

/// A suffix with at most this many names in the log is looked up name by name.
/// With more, it is faster to go through the queries and check the name of each,
/// because a match is never far away.
const FEW_NAMES: i64 = 200;

/// Which queries to look at. The default is all of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Search {
    /// Not before this time. Times count to the millisecond.
    pub since: Option<SystemTime>,
    /// Before this time.
    pub until: Option<SystemTime>,
    /// From this client. If addresses are anonymised, give the network's.
    pub client: Option<IpAddr>,
    /// For this name.
    pub name: Option<NameFilter>,
    /// That ended like this.
    pub outcome: Option<Outcome>,
}

/// Which names to look for. Case does not matter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameFilter {
    /// Just this name.
    Exact(Name),
    /// This name and everything under it.
    Suffix(Name),
}

/// Where a page ends. Its text form is for links and API replies.
///
/// It names a place in the log rather than a number of rows, so new queries do not
/// shift the pages. An entry never shows up twice. A query that took so long that it
/// is stored after its page was read is missed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor(i64);

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for Cursor {
    type Err = std::num::ParseIntError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse().map(Self)
    }
}

/// One query in the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// Unique among all instances, and the same as `event.id` in the JSON events.
    pub event_id: String,
    /// The instance that answered.
    pub instance: String,
    /// When the query arrived, to the millisecond.
    pub time: SystemTime,
    /// Who asked. The address of a network if addresses are anonymised.
    pub client: IpAddr,
    /// How the query arrived.
    pub transport: Transport,
    /// The name, as printable ASCII without a final dot. Untrusted: any device can
    /// ask for anything, so escape it for wherever it is shown.
    pub name: String,
    /// The type asked for.
    pub record_type: RecordType,
    /// The response code sent.
    pub response_code: ResponseCode,
    /// How the query ended.
    pub outcome: Outcome,
    /// The blocklist source that matched.
    pub list: Option<String>,
    /// The allow rule that matched.
    pub allow: Option<String>,
    /// What the cache did, or `None` if it was not asked.
    pub cache: Option<CacheLookup>,
    /// What validation concluded.
    pub dnssec: DnssecStatus,
    /// Time from query to reply, to the microsecond.
    pub total: Duration,
    /// The part of it spent resolving, or `None` if the resolver was not asked.
    pub upstream: Option<Duration>,
    /// Why the query failed, if it did: one of
    /// [`FAILURE_REASONS`](crate::pipeline::FAILURE_REASONS).
    pub failure: Option<String>,
    id: i64,
}

impl LogEntry {
    /// Continues a search after this entry.
    pub fn cursor(&self) -> Cursor {
        Cursor(self.id)
    }
}

/// Part of the answer to a search, newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// The queries.
    pub entries: Vec<LogEntry>,
    /// Where the next page starts, or `None` if this is the last one.
    pub next: Option<Cursor>,
}

/// Why nothing could be read.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// It took too long.
    #[error("the query log is too large for this search; narrow the time range")]
    TooSlow,
    /// There is no log, or it cannot be read.
    #[error("cannot read the query log: {0}")]
    Unavailable(String),
}

impl From<StoreError> for ReadError {
    fn from(error: StoreError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

impl From<rusqlite::Error> for ReadError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(ErrorCode::OperationInterrupted) => Self::TooSlow,
            _ => Self::Unavailable(error.to_string()),
        }
    }
}

/// A read-only connection to the log. Costs little to open. Open a new one after an
/// error, because the writer may have replaced the file.
///
/// Do not keep one for long: if the files are deleted, it goes on with the old ones,
/// and an open one can keep the writer in this process from starting anew.
pub struct LogReader {
    connection: Connection,
    clock: Arc<Clock>,
}

/// Stops a read that takes too long.
struct Clock {
    started: Instant,
    /// In milliseconds after `started`.
    deadline: AtomicU64,
}

impl Clock {
    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// What the rows of a search are wanted for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    /// The newest ones.
    Time,
    /// All of them, to count.
    Any,
}

/// The conditions of a search. The SQL consists of constants only, and all values
/// are parameters.
#[derive(Default)]
struct Conditions {
    sql: String,
    parameters: Vec<(&'static str, Box<dyn ToSql>)>,
}

impl Conditions {
    fn add(&mut self, condition: &'static str) {
        self.sql.push_str(if self.sql.is_empty() {
            " WHERE "
        } else {
            " AND "
        });
        self.sql.push_str(condition);
    }

    fn with(&mut self, name: &'static str, value: impl ToSql + 'static) {
        self.parameters.push((name, Box::new(value)));
    }

    fn parameters(&self) -> Vec<(&str, &dyn ToSql)> {
        self.parameters
            .iter()
            .map(|(name, value)| (*name, value.as_ref()))
            .collect()
    }
}

impl LogReader {
    /// Opens the log at this path: [`FILE_NAME`](super::FILE_NAME) in the state
    /// directory.
    pub fn open(path: &Path) -> Result<Self, ReadError> {
        let mut connection = schema::open_read_only(path)?;
        let clock = Arc::new(Clock {
            started: Instant::now(),
            deadline: AtomicU64::new(u64::MAX),
        });
        let watch = Arc::clone(&clock);
        connection.progress_handler(
            STEPS,
            Some(move || watch.now() > watch.deadline.load(Relaxed)),
        )?;
        Ok(Self { connection, clock })
    }

    /// Finds queries, newest first, starting after `after` or at the newest.
    pub fn search(
        &self,
        search: &Search,
        after: Option<Cursor>,
        limit: usize,
    ) -> Result<Page, ReadError> {
        self.start_clock();
        let limit = limit.clamp(1, MAX_LIMIT);
        let (hint, mut conditions) = self.conditions(search, Order::Time)?;
        if let Some(Cursor(id)) = after {
            conditions.add("q.id < :after");
            conditions.with(":after", id);
        }
        // One more, to know whether there is another page.
        conditions.with(":limit", i64::try_from(limit + 1).unwrap_or(i64::MAX));
        // The joins are subqueries, so that SQLite cannot start with another table.
        let sql = format!(
            "SELECT q.id, q.sequence, q.type, q.rcode, q.outcome, q.protocol, q.dnssec, q.cache,
                 q.total, q.upstream, q.failure,
                 (SELECT token FROM runs WHERE id = q.run),
                 (SELECT instance FROM runs WHERE id = q.run),
                 (SELECT address FROM clients WHERE id = q.client),
                 (SELECT name FROM names WHERE id = q.name),
                 (SELECT name FROM rules WHERE id = q.list),
                 (SELECT name FROM rules WHERE id = q.allow)
             FROM queries q{hint}{} ORDER BY q.id DESC LIMIT :limit",
            conditions.sql
        );
        let mut statement = self.connection.prepare(&sql)?;
        let mut entries = statement
            .query_map(&*conditions.parameters(), entry)?
            .collect::<Result<Vec<_>, _>>()?;
        let more = entries.len() > limit;
        entries.truncate(limit);
        let next = entries.last().filter(|_| more).map(LogEntry::cursor);
        Ok(Page { entries, next })
    }

    /// The names asked for most often, with the number of queries for each. Set
    /// [`Search::outcome`] for the names blocked most often.
    pub fn top_names(
        &self,
        search: &Search,
        limit: usize,
    ) -> Result<Vec<(String, u64)>, ReadError> {
        self.top(
            "name",
            "(SELECT name FROM names WHERE id = top.key)",
            search,
            limit,
        )
    }

    /// The clients that asked most often, with the number of queries of each.
    pub fn top_clients(
        &self,
        search: &Search,
        limit: usize,
    ) -> Result<Vec<(IpAddr, u64)>, ReadError> {
        let address = "(SELECT address FROM clients WHERE id = top.key)";
        let top: Vec<(Address, u64)> = self.top("client", address, search, limit)?;
        Ok(top.into_iter().map(|(client, n)| (client.0, n)).collect())
    }

    fn top<T: FromSql>(
        &self,
        column: &'static str,
        shown: &'static str,
        search: &Search,
        limit: usize,
    ) -> Result<Vec<(T, u64)>, ReadError> {
        self.start_clock();
        let (hint, mut conditions) = self.conditions(search, Order::Any)?;
        let limit = limit.clamp(1, MAX_LIMIT);
        conditions.with(":limit", i64::try_from(limit).unwrap_or(i64::MAX));
        // Equal counts are in the order in which they were first seen, so that the
        // list does not jump around.
        let sql = format!(
            "SELECT {shown}, top.count FROM
                 (SELECT q.{column} AS key, count(*) AS count FROM queries q{hint}{}
                  GROUP BY q.{column} ORDER BY count DESC, key LIMIT :limit) AS top
             ORDER BY top.count DESC, top.key",
            conditions.sql
        );
        let mut statement = self.connection.prepare(&sql)?;
        let rows = statement.query_map(&*conditions.parameters(), |row| {
            let count: i64 = row.get(1)?;
            Ok((row.get(0)?, u64::try_from(count).unwrap_or(0)))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn start_clock(&self) {
        let deadline = self.clock.now().saturating_add(TIMEOUT.as_millis() as u64);
        self.clock.deadline.store(deadline, Relaxed);
    }

    /// Turns a search into SQL: which index to use, if SQLite cannot know, and the
    /// conditions.
    fn conditions(
        &self,
        search: &Search,
        order: Order,
    ) -> Result<(&'static str, Conditions), ReadError> {
        let mut conditions = Conditions::default();
        let mut hint = "";
        if let Some(since) = search.since {
            conditions.add("q.id >= :since");
            conditions.with(":since", first_id(since));
        }
        if let Some(until) = search.until {
            conditions.add("q.id < :until");
            conditions.with(":until", first_id(until));
        }
        if let Some(client) = search.client {
            conditions.add("q.client = (SELECT id FROM clients WHERE address = :client)");
            conditions.with(":client", client.to_canonical().to_string());
        }
        if let Some(outcome) = search.outcome {
            conditions.add("q.outcome = :outcome");
            conditions.with(":outcome", outcome_code(outcome));
        }
        match &search.name {
            None => {}
            Some(NameFilter::Suffix(name)) if name.is_root() => {}
            Some(NameFilter::Exact(name)) => {
                conditions.add("q.name = (SELECT id FROM names WHERE reversed = :name)");
                conditions.with(":name", text::stored_reversed(&LowerName::new(name)));
            }
            Some(NameFilter::Suffix(name)) => {
                // Everything under com.example starts with "com.example.", and "/"
                // is the character after ".".
                let name = text::stored_reversed(&LowerName::new(name));
                let (low, high) = (format!("{name}."), format!("{name}/"));
                let names: i64 = self.connection.query_row(
                    "SELECT count(*) FROM (SELECT 1 FROM names
                         WHERE reversed = ?1 OR reversed >= ?2 AND reversed < ?3 LIMIT ?4)",
                    (&name, &low, &high, FEW_NAMES + 1),
                    |row| row.get(0),
                )?;
                hint = match search {
                    _ if names <= FEW_NAMES => " INDEXED BY queries_name",
                    Search {
                        client: Some(_), ..
                    } => " INDEXED BY queries_client",
                    Search {
                        outcome: Some(_), ..
                    } => " INDEXED BY queries_outcome",
                    // The table itself is in the order of time.
                    _ if order == Order::Time => " NOT INDEXED",
                    // This index has all that counting needs, and is much smaller.
                    _ => " INDEXED BY queries_name",
                };
                conditions.add(
                    "q.name IN (SELECT id FROM names WHERE reversed = :name
                         UNION ALL
                         SELECT id FROM names WHERE reversed >= :low AND reversed < :high)",
                );
                conditions.with(":name", name);
                conditions.with(":low", low);
                conditions.with(":high", high);
            }
        }
        Ok((hint, conditions))
    }

    /// When the oldest query in the log arrived.
    pub fn oldest(&self) -> Result<Option<SystemTime>, ReadError> {
        self.start_clock();
        let id: Option<Option<i64>> = self
            .connection
            .query_row("SELECT min(id) FROM queries", (), |row| row.get(0))
            .optional()?;
        Ok(id.flatten().map(time_of))
    }
}

fn entry(row: &Row) -> rusqlite::Result<LogEntry> {
    let id = row.get(0)?;
    let microseconds = |time: i64| Duration::from_micros(u64::try_from(time).unwrap_or(0));
    let (token, sequence): (String, i64) = (row.get(11)?, row.get(1)?);
    let client: Address = row.get(13)?;
    Ok(LogEntry {
        event_id: format!("{token}-{sequence}"),
        instance: row.get(12)?,
        time: time_of(id),
        client: client.0,
        transport: decode(row, 5, &TRANSPORTS, transport_code)?,
        name: row.get(14)?,
        record_type: row.get::<_, u16>(2)?.into(),
        response_code: row.get::<_, u16>(3)?.into(),
        outcome: decode(row, 4, &OUTCOMES, outcome_code)?,
        list: row.get(15)?,
        allow: row.get(16)?,
        cache: match row.get_ref(7)? {
            ValueRef::Null => None,
            _ => Some(decode(row, 7, &LOOKUPS, cache_code)?),
        },
        dnssec: decode(row, 6, &STATUSES, dnssec_code)?,
        total: microseconds(row.get(8)?),
        upstream: row.get::<_, Option<i64>>(9)?.map(microseconds),
        failure: row.get(10)?,
        id,
    })
}

const OUTCOMES: [Outcome; 5] = [
    Outcome::Answered,
    Outcome::Blocked,
    Outcome::Allowed,
    Outcome::Cached,
    Outcome::Failed,
];

const TRANSPORTS: [Transport; 4] = [
    Transport::Udp,
    Transport::Tcp,
    Transport::Dot,
    Transport::Doh,
];

const LOOKUPS: [CacheLookup; 4] = [
    CacheLookup::Hit,
    CacheLookup::Stale,
    CacheLookup::Miss,
    CacheLookup::RememberedFailure,
];

const STATUSES: [DnssecStatus; 4] = [
    DnssecStatus::Secure,
    DnssecStatus::Insecure,
    DnssecStatus::Bogus,
    DnssecStatus::Unchecked,
];

/// Finds the value that has the number in this column.
fn decode<T: Copy>(
    row: &Row,
    column: usize,
    values: &[T],
    code: fn(T) -> i64,
) -> rusqlite::Result<T> {
    let number: i64 = row.get(column)?;
    values
        .iter()
        .copied()
        .find(|value| code(*value) == number)
        .ok_or_else(|| {
            let error = Box::new(FromSqlError::OutOfRange(number));
            rusqlite::Error::FromSqlConversionFailure(column, Type::Integer, error)
        })
}

/// An address stored as text.
struct Address(IpAddr);

impl FromSql for Address {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let address = value.as_str()?.parse().map_err(FromSqlError::other)?;
        Ok(Self(address))
    }
}

#[cfg(test)]
mod tests;
