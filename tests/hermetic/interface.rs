//! Every name that milestone 2 gave to something: flags, variables, columns,
//! event fields, words and metrics. The tests use only what is defined here, so a
//! renamed flag or column is one edit in this file.
//!
//! `ASSUMED` marks what no agreed document fixes. Such a line is a question to
//! whoever builds that part, not a requirement.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OpenFlags, types::Value};

use crate::common::{Launch, Server, Stdout};

/// How a list's entries match, set per source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Match {
    Exact,
    Subdomains,
}

/// The settings of one run. Starts with everything off, except that lists may
/// come from loopback over plain HTTP, which is where the tests serve them.
#[derive(Clone, Debug)]
pub struct Settings(Launch);

impl Settings {
    /// Lists may come only from public addresses over HTTPS, as in production.
    pub fn strict() -> Self {
        Self(Launch::default())
    }

    pub fn new() -> Self {
        Self::strict().allow_http().allow_private()
    }

    /// Anything not covered here.
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.0.args.push(arg.into());
        self
    }

    pub fn env(mut self, name: &str, value: &str) -> Self {
        self.0.env.push((name.to_owned(), value.to_owned()));
        self
    }

    // ASSUMED, both. Agreed: "plain http only with an explicit flag" and "no
    // private or loopback addresses unless a flag allows it".
    pub fn allow_http(self) -> Self {
        self.arg("--blocklist-allow-http")
    }

    pub fn allow_private(self) -> Self {
        self.arg("--blocklist-allow-private")
    }

    /// Repeatable. ASSUMED: the flag's name.
    pub fn list(self, url: &str) -> Self {
        self.arg(format!("--blocklist={url}"))
    }

    /// ASSUMED: how a source overrides its matching.
    pub fn list_matching(self, url: &str, matching: Match) -> Self {
        let word = match matching {
            Match::Exact => "exact",
            Match::Subdomains => "subdomains",
        };
        self.arg(format!("--blocklist={word}:{url}"))
    }

    /// Repeatable. ASSUMED: the flag's name.
    pub fn allow(self, rule: &str) -> Self {
        self.arg(format!("--allow={rule}"))
    }

    /// ASSUMED: the names, and commas between several.
    pub fn lists_from_env(self, urls: &[String]) -> Self {
        self.env("BINNACLE_BLOCKLISTS", &urls.join(","))
    }

    pub fn allows_from_env(self, rules: &[&str]) -> Self {
        self.env("BINNACLE_ALLOW", &rules.join(","))
    }

    /// Time between two fetches of a list. ASSUMED: the name, that a second is
    /// allowed, and that a failed fetch is retried no later than this.
    pub fn refresh(self, every: Duration) -> Self {
        self.arg(format!("--blocklist-refresh={}s", every.as_secs()))
    }

    /// The longest that one download may take. ASSUMED: that it can be set.
    pub fn fetch_timeout(self, limit: Duration) -> Self {
        self.arg(format!("--blocklist-timeout={}s", limit.as_secs()))
    }

    /// ASSUMED: the names of the caps, which are settings by ruling 5.
    pub fn max_bytes(self, bytes: u64) -> Self {
        self.arg(format!("--blocklist-max-bytes={bytes}"))
    }

    pub fn max_entries(self, entries: usize) -> Self {
        self.arg(format!("--blocklist-max-entries={entries}"))
    }

    /// The smallest part of the previous size that a new download may have.
    pub fn min_percent(self, percent: u8) -> Self {
        self.arg(format!("--blocklist-min-percent={percent}"))
    }

    /// ASSUMED: the name and the word.
    pub fn block_with_nxdomain(self) -> Self {
        self.arg("--block-response=nxdomain")
    }

    /// The brief: "a TTL of 2 seconds, configurable". ASSUMED: the name.
    pub fn block_ttl(self, seconds: u32) -> Self {
        self.arg(format!("--block-ttl={seconds}"))
    }

    /// Agreed, ruling 7.
    pub fn state(self, directory: &Path) -> Self {
        self.arg(format!("--state-dir={}", directory.display()))
    }

    /// ASSUMED: the three names, and their units.
    pub fn retention_days(self, days: u32) -> Self {
        self.arg(format!("--query-log-retention={days}d"))
    }

    pub fn log_max_bytes(self, bytes: u64) -> Self {
        self.arg(format!("--query-log-max-bytes={bytes}"))
    }

    pub fn anonymise(self) -> Self {
        self.arg("--anonymise-clients")
    }

    /// What the log calls this instance. ASSUMED: the name.
    pub fn instance(self, name: &str) -> Self {
        self.arg(format!("--instance-name={name}"))
    }

    /// JSON events on stdout. ASSUMED: the name.
    pub fn events(self) -> Self {
        self.arg("--json-events")
    }

    pub fn stdout(mut self, stdout: Stdout) -> Self {
        self.0.stdout = stdout;
        self
    }

    pub fn through(mut self, words: &[&str]) -> Self {
        self.0.through = words.iter().map(|word| (*word).to_owned()).collect();
        self
    }

    pub fn launch(self) -> Launch {
        self.0
    }
}

/// How a query ended, in the log and in events. Agreed in ruling 2, except the
/// exact words. ASSUMED: "allowed" is for a name that an allow rule matched and
/// that was then resolved, not for one that came from the cache.
pub mod outcome {
    pub const ANSWERED: &str = "answered";
    pub const BLOCKED: &str = "blocked";
    pub const ALLOWED: &str = "allowed";
    pub const CACHED: &str = "cached";
    pub const FAILED: &str = "failed";
}

/// One logged query. Text is in lower case, and names have no final dot, so that
/// the tests do not judge what nobody agreed on.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Row {
    /// Seconds since 1970.
    pub time: f64,
    pub client: String,
    pub protocol: String,
    pub name: String,
    pub kind: String,
    pub rcode: String,
    pub outcome: String,
    /// The blocklist that matched. It has to identify the source; the tests ask
    /// only that it contains the last part of the URL's path.
    pub list: Option<String>,
    /// The allow rule that matched.
    pub allow: Option<String>,
    /// What the cache did, or nothing if it was not asked.
    pub cache: Option<String>,
    /// Seconds.
    pub total: f64,
    /// Seconds, or nothing if no server was asked.
    pub upstream: Option<f64>,
    pub dnssec: Option<String>,
    /// The instance that answered. Agreed in ruling 14, for the log only.
    pub instance: Option<String>,
    /// Different for every query of every instance. The same ruling.
    pub id: Option<String>,
}

/// ASSUMED, all of it.
pub mod schema {
    pub const TABLE: &str = "queries";
    /// In the order of the fields of [`super::Row`].
    pub const COLUMNS: [&str; 15] = [
        "time",
        "client",
        "protocol",
        "qname",
        "qtype",
        "rcode",
        "outcome",
        "list",
        "allow",
        "cache",
        "total_us",
        "upstream_us",
        "dnssec",
        "instance",
        ID,
    ];
    /// Must be new in every row.
    pub const ID: &str = "event_id";
    /// Units of the `time` column in a second.
    pub const TIME_UNITS: f64 = 1e3;
    /// Units of the two durations in a second.
    pub const DURATION_UNITS: f64 = 1e6;
}

/// The SQLite file in a state directory, found by its first bytes and not by its
/// name.
pub fn log_file(state: &Path) -> Option<PathBuf> {
    files(state)
        .into_iter()
        .find(|path| fs::read(path).is_ok_and(|bytes| bytes.starts_with(b"SQLite format 3\0")))
}

/// Every file below a directory.
pub fn files(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push(path);
        }
    }
    found.sort();
    found
}

/// Opens the log as another program would while Binnacle uses it.
pub fn open_log(state: &Path) -> Option<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let log = Connection::open_with_flags(log_file(state)?, flags).ok()?;
    log.busy_timeout(Duration::from_secs(5)).ok()?;
    Some(log)
}

/// Everything in the log, oldest first, or an error if there is no such table.
pub fn read_log(state: &Path) -> Result<Vec<Row>, String> {
    let log = open_log(state).ok_or("no SQLite file in the state directory")?;
    let columns = schema::COLUMNS.join(", ");
    let sql = format!(
        "SELECT {columns} FROM {} ORDER BY time, rowid",
        schema::TABLE
    );
    let mut statement = log.prepare(&sql).map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| {
            let value = |index| row.get::<_, Value>(index);
            let number = |index| value(index).map(number);
            let optional = |index| value(index).map(text);
            let required = |index| optional(index).map(Option::unwrap_or_default);
            Ok(Row {
                time: number(0)?.unwrap_or_default() / schema::TIME_UNITS,
                client: required(1)?,
                protocol: required(2)?,
                name: required(3)?,
                kind: required(4)?,
                rcode: required(5)?,
                outcome: required(6)?,
                list: optional(7)?,
                allow: optional(8)?,
                cache: optional(9)?,
                total: number(10)?.unwrap_or(f64::NAN) / schema::DURATION_UNITS,
                upstream: number(11)?.map(|time| time / schema::DURATION_UNITS),
                dnssec: optional(12)?,
                instance: optional(13)?,
                // In hexadecimal, in case it is binary.
                id: value(14).map(|value| match value {
                    Value::Blob(bytes) => {
                        Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
                    }
                    other => text(other),
                })?,
            })
        })
        .map_err(|error| error.to_string())?;
    rows.collect::<Result<_, _>>()
        .map_err(|error| error.to_string())
}

fn text(value: Value) -> Option<String> {
    let text = match value {
        Value::Null => return None,
        Value::Integer(number) => number.to_string(),
        Value::Real(number) => number.to_string(),
        Value::Text(text) => text,
        Value::Blob(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
    };
    Some(tidy(&text)).filter(|text| !text.is_empty())
}

fn tidy(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    lower.strip_suffix('.').unwrap_or(&lower).to_owned()
}

#[allow(clippy::cast_precision_loss)]
fn number(value: Value) -> Option<f64> {
    match value {
        Value::Integer(number) => Some(number as f64),
        Value::Real(number) => Some(number),
        _ => None,
    }
}

/// Makes every logged query look this much older.
pub fn age_log(state: &Path, by: Duration) {
    let log = open_log(state).unwrap();
    let sql = format!("UPDATE {} SET time = time - ?1", schema::TABLE);
    #[allow(clippy::cast_possible_truncation)]
    let units = (by.as_secs_f64() * schema::TIME_UNITS) as i64;
    log.execute(&sql, [units]).unwrap();
}

/// Doubles the log `times` times over, with copies a little newer than what is
/// there.
pub fn multiply_log(state: &Path, times: u32) {
    let log = open_log(state).unwrap();
    let table = schema::TABLE;
    let key = "SELECT name FROM pragma_table_info(?1) WHERE pk = 0 OR name = ?2";
    let columns: Vec<String> = log
        .prepare(key)
        .unwrap()
        .query_map([table, schema::ID], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let to = columns.join(", ");
    let id = schema::ID;
    let new_id = format!(
        "CASE typeof({id}) WHEN 'integer' THEN random() WHEN 'blob' THEN randomblob(16) \
         ELSE lower(hex(randomblob(16))) END"
    );
    let from: Vec<_> = columns
        .iter()
        .map(|column| match column.as_str() {
            "time" => "time + 1".to_owned(),
            name if name == id => new_id.clone(),
            name => name.to_owned(),
        })
        .collect();
    let from = from.join(", ");
    for _ in 0..times {
        let sql = format!("INSERT INTO {table} ({to}) SELECT {from} FROM {table}");
        log.execute(&sql, []).unwrap();
    }
}

/// An event as a [`Row`]. ASSUMED: the field names, which follow the Elastic
/// Common Schema because the brief wants that of the later sinks. A dotted name
/// can be one key or nested objects.
pub fn event(line: &str) -> Result<Row, String> {
    let event: serde_json::Value =
        serde_json::from_str(line).map_err(|error| format!("{error} in {line:?}"))?;
    if !event.is_object() {
        return Err(format!("not an object: {line:?}"));
    }
    let find = |name: &str| {
        let nested = || {
            name.split('.')
                .try_fold(&event, |value, part| value.get(part))
        };
        event
            .get(name)
            .or_else(nested)
            .filter(|value| !value.is_null())
    };
    let optional = |name| {
        let value = find(name)?;
        Some(tidy(value.as_str().unwrap_or(&value.to_string()))).filter(|text| !text.is_empty())
    };
    let required = |name| optional(name).ok_or(format!("no {name} in {line}"));
    // Nanoseconds, as the schema says.
    let duration = |name| find(name).and_then(|value| value.as_f64()).map(|t| t / 1e9);
    required("@timestamp")?;
    Ok(Row {
        time: 0.0,
        client: required("client.ip")?,
        protocol: required("network.transport")?,
        name: required("dns.question.name")?,
        kind: required("dns.question.type")?,
        rcode: required("dns.response_code")?,
        outcome: required("binnacle.outcome")?,
        list: optional("binnacle.list"),
        allow: optional("binnacle.allow"),
        cache: optional("binnacle.cache"),
        total: duration("event.duration").ok_or(format!("no event.duration in {line}"))?,
        upstream: duration("binnacle.upstream.duration"),
        dnssec: optional("binnacle.dnssec"),
        instance: None,
        id: None,
    })
}

/// Metric names. ASSUMED, except the first two.
pub mod metric {
    /// Agreed, ruling 3.
    pub const DROPPED: &str = "binnacle_query_log_dropped_total";
    /// From milestone 1.
    pub const QUERIES: &str = "binnacle_queries_total";
    /// Label: the list.
    pub const ENTRIES: &str = "binnacle_blocklist_entries";
    /// Label: the list. Seconds since the content was last known to be current.
    pub const AGE: &str = "binnacle_blocklist_age_seconds";
    /// Labels: the list, and `result`.
    pub const FETCHES: &str = "binnacle_blocklist_fetches_total";
    /// The label of a fetch whose result was not used.
    pub const FAILED: &str = r#"result="failed""#;
    pub const WRITTEN: &str = "binnacle_query_log_written_total";
    pub const EVENTS_DROPPED: &str = "binnacle_events_dropped_total";
}

/// The sum of a metric over all label sets that contain `with`, or `None` if
/// there are none.
pub fn read_metric(server: &Server, name: &str, with: &str) -> Option<f64> {
    let text = server.metrics();
    let values: Vec<f64> = text
        .lines()
        .filter_map(|line| {
            let (labels, value) = line.strip_prefix(name)?.rsplit_once(' ')?;
            let whole_name = labels.is_empty() || labels.starts_with('{');
            (whole_name && labels.contains(with)).then(|| value.parse().unwrap())
        })
        .collect();
    (!values.is_empty()).then(|| values.iter().sum())
}

pub fn now() -> f64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_secs_f64()
}
