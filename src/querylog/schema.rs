//! The database file: opening it, its settings, and its tables.
//!
//! **Layout.** Names, client addresses and list names repeat all the time, so each
//! is stored once and `queries` holds numbers. That makes a query 90 bytes on
//! disk if its name is known, indexes included, about 240 if the name is new, and
//! about 820 if it is new and as long as names can be. For people and scripts there is the view
//! `query_log`, which shows everything as text; its columns are an interface, the
//! tables are not.
//!
//! **Time is the key.** `queries.id` is the time of arrival in milliseconds since
//! 1970, times 2^20, plus a counter that tells queries of one millisecond apart. So
//! the table is sorted by time without another index, and as SQLite adds the key to
//! every index entry, each index is sorted by time too: the newest queries of one
//! client, one name or one outcome are read straight from it. It is also what makes
//! paging stable.
//!
//! **Which instance.** The logs of several instances are to be shown as one, so
//! every query has an event id that no other instance uses, and the name of its
//! instance. Stored in full in each row they would cost more than everything else.
//! A row holds the number of its process's row in `runs` and a counter instead, and
//! the view puts the columns `instance` and `event_id` together from those.
//!
//! **Durability.** `synchronous=NORMAL` with a write-ahead log (WAL). SQLite then
//! forces data to the disk only when it moves the WAL into the database, about once
//! per 4 MB, instead of after every batch. A crash of the process loses nothing
//! that was written. A power failure loses what the kernel had not written yet,
//! usually the last half minute; only what came before the last such move is
//! guaranteed. It cannot damage the database, as long as the disk honours flushes.
//! `FULL` would narrow the loss to seconds at the price of a flush every few
//! seconds, all day, which wears out SD cards and stalls on them. This is a log for
//! looking things up, not an audit trail, so that is the wrong trade.

use std::{
    fs::{self, OpenOptions},
    io,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, ErrorCode, OpenFlags};

/// Marks the file as ours: "BNCL". `file` shows it, and we check it before we
/// write to a file that is already there.
const APPLICATION_ID: i32 = 0x424e_434c;

/// The steps from an empty file to the current schema. The number of steps taken is
/// in the database as `user_version`.
///
/// Never edit a step that has been released. Add one instead, and a test that
/// brings the previous version up to date. Steps run on the log's own thread, so a
/// slow one delays the log, not DNS.
const MIGRATIONS: &[&str] = &[include_str!("schema_v1.sql"), include_str!("schema_v2.sql")];

/// How much the write-ahead log keeps of the disk after it was moved into the
/// database. Keeping it means that a full disk does not stop the log at once.
const WAL_KEEP_BYTES: i64 = 4 * 1024 * 1024;

/// Overwrites deleted queries with zeros, whole pages that become free included. "FAST"
/// would leave those as they are, and most queries are deleted by the page. The cost
/// is lost in the noise of the measurements.
const SECURE_DELETE: &str = "ON";

/// Memory for pages of the database, in KiB (the sign tells SQLite so).
const PAGE_CACHE: i64 = -4 * 1024;

/// How long to wait if another process is writing to the same file.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(2);

/// Why the log cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The operating system refused.
    #[error("{0}")]
    Io(#[from] io::Error),
    /// SQLite refused.
    #[error("{0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A newer version of this program wrote the file.
    #[error(
        "the file has format {found}, but this version only knows formats up to {known}; use the \
         newer version again, or move the file away to start a new log"
    )]
    Newer {
        /// The version in the file.
        found: usize,
        /// The last version we know.
        known: usize,
    },
    /// It is some other program's database.
    #[error("the file is a database of another program; move it away to start a new log")]
    NotOurs,
    /// SQLite could not use a write-ahead log.
    #[error(
        "the file system does not support what SQLite needs for its write-ahead log; a network \
         file system will not do"
    )]
    NoWal,
}

impl StoreError {
    /// Whether the contents of the file are damaged, so that trying again cannot
    /// help.
    pub fn is_corrupt(&self) -> bool {
        matches!(
            self.code(),
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
        )
    }

    /// Whether the disk, the file or another process is at fault, and not what we
    /// tried to write.
    pub fn may_pass(&self) -> bool {
        match self {
            Self::Sqlite(_) => !matches!(
                self.code(),
                None | Some(
                    ErrorCode::ConstraintViolation
                        | ErrorCode::TypeMismatch
                        | ErrorCode::TooBig
                        | ErrorCode::ApiMisuse
                        | ErrorCode::ParameterOutOfRange
                        | ErrorCode::Unknown
                )
            ),
            Self::Io(_) | Self::Newer { .. } | Self::NotOurs | Self::NoWal => true,
        }
    }

    fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Sqlite(error) => error.sqlite_error_code(),
            _ => None,
        }
    }
}

/// Opens the log for writing. Creates the directory, the file and the tables if
/// they are missing, and brings an older file up to date.
pub fn open(path: &Path) -> Result<Connection, StoreError> {
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)?;
    }
    // SQLite takes an empty file for a new database, and gives its other files the
    // same permissions. Who looks up what is nobody else's business.
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    let mut connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    let version = version(&connection, MIGRATIONS.len())?;
    if version == 0 {
        // Lets the file shrink if the limit is lowered. Only possible before the
        // first table exists.
        connection.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    }
    let mode: String =
        connection.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    if mode != "wal" {
        return Err(StoreError::NoWal);
    }
    connection.pragma_update(None, "synchronous", "NORMAL")?;
    connection.pragma_update_and_check(None, "journal_size_limit", WAL_KEEP_BYTES, |_| Ok(()))?;
    connection.pragma_update_and_check(None, "secure_delete", SECURE_DELETE, |_| Ok(()))?;
    settings(&connection)?;
    migrate(&mut connection, version, MIGRATIONS)?;
    Ok(connection)
}

/// Opens the log for reading only. Fails if there is none yet.
pub fn open_read_only(path: &Path) -> Result<Connection, StoreError> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    if version(&connection, MIGRATIONS.len())? < MIGRATIONS.len() {
        // The writer has not got round to it yet.
        return Err(io::Error::from(io::ErrorKind::NotFound).into());
    }
    settings(&connection)?;
    Ok(connection)
}

/// What readers and the writer have in common.
fn settings(connection: &Connection) -> rusqlite::Result<()> {
    connection.pragma_update(None, "cache_size", PAGE_CACHE)?;
    // The container has no writable directory for temporary files.
    connection.pragma_update(None, "temp_store", "MEMORY")?;
    // In case somebody plants a schema: do not run functions with side effects.
    connection.pragma_update(None, "trusted_schema", false)
}

/// The number of steps the database has been through. Refuses a file that we must
/// not touch.
fn version(connection: &Connection, known: usize) -> Result<usize, StoreError> {
    let number = |name| connection.pragma_query_value(None, name, |row| row.get::<_, i32>(0));
    let (id, version) = (number("application_id")?, number("user_version")?);
    let objects: i64 =
        connection.query_row("SELECT count(*) FROM sqlite_schema", (), |row| row.get(0))?;
    if (id, version, objects) == (0, 0, 0) {
        return Ok(0);
    }
    match usize::try_from(version) {
        Ok(version) if id == APPLICATION_ID && version > 0 => {
            if version > known {
                return Err(StoreError::Newer {
                    found: version,
                    known,
                });
            }
            Ok(version)
        }
        _ => Err(StoreError::NotOurs),
    }
}

/// Takes the steps after `done`, each completely or not at all.
fn migrate(connection: &mut Connection, done: usize, steps: &[&str]) -> Result<(), StoreError> {
    for (version, step) in (1_i64..).zip(steps).skip(done) {
        let transaction = connection.transaction()?;
        transaction.execute_batch(step)?;
        transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
        transaction.pragma_update(None, "user_version", version)?;
        transaction.commit()?;
        if done > 0 {
            tracing::info!(version, "brought the query log up to date");
        }
    }
    Ok(())
}

/// The file with something added to its name.
pub fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Where a damaged log goes.
pub fn aside(path: &Path) -> PathBuf {
    beside(path, ".corrupt")
}

/// Moves a damaged log out of the way, for whoever wants to rescue something, and
/// returns where it is. Replaces one that was moved before, so that they cannot
/// pile up.
pub fn set_aside(path: &Path) -> io::Result<PathBuf> {
    let aside = aside(path);
    fs::rename(path, &aside)?;
    // Its write-ahead log belongs to it, and must not meet the new database.
    let wal = beside(path, "-wal");
    if wal.exists() {
        fs::rename(&wal, beside(&aside, "-wal"))?;
    } else {
        let _ = fs::remove_file(beside(&aside, "-wal"));
    }
    match fs::remove_file(beside(path, "-shm")) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(aside),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::querylog::testing::Directory;

    #[test]
    fn a_new_log_is_private_and_uses_the_chosen_settings() {
        use std::os::unix::fs::PermissionsExt;
        let directory = Directory::new();
        let path = directory.log();
        let log = open(&path).unwrap();
        for file in [path.clone(), beside(&path, "-wal"), beside(&path, "-shm")] {
            let mode = fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", file.display());
        }
        let number = |name| log.pragma_query_value(None, name, |row| row.get::<_, i64>(0));
        assert_eq!(number("user_version").unwrap(), 2);
        assert_eq!(number("auto_vacuum").unwrap(), 2, "incremental");
        assert_eq!(number("synchronous").unwrap(), 1, "normal");
        assert_eq!(number("secure_delete").unwrap(), 1, "on, not fast");
        assert_eq!(number("temp_store").unwrap(), 2, "memory");
        drop(log);
        // Opening it again changes nothing, and it is still a WAL database.
        let log = open(&path).unwrap();
        let mode: String = log
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }

    #[test]
    fn an_older_log_is_brought_up_to_date_with_its_contents() {
        let directory = Directory::new();
        let mut log = Connection::open(directory.log()).unwrap();
        migrate(&mut log, 0, &MIGRATIONS[..1]).unwrap();
        log.execute(
            "INSERT INTO names (name, reversed) VALUES ('a.b', 'b.a')",
            (),
        )
        .unwrap();
        let steps = [
            MIGRATIONS[0],
            "ALTER TABLE names ADD COLUMN extra INTEGER NOT NULL DEFAULT 7",
        ];
        assert_eq!(version(&log, 2).unwrap(), 1);
        migrate(&mut log, 1, &steps).unwrap();
        assert_eq!(version(&log, 2).unwrap(), 2);
        let row: (String, i64) = log
            .query_row("SELECT name, extra FROM names", (), |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(row, ("a.b".to_owned(), 7));

        // A step that fails leaves no trace.
        let steps = [steps[0], steps[1], "CREATE TABLE half (x); NONSENSE"];
        migrate(&mut log, 2, &steps).unwrap_err();
        assert_eq!(version(&log, 3).unwrap(), 2);
        assert!(log.prepare("SELECT x FROM half").is_err());

        // And a program that only knows the first version refuses it.
        let error = version(&log, 1).unwrap_err();
        assert!(matches!(error, StoreError::Newer { found: 2, known: 1 }));
    }

    #[test]
    fn a_log_from_a_newer_version_is_left_alone() {
        let directory = Directory::new();
        let newer = MIGRATIONS.len() + 1;
        let log = open(&directory.log()).unwrap();
        log.pragma_update(None, "user_version", i64::try_from(newer).unwrap())
            .unwrap();
        drop(log);
        let before = fs::read(directory.log()).unwrap();
        for error in [
            open(&directory.log()).unwrap_err(),
            open_read_only(&directory.log()).unwrap_err(),
        ] {
            assert!(matches!(error, StoreError::Newer { found, .. } if found == newer));
            assert!(!error.is_corrupt());
        }
        assert_eq!(fs::read(directory.log()).unwrap(), before);
    }

    /// From version 1, which 0.2.0 to 0.4.0 write, to 2. Also while such a program still
    /// has the log open, as during an upgrade in Kubernetes.
    #[test]
    fn logs_of_version_1_learn_about_dot_and_doh() {
        let directory = Directory::new();
        let mut old = Connection::open(directory.log()).unwrap();
        old.pragma_update_and_check(None, "journal_mode", "WAL", |_| Ok(()))
            .unwrap();
        migrate(&mut old, 0, &MIGRATIONS[..1]).unwrap();
        old.execute_batch(
            "INSERT INTO runs VALUES (1, 'aa', 'node-1');
             INSERT INTO clients VALUES (1, '192.168.1.7');
             INSERT INTO names VALUES (1, 'a.test', 'test.a');",
        )
        .unwrap();
        let add = |log: &Connection, number: i64, protocol: i64| {
            log.execute(
                "INSERT INTO queries (id, run, sequence, client, name, outcome, protocol, type,
                     rcode, dnssec, total) VALUES (?1, 1, ?1, 1, 1, 0, ?2, 1, 0, 1, 42)",
                (number, protocol),
            )
            .unwrap();
        };
        let all = |log: &Connection| -> Vec<String> {
            log.prepare("SELECT event_id || ' ' || name || ' ' || protocol FROM query_log")
                .unwrap()
                .query_map((), |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        add(&old, 1, 0);
        add(&old, 2, 1);
        let before = all(&old);
        assert_eq!(before, ["aa-1 a.test udp", "aa-2 a.test tcp"]);

        let new = open(&directory.log()).unwrap();
        assert_eq!(version(&new, 2).unwrap(), 2);
        assert_eq!(all(&new), before);
        add(&old, 3, 0);
        add(&new, 4, 2);
        add(&new, 5, 3);
        let added = ["aa-3 a.test udp", "aa-4 a.test dot", "aa-5 a.test doh"];
        assert_eq!(all(&new)[2..], added);
    }

    #[test]
    fn the_database_of_another_program_is_left_alone() {
        let directory = Directory::new();
        let other = Connection::open(directory.log()).unwrap();
        other.execute_batch("CREATE TABLE theirs (x)").unwrap();
        drop(other);
        let before = fs::read(directory.log()).unwrap();
        let error = open(&directory.log()).unwrap_err();
        assert!(matches!(error, StoreError::NotOurs) && !error.is_corrupt());
        assert_eq!(fs::read(directory.log()).unwrap(), before);
    }
}
