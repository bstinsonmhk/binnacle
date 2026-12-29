//! Reading the seed file, noticing changes, and the last good copy.
//!
//! **The file is read every [`INTERVAL`].** A watch on the file system would save
//! nothing that matters: a file of at most 1 MiB is read from memory, Kubernetes takes up
//! to a minute to deliver a changed `ConfigMap`, and its nodes run out of inotify
//! instances. Opening the path each time also follows the symbolic link that Kubernetes
//! swaps, and finds the new file if an editor replaces the old one.
//!
//! A change counts once two readings in a row agree, so that a file is not used while it
//! is being written. That cannot catch a writer that pauses for longer. `ConfigMap`s are
//! swapped as a whole; for a plain file, `docs/seed.md` says to write another one and
//! rename it.

use std::{
    fs::{self, DirBuilder, File},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use super::{MAX_BYTES, Seed};

/// The time between two readings.
pub const INTERVAL: Duration = Duration::from_secs(2);

/// Where the last good copy is within the state directory, and who may read it: only
/// the user that we run as, because the addresses of blocklists can contain secrets.
const DIRECTORY: &str = "seed";
const FILE: &str = "last-good.yaml";
const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// What reading the file gave: its content, or why there is none.
pub type Reading = Result<Vec<u8>, String>;

/// Reads the file, or a little more than the limit if it is too large. This can take
/// time, so it must not run on a thread that serves queries.
pub fn read(path: &Path) -> Reading {
    let explain = |error: io::Error| format!("{}: cannot read the file: {error}", path.display());
    // Opening a named pipe would wait for somebody to write to it.
    if !fs::metadata(path).map_err(explain)?.is_file() {
        return Err(format!("{}: this is not a file", path.display()));
    }
    let mut content = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_BYTES as u64 + 1).read_to_end(&mut content))
        .map_err(explain)?;
    Ok(content)
}

/// Turns a reading into a seed. The error has one line for each problem.
pub fn parse(reading: &Reading, path: &Path) -> Result<Seed, String> {
    let content = reading.as_ref().map_err(Clone::clone)?;
    Seed::parse(content, path).map_err(|error| error.to_string())
}

/// Decides which readings are a change that has to be dealt with.
#[derive(Debug)]
pub struct Changes {
    /// The last reading that was dealt with, whether it was good or not. So the same
    /// broken file is reported once.
    handled: Reading,
    /// A different one that has been seen once.
    pending: Option<Reading>,
    /// Whether two readings in a row were like `handled`.
    confirmed: bool,
}

/// What a reading means.
#[derive(Debug, PartialEq, Eq)]
pub enum Step<'a> {
    /// There is nothing to do, or not yet.
    Wait,
    /// The reading at the start, which had to be used at once, was not half of a file:
    /// the next one is the same. Comes at most once.
    Confirmed(&'a Reading),
    /// This is new.
    Changed(&'a Reading),
}

impl Changes {
    /// Starts with a reading that was dealt with already.
    pub fn after(handled: Reading) -> Self {
        Self {
            handled,
            pending: None,
            confirmed: false,
        }
    }

    /// Takes the next reading.
    pub fn next(&mut self, reading: Reading) -> Step<'_> {
        if reading == self.handled {
            // If there was another one in between, somebody is writing.
            if self.pending.take().is_some() || self.confirmed {
                return Step::Wait;
            }
            self.confirmed = true;
            return Step::Confirmed(&self.handled);
        }
        if self.pending.as_ref() != Some(&reading) {
            self.pending = Some(reading);
            return Step::Wait;
        }
        self.pending = None;
        self.confirmed = true;
        self.handled = reading;
        Step::Changed(&self.handled)
    }
}

/// The last good copy in the state directory.
#[derive(Clone, Debug)]
pub struct LastGood {
    directory: PathBuf,
}

impl LastGood {
    /// Uses a directory below `state`, which need not exist yet.
    pub fn new(state: &Path) -> Self {
        Self {
            directory: state.join(DIRECTORY),
        }
    }

    /// Where the copy is.
    pub fn path(&self) -> PathBuf {
        self.directory.join(FILE)
    }

    /// Reads the copy and checks it like any other file. `None` if there is none.
    pub fn load(&self) -> Option<Result<Seed, String>> {
        let path = self.path();
        // A link to nowhere is an error to report, not a missing copy.
        fs::symlink_metadata(&path).ok()?;
        Some(parse(&read(&path), &path))
    }

    /// Replaces the copy. After a crash there is either the old one or the new one.
    pub fn save(&self, content: &[u8]) -> io::Result<()> {
        // The state directory is for the operator to protect.
        if let Some(state) = self.directory.parent() {
            fs::create_dir_all(state)?;
        }
        match DirBuilder::new()
            .mode(DIRECTORY_MODE)
            .create(&self.directory)
        {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        let partial = self.directory.join(format!("{FILE}.partial"));
        // Left over from a crash, perhaps with other permissions.
        match fs::remove_file(&partial) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(&partial)?;
        file.write_all(content)?;
        file.sync_all()?;
        fs::rename(&partial, self.path())?;
        // Makes the new name survive a power cut.
        File::open(&self.directory)?.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// A directory that is removed at the end of the test.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let name = format!("binnacle-seed-{name}-{}", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_change_counts_when_two_readings_agree() {
        let good = |text: &str| Reading::Ok(text.as_bytes().to_vec());
        let gone = || Reading::Err("gone".to_owned());
        let mut changes = Changes::after(good("a"));
        // Still being written.
        assert_eq!(changes.next(good("a b")), Step::Wait);
        assert_eq!(changes.next(good("a b c")), Step::Wait);
        assert_eq!(changes.next(good("a b c")), Step::Changed(&good("a b c")));
        assert_eq!(changes.next(good("a b c")), Step::Wait);
        // Gone for a moment, as when an editor replaces the file.
        assert_eq!(changes.next(gone()), Step::Wait);
        assert_eq!(changes.next(good("a b c")), Step::Wait);
        assert_eq!(changes.next(gone()), Step::Wait);
        assert_eq!(changes.next(gone()), Step::Changed(&gone()));
        assert_eq!(changes.next(gone()), Step::Wait);
        // Back to what it was is a change as well.
        assert_eq!(changes.next(good("a b c")), Step::Wait);
        assert_eq!(changes.next(good("a b c")), Step::Changed(&good("a b c")));
    }

    #[test]
    fn the_first_reading_is_confirmed_once_by_an_equal_one() {
        let good = |text: &str| Reading::Ok(text.as_bytes().to_vec());
        let mut changes = Changes::after(good("a"));
        assert_eq!(changes.next(good("a b")), Step::Wait);
        assert_eq!(changes.next(good("a")), Step::Wait);
        assert_eq!(changes.next(good("a")), Step::Confirmed(&good("a")));
        assert_eq!(changes.next(good("a")), Step::Wait);
        // Half of a file at the start is never confirmed.
        let mut changes = Changes::after(good("a"));
        assert_eq!(changes.next(good("a b")), Step::Wait);
        assert_eq!(changes.next(good("a b")), Step::Changed(&good("a b")));
        assert_eq!(changes.next(good("a b")), Step::Wait);
    }

    #[test]
    fn only_a_file_of_a_reasonable_size_is_read() {
        let scratch = Scratch::new("read");
        let path = scratch.0.join("seed.yaml");
        assert!(read(&path).unwrap_err().contains("seed.yaml"));
        assert!(read(&scratch.0).unwrap_err().contains("not a file"));
        // Never ends.
        assert!(read(Path::new("/dev/zero")).is_err());
        fs::write(&path, vec![b'#'; 2 * MAX_BYTES]).unwrap();
        let reading = read(&path);
        assert_eq!(reading.as_ref().unwrap().len(), MAX_BYTES + 1);
        assert!(parse(&reading, &path).unwrap_err().contains("larger"));
    }

    #[test]
    fn the_last_good_copy_is_private_and_checked_again() {
        let scratch = Scratch::new("saved");
        let copy = LastGood::new(&scratch.0.join("state"));
        assert!(copy.load().is_none());
        for ttl in [1, 2] {
            let text = format!("version: 1\nblocking: {{ttl: {ttl}}}\n");
            copy.save(text.as_bytes()).unwrap();
            assert_eq!(copy.load().unwrap().unwrap().blocking().ttl, Some(ttl));
        }
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&copy.path()), FILE_MODE);
        assert_eq!(mode(&copy.directory), DIRECTORY_MODE);
        fs::write(copy.path(), "version: 1\nttl: 5").unwrap();
        assert!(copy.load().unwrap().unwrap_err().contains(":2:"));
    }
}
