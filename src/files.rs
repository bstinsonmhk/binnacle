//! Replacing a file as a whole, also while another process does the same.
//!
//! During an upgrade the new process can start before the old one has stopped, so two
//! of them may share the state directory for a while.

use std::{
    fs::{self, File},
    io,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::Duration,
};

use ring::rand::{SecureRandom, SystemRandom};

/// The end of the names of files that are being written.
const PARTIAL: &str = "partial";

/// After this time without a change, nobody is writing such a file any more.
const ABANDONED: Duration = Duration::from_secs(600);

/// Replaces a file with what `write` writes. Whoever reads it gets all of the old
/// content or all of the new, also after a crash. If several processes do this at once,
/// the last one wins.
///
/// The new content is first written to another file in the same directory. Its name is
/// random and not made from the process id, because in containers that is often 1 for
/// all of them.
pub fn replace(
    path: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let directory = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    remove_abandoned(directory);
    let mut random = [0; 8];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| io::Error::other("the system has no random numbers"))?;
    let random = data_encoding::HEXLOWER.encode(&random);
    let partial = path.with_extension(format!("{random}.{PARTIAL}"));
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&partial)?;
    let written = write(&mut file)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&partial, path));
    if let Err(error) = written {
        // The disk may be full, and this is what fills it.
        let _ = fs::remove_file(&partial);
        return Err(error);
    }
    // Makes the new name survive a power cut.
    File::open(directory)?.sync_all()
}

/// Removes what a crash left behind. If this fails, only space is lost.
fn remove_abandoned(directory: &Path) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let abandoned = entry.metadata().is_ok_and(|found| {
            let age = found.modified().ok().and_then(|time| time.elapsed().ok());
            found.is_file() && age.is_some_and(|age| age > ABANDONED)
        });
        if abandoned && path.extension().is_some_and(|it| it == PARTIAL) {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        sync::{
            Barrier,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
        time::SystemTime,
    };

    use super::*;
    use crate::block::testing::Directory;

    fn names(directory: &Path) -> Vec<String> {
        let entries = fs::read_dir(directory).unwrap();
        let mut names: Vec<_> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Threads stand for processes: they share the process id too, and otherwise nothing
    /// that [`replace`] uses.
    #[test]
    fn writers_at_the_same_time_do_not_mix_their_files() {
        const WRITERS: u8 = 4;
        const ROUNDS: usize = 50;
        let directory = Directory::new();
        let path = directory.path().join("file.yaml");
        // Of different lengths, so that a mixture or a part is noticed.
        let content = |writer: u8| vec![b'a' + writer; 20_000 * (usize::from(writer) + 1)];
        let whole = |found: &[u8]| (0..WRITERS).any(|writer| found == content(writer));
        fs::write(&path, content(0)).unwrap();
        let start = Barrier::new(usize::from(WRITERS) + 1);
        let done = AtomicUsize::new(0);
        thread::scope(|scope| {
            for writer in 0..WRITERS {
                let (path, start, done) = (&path, &start, &done);
                scope.spawn(move || {
                    start.wait();
                    let results: Vec<_> = (0..ROUNDS)
                        .map(|_| {
                            replace(path, 0o600, |file| {
                                // In pieces, as a large file is written.
                                let content = content(writer);
                                content.chunks(1000).try_for_each(|it| file.write_all(it))
                            })
                        })
                        .collect();
                    done.fetch_add(1, Ordering::SeqCst);
                    for result in results {
                        result.unwrap();
                    }
                });
            }
            start.wait();
            while done.load(Ordering::SeqCst) < usize::from(WRITERS) {
                let found = fs::read(&path).unwrap();
                assert!(whole(&found), "{} bytes, not of one writer", found.len());
            }
        });
        assert!(whole(&fs::read(&path).unwrap()));
        assert_eq!(names(directory.path()), ["file.yaml"]);
    }

    #[test]
    fn a_failure_changes_nothing_and_leaves_nothing_behind() {
        let directory = Directory::new();
        let path = directory.path().join("file");
        fs::write(&path, "old").unwrap();
        let result = replace(&path, 0o600, |file| {
            file.write_all(b"ne")?;
            Err(io::ErrorKind::StorageFull.into())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::StorageFull);
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(names(directory.path()), ["file"]);
    }

    #[test]
    fn only_old_files_of_a_crash_are_removed() {
        let directory = Directory::new();
        let old = SystemTime::now() - 2 * ABANDONED;
        for (name, time) in [
            ("a.partial", old),
            ("b.0123.partial", old),
            ("busy.4567.partial", SystemTime::now()),
            ("other.yaml", old),
        ] {
            let file = File::create(directory.path().join(name)).unwrap();
            file.set_modified(time).unwrap();
        }
        replace(&directory.path().join("file"), 0o600, |_| Ok(())).unwrap();
        assert_eq!(
            names(directory.path()),
            ["busy.4567.partial", "file", "other.yaml"]
        );
    }
}
