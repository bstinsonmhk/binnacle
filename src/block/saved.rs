//! The last good copy of each list, in the state directory.
//!
//! A file holds one line of JSON and then the list as it was downloaded, not the
//! names in it, so that a change of format or limits applies to the copy too. One
//! file, because two could disagree after a crash. When the server last confirmed
//! the copy is the file's modification time, which costs no rewriting.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    time::SystemTime,
};

use ring::digest::{SHA256, digest};
use serde_json::{Value, json};

use super::fetch::Validators;
use crate::files;

/// The directory within the state directory.
const DIRECTORY: &str = "blocklists";

/// The version of the first line.
const VERSION: u64 = 1;

/// The longest first line.
const MAX_HEADER: usize = 64 * 1024;

/// Who may use the directory and the files: only the user that we run as. The first
/// line of a file has the full URL of the list, which may contain a token.
const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// A copy that was read back.
#[derive(Debug, PartialEq, Eq)]
pub struct SavedCopy {
    /// The list as it was downloaded.
    pub body: Vec<u8>,
    /// What to ask the server for changes with.
    pub validators: Validators,
    /// When the server last said that this is the current list.
    pub confirmed: SystemTime,
}

/// Where the copies are.
#[derive(Clone, Debug)]
pub struct SavedCopies {
    directory: PathBuf,
}

impl SavedCopies {
    /// Uses a directory below `state`, which need not exist yet.
    pub fn new(state: &Path) -> Self {
        Self {
            directory: state.join(DIRECTORY),
        }
    }

    /// Takes away the permissions that others have to copies from earlier versions
    /// or from a backup. Links are left alone.
    pub fn make_private(&self) -> io::Result<()> {
        let entries = match fs::symlink_metadata(&self.directory) {
            Ok(found) if found.is_dir() => {
                restrict(&self.directory, &found, DIRECTORY_MODE)?;
                fs::read_dir(&self.directory)?
            }
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            let done = entry.metadata().and_then(|found| {
                if found.is_file() {
                    restrict(&entry.path(), &found, FILE_MODE)?;
                }
                Ok(())
            });
            match done {
                // Another process that is about to stop has just finished writing it.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                other => other?,
            }
        }
        Ok(())
    }

    /// The file of the list from this URL.
    pub fn path(&self, url: &str) -> PathBuf {
        let digest = hex(digest(&SHA256, url.as_bytes()).as_ref());
        let short = digest.get(..32).unwrap_or(&digest);
        self.directory.join(format!("{short}.list"))
    }

    /// Reads the copy of a list, if there is one. Refuses one that is damaged,
    /// belongs to another URL or is larger than `max_bytes`.
    pub fn load(&self, url: &str, max_bytes: usize) -> io::Result<Option<SavedCopy>> {
        let file = match File::open(self.path(url)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let confirmed = file.metadata()?.modified()?;
        let limit = max_bytes.saturating_add(MAX_HEADER);
        let mut content = Vec::new();
        file.take(limit as u64 + 1).read_to_end(&mut content)?;

        let end = content
            .iter()
            .take(MAX_HEADER)
            .position(|byte| *byte == b'\n')
            .ok_or_else(|| damaged("it has no first line"))?;
        let body = content.split_off(end + 1);
        let header: Value = serde_json::from_slice(&content)
            .map_err(|_| damaged("its first line is unreadable"))?;
        let text = |name: &str| header.get(name).and_then(Value::as_str).map(str::to_owned);
        if header.get("version").and_then(Value::as_u64) != Some(VERSION) {
            return Err(damaged("another version wrote it"));
        }
        if text("url").as_deref() != Some(url) {
            return Err(damaged("it belongs to another list"));
        }
        if body.len() > max_bytes {
            return Err(damaged("it is larger than the limit"));
        }
        if text("sha256") != Some(hex(digest(&SHA256, &body).as_ref())) {
            return Err(damaged("its checksum is wrong"));
        }
        Ok(Some(SavedCopy {
            body,
            validators: Validators {
                url: text("validators_url").unwrap_or_default(),
                etag: text("etag"),
                last_modified: text("last_modified"),
            },
            confirmed,
        }))
    }

    /// Replaces the copy of a list as a whole, see [`files::replace`].
    pub fn save(&self, url: &str, body: &[u8], validators: &Validators) -> io::Result<()> {
        // The mode is for a new directory. The state directory above it is for the
        // operator to protect.
        if let Some(state) = self.directory.parent() {
            fs::create_dir_all(state)?;
        }
        match fs::DirBuilder::new()
            .mode(DIRECTORY_MODE)
            .create(&self.directory)
        {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        let header = json!({
            "version": VERSION,
            "url": url,
            "validators_url": validators.url,
            "etag": validators.etag,
            "last_modified": validators.last_modified,
            "sha256": hex(digest(&SHA256, body).as_ref()),
        });
        files::replace(&self.path(url), FILE_MODE, |file| {
            writeln!(file, "{header}")?;
            file.write_all(body)
        })
    }

    /// Notes that the server confirmed the copy just now.
    pub fn confirm(&self, url: &str) -> io::Result<()> {
        File::options()
            .write(true)
            .open(self.path(url))?
            .set_modified(SystemTime::now())
    }
}

/// Changes the mode if it permits more than it should. Not otherwise, because a volume may not
/// support it.
fn restrict(path: &Path, found: &fs::Metadata, mode: u32) -> io::Result<()> {
    let excess = found.permissions().mode() & 0o777 & !mode;
    if excess == 0 {
        return Ok(());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn damaged(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicBool, Ordering::Relaxed},
        time::Duration,
    };

    use super::*;
    use crate::block::testing::Directory;

    const URL: &str = "https://lists.example/ads.txt";

    fn validators() -> Validators {
        Validators {
            url: "https://cdn.example/ads.txt".to_owned(),
            etag: Some("\"abc\"".to_owned()),
            last_modified: None,
        }
    }

    #[test]
    fn a_copy_comes_back_as_it_was_saved() {
        let state = Directory::new();
        let copies = SavedCopies::new(&state.path().join("not/there/yet"));
        assert_eq!(copies.load(URL, 100).unwrap(), None);
        for body in [&b"first\n\xff\0"[..], b"second\n"] {
            copies.save(URL, body, &validators()).unwrap();
            let copy = copies.load(URL, 100).unwrap().unwrap();
            assert_eq!(copy.body, body);
            assert_eq!(copy.validators, validators());
        }
        assert_eq!(copies.load("https://other.example/", 100).unwrap(), None);
        // Nothing else is left behind.
        assert_eq!(fs::read_dir(&copies.directory).unwrap().count(), 1);
    }

    #[test]
    fn copies_are_private_and_older_ones_become_so() {
        let state = Directory::new();
        let copies = SavedCopies::new(state.path());
        copies.make_private().unwrap();
        copies.save(URL, b"x", &validators()).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let file = copies.path(URL);
        assert_eq!((mode(&copies.directory), mode(&file)), (0o700, 0o600));

        let open = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        // As an earlier version left them, and a file that a link leads to.
        let elsewhere = state.path().join("elsewhere");
        fs::write(&elsewhere, b"").unwrap();
        std::os::unix::fs::symlink(&elsewhere, copies.directory.join("link")).unwrap();
        open(&elsewhere, 0o644);
        open(&file, 0o644);
        open(&copies.directory, 0o755);
        copies.make_private().unwrap();
        assert_eq!((mode(&copies.directory), mode(&file)), (0o700, 0o600));
        assert_eq!(mode(&elsewhere), 0o644);
    }

    /// The new process does this at its start, while the old one may be saving: a file
    /// can be there when the directory is listed and renamed when it is looked at.
    #[test]
    fn making_copies_private_survives_another_process_that_saves() {
        let state = Directory::new();
        let copies = SavedCopies::new(state.path());
        copies.save(URL, b"0", &validators()).unwrap();
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..500 {
                    copies.save(URL, b"x", &validators()).unwrap();
                }
                done.store(true, Relaxed);
            });
            let mut result = Ok(());
            while !done.load(Relaxed) && result.is_ok() {
                result = copies.make_private();
            }
            result.unwrap();
        });
        assert!(copies.load(URL, 100).unwrap().is_some());
    }

    #[test]
    fn confirming_a_copy_makes_it_new_again() {
        let state = Directory::new();
        let copies = SavedCopies::new(state.path());
        copies.save(URL, b"x", &validators()).unwrap();
        let old = SystemTime::now() - Duration::from_secs(86_400);
        let file = File::options().write(true).open(copies.path(URL)).unwrap();
        file.set_modified(old).unwrap();
        let age = || {
            let copy = copies.load(URL, 100).unwrap().unwrap();
            copy.confirmed.elapsed().unwrap_or_default().as_secs()
        };
        assert!(age() >= 86_399);
        copies.confirm(URL).unwrap();
        assert!(age() < 60);
    }

    #[test]
    fn a_damaged_copy_is_refused() {
        let state = Directory::new();
        let copies = SavedCopies::new(state.path());
        copies.save(URL, b"0123456789", &validators()).unwrap();
        assert!(copies.load(URL, 9).is_err());
        let path = copies.path(URL);
        let good = fs::read(&path).unwrap();

        let (short, _) = good.split_at(good.len() - 1);
        let mut flipped = good.clone();
        *flipped.last_mut().unwrap() ^= 1;
        let foreign = String::from_utf8(good.clone()).unwrap();
        let foreign = foreign.replace("lists.example", "other.example");
        for content in [
            short,
            &flipped,
            foreign.as_bytes(),
            b"",
            b"\n",
            b"{}\n",
            b"[1",
        ] {
            fs::write(&path, content).unwrap();
            assert!(copies.load(URL, 100).is_err());
        }
        fs::write(&path, good).unwrap();
        assert!(copies.load(URL, 100).unwrap().is_some());
    }
}
