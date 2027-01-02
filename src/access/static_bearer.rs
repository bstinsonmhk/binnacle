//! One token for everybody, from a file such as a mounted Kubernetes Secret.
//!
//! The token itself is forgotten after loading. What stays is its HMAC under a random key
//! that is made for each load. `ring::hmac::verify` computes the HMAC of what a caller
//! sends and compares the two in constant time. Both are 32 bytes, so neither the content
//! nor the length of the right token affects how long this takes. Only the length of what
//! the caller sent does, and the caller knows that.

use std::{
    fmt,
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::PermissionsExt,
    path::Path,
};

use async_trait::async_trait;
use ring::{hmac, rand::SystemRandom};

use super::{AccessCheck, Credentials, Denied, Identity, IdentityKind, Scope, Scopes};

/// The shortest token, in characters: 128 random bits, written in hexadecimal.
pub const MIN_TOKEN_LENGTH: usize = 32;

/// The longest token, in characters. Longer ones may not fit into a request.
pub const MAX_TOKEN_LENGTH: usize = 1024;

/// Permissions that the file must not have: writing for its group, anything for others.
/// The group may read, because Kubernetes gives a Secret to a user other than root in
/// this way (`fsGroup`).
const REFUSED_MODE: u32 = 0o027;

/// The subject of everybody who has the token.
const SUBJECT: &str = "static-token";

/// Why a token file is not accepted. None of these contains any of its content.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// It is missing or unreadable.
    #[error("cannot read the token file: {0}")]
    Read(#[from] io::Error),
    /// It is a directory or something else.
    #[error("the token file is not a regular file")]
    NotAFile,
    /// Too many users have access to it.
    #[error(
        "the token file has mode {0:04o}: other users must have no access to it, \
         and its group must not be able to write it"
    )]
    Permissions(u32),
    /// There is nothing in it, or only a line break.
    #[error("the token file is empty")]
    Empty,
    /// It can be guessed too easily.
    #[error("the token is shorter than {MIN_TOKEN_LENGTH} characters")]
    TooShort,
    /// It may not fit into a request.
    #[error("the token is longer than {MAX_TOKEN_LENGTH} characters")]
    TooLong,
    /// It could not be sent in a header.
    #[error("the token has characters other than printable ASCII, or spaces or more than one line")]
    Characters,
    /// There is no key to protect it with.
    #[error("the system has no random numbers")]
    Random,
}

/// Lets those in who have the token, for reading and for writing.
///
/// There is no way to make one without a good token.
pub struct StaticBearer {
    key: hmac::Key,
    expected: hmac::Tag,
}

impl StaticBearer {
    /// Reads the token from a file. This can take time, so it must not run on a thread
    /// that serves queries. After an error, the API must not be served.
    pub fn load(path: &Path) -> Result<Self, TokenError> {
        Self::new(&read(path)?)
    }

    /// Takes the content of a token file.
    fn new(content: &[u8]) -> Result<Self, TokenError> {
        let token = token(content)?;
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
            .map_err(|_| TokenError::Random)?;
        let expected = hmac::sign(&key, token);
        Ok(Self { key, expected })
    }
}

/// Reads a little more than the longest token at most.
fn read(path: &Path) -> Result<Vec<u8>, TokenError> {
    // Opening a named pipe would wait for somebody to write to it.
    if !fs::metadata(path)?.is_file() {
        return Err(TokenError::NotAFile);
    }
    let file = File::open(path)?;
    // Of the file that is open, because another one may have taken its place.
    let mode = file.metadata()?.permissions().mode() & 0o7777;
    if mode & REFUSED_MODE != 0 {
        return Err(TokenError::Permissions(mode));
    }
    let mut content = Vec::new();
    // Room for a line break, and one byte more to notice that it is too long.
    file.take(MAX_TOKEN_LENGTH as u64 + 3)
        .read_to_end(&mut content)?;
    Ok(content)
}

/// Checks the content of a token file and removes one line break at its end.
fn token(content: &[u8]) -> Result<&[u8], TokenError> {
    let token = content
        .strip_suffix(b"\r\n")
        .or_else(|| content.strip_suffix(b"\n"))
        .unwrap_or(content);
    if token.is_empty() {
        Err(TokenError::Empty)
    } else if !token.iter().all(u8::is_ascii_graphic) {
        Err(TokenError::Characters)
    } else if token.len() < MIN_TOKEN_LENGTH {
        Err(TokenError::TooShort)
    } else if token.len() > MAX_TOKEN_LENGTH {
        Err(TokenError::TooLong)
    } else {
        Ok(token)
    }
}

#[async_trait]
impl AccessCheck for StaticBearer {
    async fn authorize(
        &self,
        credentials: &Credentials<'_>,
        needed: Scope,
    ) -> Result<Identity, Denied> {
        let token = credentials.bearer().ok_or(Denied::Unauthenticated)?;
        hmac::verify(&self.key, token.as_bytes(), self.expected.as_ref())
            .map_err(|_| Denied::Unauthenticated)?;
        Identity {
            subject: SUBJECT.to_owned(),
            scopes: Scopes::default().with(Scope::Read).with(Scope::Write),
            kind: IdentityKind::StaticToken,
        }
        .permit(needed)
    }
}

impl fmt::Debug for StaticBearer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Not the HMAC either: nobody needs it.
        f.debug_struct("StaticBearer").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        os::unix::fs::symlink,
        path::PathBuf,
        sync::{Arc, Mutex},
    };

    use axum::http::{HeaderMap, HeaderValue, header::AUTHORIZATION};

    use super::*;
    use crate::block::testing::Directory;

    const TOKEN: &str = "k3s.Secret-0123456789~abcdef+/==";

    fn write(directory: &Directory, content: &[u8], mode: u32) -> PathBuf {
        let path = directory.path().join("token");
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn load(content: &[u8]) -> Result<StaticBearer, TokenError> {
        let directory = Directory::new();
        StaticBearer::load(&write(&directory, content, 0o400))
    }

    /// Asks the way a handler does: through the trait, with the headers of a request.
    async fn ask(
        check: &dyn AccessCheck,
        header: Option<&str>,
        needed: Scope,
    ) -> Result<Identity, Denied> {
        let mut headers = HeaderMap::new();
        if let Some(value) = header {
            headers.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        }
        check
            .authorize(&Credentials::from_headers(&headers), needed)
            .await
    }

    #[tokio::test]
    async fn the_right_token_may_read_and_write() {
        let check = load(TOKEN.as_bytes()).unwrap();
        for needed in [Scope::Read, Scope::Write] {
            let identity = ask(&check, Some(&format!("Bearer {TOKEN}")), needed).await;
            let identity = identity.unwrap();
            assert_eq!(identity.subject, "static-token");
            assert_eq!(identity.kind, IdentityKind::StaticToken);
            assert!(identity.scopes.contains(Scope::Read));
            assert!(identity.scopes.contains(Scope::Write));
        }
    }

    #[tokio::test]
    async fn everything_else_gets_the_same_answer() {
        let check = load(TOKEN.as_bytes()).unwrap();
        let wrong = [
            // One character differs: the first, the last, or its letter case.
            format!("Bearer K{}", &TOKEN[1..]),
            format!("Bearer {}-", &TOKEN[..TOKEN.len() - 1]),
            format!("Bearer {}", TOKEN.to_lowercase()),
            // Too short, too long, nothing in common.
            format!("Bearer {}", &TOKEN[..TOKEN.len() - 1]),
            format!("Bearer {TOKEN}="),
            format!("Bearer {}", "x".repeat(10_000)),
            "Bearer x".to_owned(),
            // No bearer token at all.
            format!("Basic {TOKEN}"),
            format!("Bearer{TOKEN}"),
            format!("Bearer {TOKEN} {TOKEN}"),
            TOKEN.to_owned(),
            "Bearer".to_owned(),
            "Bearer ".to_owned(),
            String::new(),
        ];
        for needed in [Scope::Read, Scope::Write] {
            let missing = ask(&check, None, needed).await;
            assert_eq!(missing, Err(Denied::Unauthenticated));
            for header in &wrong {
                assert_eq!(ask(&check, Some(header), needed).await, missing, "{header}");
            }
        }
    }

    #[tokio::test]
    async fn one_line_break_at_the_end_does_not_belong_to_the_token() {
        for end in ["", "\n", "\r\n"] {
            let check = load(format!("{TOKEN}{end}").as_bytes()).unwrap();
            let header = format!("Bearer {TOKEN}");
            assert!(ask(&check, Some(&header), Scope::Read).await.is_ok());
        }
    }

    #[test]
    fn a_token_has_a_shortest_and_a_longest_length() {
        for end in ["", "\n", "\r\n"] {
            let load = |length| load(format!("{}{end}", "x".repeat(length)).as_bytes());
            assert!(matches!(load(0), Err(TokenError::Empty)));
            assert!(matches!(load(1), Err(TokenError::TooShort)));
            assert!(matches!(load(31), Err(TokenError::TooShort)));
            assert!(load(32).is_ok());
            assert!(load(1024).is_ok());
            assert!(matches!(load(1025), Err(TokenError::TooLong)));
            assert!(matches!(load(100_000), Err(TokenError::TooLong)));
        }
    }

    #[test]
    fn a_token_that_cannot_be_sent_is_refused() {
        for bad in [
            &b"\0"[..],
            b"\x07",
            b"\x7f",
            b"\t",
            b" ",
            b"\n",
            b"\r",
            b"\xff",
            "é".as_bytes(),
        ] {
            let token = TOKEN.as_bytes();
            for content in [
                [bad, token].concat(),
                [token, bad, token].concat(),
                [token, bad, b"\n"].concat(),
            ] {
                // "\r" before the line break at the end is a part of it.
                if content.ends_with(b"\r\n") {
                    continue;
                }
                assert!(
                    matches!(load(&content), Err(TokenError::Characters)),
                    "{content:?}"
                );
            }
        }
    }

    #[test]
    fn without_a_token_file_there_is_no_check_to_serve_with() {
        let directory = Directory::new();
        let missing = StaticBearer::load(&directory.path().join("missing"));
        assert!(
            matches!(missing, Err(TokenError::Read(error)) if error.kind() == io::ErrorKind::NotFound)
        );
        let itself = StaticBearer::load(directory.path());
        assert!(matches!(itself, Err(TokenError::NotAFile)));
        // Never ends.
        let device = StaticBearer::load(Path::new("/dev/zero"));
        assert!(matches!(device, Err(TokenError::NotAFile)));
    }

    #[test]
    fn a_file_that_others_can_read_or_change_is_refused() {
        let directory = Directory::new();
        for (mode, good) in [
            (0o400, true),
            (0o600, true),
            (0o440, true),
            (0o640, true),
            (0o404, false),
            (0o644, false),
            (0o444, false),
            (0o420, false),
            (0o660, false),
            (0o402, false),
            (0o401, false),
        ] {
            let path = write(&directory, TOKEN.as_bytes(), mode);
            match StaticBearer::load(&path) {
                Ok(_) => assert!(good, "{mode:o}"),
                Err(TokenError::Permissions(found)) => {
                    assert!(!good, "{mode:o}");
                    assert_eq!(found, mode);
                }
                Err(other) => panic!("{mode:o}: {other}"),
            }
            fs::remove_file(path).unwrap();
        }
    }

    /// Kubernetes mounts a Secret as links, which themselves have mode 0777.
    #[test]
    fn the_links_of_a_mounted_secret_are_followed() {
        let directory = Directory::new();
        let data = directory.path().join("..2027_01_02");
        fs::create_dir(&data).unwrap();
        fs::write(data.join("token"), TOKEN).unwrap();
        fs::set_permissions(data.join("token"), fs::Permissions::from_mode(0o440)).unwrap();
        symlink("..2027_01_02", directory.path().join("..data")).unwrap();
        let path = directory.path().join("token");
        symlink("..data/token", &path).unwrap();
        assert!(StaticBearer::load(&path).is_ok());
    }

    /// Collects what is logged.
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl Write for Log {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(data)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn nothing_that_is_shown_or_logged_contains_the_token() {
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let check = load(TOKEN.as_bytes()).unwrap();
        tracing::info!(?check);
        for sent in [TOKEN.to_owned(), format!("{TOKEN}wrong")] {
            let mut headers = HeaderMap::new();
            let value = HeaderValue::from_str(&format!("Bearer {sent}")).unwrap();
            headers.insert(AUTHORIZATION, value);
            let credentials = Credentials::from_headers(&headers);
            assert_eq!(credentials.bearer(), Some(sent.as_str()));
            tracing::info!(?credentials);
            match check.authorize(&credentials, Scope::Write).await {
                Ok(identity) => tracing::info!(?identity),
                Err(denied) => tracing::info!(?denied, %denied),
            }
        }
        // Everything that can be wrong with the content or the file.
        let long = TOKEN.repeat(100);
        let directory = Directory::new();
        let readable = StaticBearer::load(&write(&directory, TOKEN.as_bytes(), 0o644));
        for result in [
            load(&TOKEN.as_bytes()[..20]),
            load(long.as_bytes()),
            load(format!("{TOKEN}\0").as_bytes()),
            readable,
        ] {
            let error = result.unwrap_err();
            tracing::info!(?error, %error);
        }

        let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        for shown in ["StaticBearer", "hidden", "static-token", "TooShort", "0644"] {
            assert!(log.contains(shown), "{shown} is missing:\n{log}");
        }
        // The beginning, the middle and the end.
        for part in [&TOKEN[..8], &TOKEN[8..16], &TOKEN[24..]] {
            assert!(!log.contains(part), "{part} is in the log:\n{log}");
        }
    }
}
