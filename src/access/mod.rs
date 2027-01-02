//! Who may use the interfaces for operators: the JSON API, and later the web interface
//! and the MCP server. DNS clients are another matter: see `server::access`.
//!
//! Handlers turn a request into [`Credentials`], name the [`Scope`] they need, and get an
//! [`Identity`] or a [`Denied`] from an [`AccessCheck`]. They never learn how the caller
//! was recognised, so that OIDC can be added without changing them.
//!
//! No check here lets everybody in, and [`StaticBearer`] cannot exist without a token.

mod static_bearer;

use std::fmt;

use async_trait::async_trait;
use axum::http::{HeaderMap, header::AUTHORIZATION};

pub use static_bearer::{MAX_TOKEN_LENGTH, MIN_TOKEN_LENGTH, StaticBearer, TokenError};

/// What a caller shows to prove who it is. `Debug` does not reveal it.
#[derive(Clone, Copy, Default)]
pub struct Credentials<'a> {
    bearer: Option<&'a str>,
}

impl<'a> Credentials<'a> {
    /// Takes the bearer token from the `Authorization` header of a request.
    ///
    /// A header that is missing, malformed, of another scheme or there more than once all
    /// give the same: no credentials. So a check cannot treat them differently.
    pub fn from_headers(headers: &'a HeaderMap) -> Self {
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let bearer = match (values.next(), values.next()) {
            (Some(value), None) => value.to_str().ok().and_then(bearer_token),
            _ => None,
        };
        Self { bearer }
    }

    /// The bearer token, if there is one. Do not log it.
    pub fn bearer(&self) -> Option<&'a str> {
        self.bearer
    }
}

/// The token in `Bearer TOKEN`. The scheme may be in any letter case (RFC 9110).
fn bearer_token(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim_matches(' ');
    let valid = scheme.eq_ignore_ascii_case("bearer")
        && !token.is_empty()
        && token.bytes().all(|byte| byte.is_ascii_graphic());
    valid.then_some(token)
}

impl fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("bearer", &self.bearer.map(|_| "(hidden)"))
            .finish()
    }
}

/// What a request needs permission for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// To look at the state and the settings.
    Read,
    /// To change settings. Does not include [`Scope::Read`].
    Write,
}

/// A set of [`Scope`]s. Empty unless something is added.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scopes {
    read: bool,
    write: bool,
}

impl Scopes {
    /// The same set and this scope.
    pub fn with(mut self, scope: Scope) -> Self {
        match scope {
            Scope::Read => self.read = true,
            Scope::Write => self.write = true,
        }
        self
    }

    /// Whether this scope is in the set.
    pub fn contains(self, scope: Scope) -> bool {
        match scope {
            Scope::Read => self.read,
            Scope::Write => self.write,
        }
    }
}

/// How a caller was recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityKind {
    /// By the one token from the token file.
    StaticToken,
}

/// A caller that was recognised. Contains nothing secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// Who it is, for the record of changes.
    pub subject: String,
    /// What it may do.
    pub scopes: Scopes,
    /// How it was recognised.
    pub kind: IdentityKind,
}

impl Identity {
    /// Passes the identity on if it has this scope. Every [`AccessCheck`] ends with this.
    pub fn permit(self, needed: Scope) -> Result<Self, Denied> {
        if self.scopes.contains(needed) {
            Ok(self)
        } else {
            Err(Denied::Forbidden)
        }
    }
}

/// Why a request is refused. It deliberately says no more than this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Denied {
    /// The caller was not recognised, for whatever reason. HTTP status 401.
    #[error("valid credentials are required")]
    Unauthenticated,
    /// The caller was recognised, but may not do this. HTTP status 403.
    #[error("these credentials do not permit this")]
    Forbidden,
}

/// Decides about requests. One is shared by all handlers, as `Arc<dyn AccessCheck>`.
#[async_trait]
pub trait AccessCheck: Send + Sync + 'static {
    /// Recognises the caller, and checks that it has the scope.
    async fn authorize(
        &self,
        credentials: &Credentials<'_>,
        needed: Scope,
    ) -> Result<Identity, Denied>;
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(values: &[&[u8]]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(AUTHORIZATION, HeaderValue::from_bytes(value).unwrap());
        }
        headers
    }

    #[test]
    fn a_bearer_token_is_found_in_the_header() {
        for value in ["Bearer abc.DEF~1", "bearer abc.DEF~1", "BEARER   abc.DEF~1"] {
            let headers = headers(&[value.as_bytes()]);
            let credentials = Credentials::from_headers(&headers);
            assert_eq!(credentials.bearer(), Some("abc.DEF~1"), "{value}");
        }
    }

    #[test]
    fn anything_else_gives_no_credentials() {
        let cases: [&[&[u8]]; 12] = [
            &[],
            &[b""],
            &[b"Bearer"],
            &[b"Bearer "],
            &[b"abc"],
            &[b"Basic abc"],
            &[b"Bearerabc"],
            &[b"Bearer\tabc"],
            &[b"Bearer abc def"],
            &[b"Bearer abc\xff"],
            &[b"Bearer abc", b"Bearer abc"],
            &[b"Basic abc", b"Bearer abc"],
        ];
        for case in cases {
            let headers = headers(case);
            let credentials = Credentials::from_headers(&headers);
            assert_eq!(credentials.bearer(), None, "{case:?}");
        }
    }

    #[test]
    fn an_identity_may_do_only_what_its_scopes_say() {
        let identity = |scopes| Identity {
            subject: "somebody".to_owned(),
            scopes,
            kind: IdentityKind::StaticToken,
        };
        let none = Scopes::default();
        let (read, write) = (none.with(Scope::Read), none.with(Scope::Write));
        for (scopes, may_read, may_write) in [
            (none, false, false),
            (read, true, false),
            (write, false, true),
            (read.with(Scope::Write), true, true),
        ] {
            for (needed, allowed) in [(Scope::Read, may_read), (Scope::Write, may_write)] {
                let expected = if allowed {
                    Ok(identity(scopes))
                } else {
                    Err(Denied::Forbidden)
                };
                assert_eq!(identity(scopes).permit(needed), expected);
            }
        }
    }
}
