//! What can be changed while the server runs.

use std::{fmt, sync::Arc, time::SystemTime};

use crate::{
    block::AllowRule,
    config::{Effective, MAX_BLOCK_TTL},
    pipeline::BlockedForm,
};

/// The most overrides at a time. Each change builds all of them anew.
pub const MAX_OVERRIDES: usize = 1000;

/// A setting and its new value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// What clients hear about a blocked name.
    BlockResponse(BlockedForm),
    /// How long they may keep that, in seconds.
    BlockTtl(u32),
    /// Whether this rule is among the allowed names. Only a rule that is written the same
    /// is turned off: `*.example.com` still allows `www.example.com` if that is off.
    Allow {
        /// The rule.
        rule: AllowRule,
        /// Whether it is in use.
        on: bool,
    },
    /// The same for the names that may have private addresses in public answers.
    PrivateAnswer {
        /// The rule.
        rule: AllowRule,
        /// Whether it is in use.
        on: bool,
    },
    /// Whether a configured blocklist blocks. It is refreshed all the same.
    Blocklist {
        /// Its [label](crate::block::Source::label).
        list: Arc<str>,
        /// Whether it is in use.
        on: bool,
    },
}

/// A [`Change`] without the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Setting {
    /// See [`Change::BlockResponse`].
    BlockResponse,
    /// See [`Change::BlockTtl`].
    BlockTtl,
    /// See [`Change::Allow`].
    Allow(AllowRule),
    /// See [`Change::PrivateAnswer`].
    PrivateAnswer(AllowRule),
    /// See [`Change::Blocklist`].
    Blocklist(Arc<str>),
}

/// Why a change is refused. Nothing has changed then.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Rejected {
    /// The TTL is too long.
    #[error("the TTL has to be between 0 and {MAX_BLOCK_TTL}")]
    Ttl,
    /// Lists can be turned off and on again, not added.
    #[error("no blocklist with this label is configured")]
    UnknownList,
    /// There are [`MAX_OVERRIDES`] already.
    #[error("there are {MAX_OVERRIDES} changes already; clear some, or put them in the seed file")]
    TooMany,
}

impl Change {
    /// What is changed.
    pub fn setting(&self) -> Setting {
        match self {
            Self::BlockResponse(_) => Setting::BlockResponse,
            Self::BlockTtl(_) => Setting::BlockTtl,
            Self::Allow { rule, .. } => Setting::Allow(rule.clone()),
            Self::PrivateAnswer { rule, .. } => Setting::PrivateAnswer(rule.clone()),
            Self::Blocklist { list, .. } => Setting::Blocklist(Arc::clone(list)),
        }
    }

    /// Checks it like the same setting of a flag.
    pub(super) fn check(&self, base: &Effective) -> Result<(), Rejected> {
        match self {
            Self::BlockTtl(ttl) if *ttl > MAX_BLOCK_TTL => Err(Rejected::Ttl),
            Self::Blocklist { list, .. } if !base.has_list(list) => Err(Rejected::UnknownList),
            _ => Ok(()),
        }
    }

    pub(super) fn list_turned_off(&self) -> Option<&Arc<str>> {
        match self {
            Self::Blocklist { list, on: false } => Some(list),
            _ => None,
        }
    }
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = |on: bool| if on { "on" } else { "off" };
        match self {
            Self::BlockResponse(form) => write!(f, "blocking.response: {form}"),
            Self::BlockTtl(ttl) => write!(f, "blocking.ttl: {ttl}"),
            Self::Allow { rule, on } => write!(f, "allow {rule}: {}", state(*on)),
            Self::PrivateAnswer { rule, on } => {
                write!(f, "private_answers {rule}: {}", state(*on))
            }
            Self::Blocklist { list, on } => write!(f, "blocklist {list}: {}", state(*on)),
        }
    }
}

/// A change that is in use although the configuration says something else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Override {
    /// The setting and its value.
    pub change: Change,
    /// Who made it.
    pub by: String,
    /// When.
    pub since: SystemTime,
}

impl Override {
    pub(super) fn is_for(&self, setting: &Setting) -> bool {
        self.change.setting() == *setting
    }
}
