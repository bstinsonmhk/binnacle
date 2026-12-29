//! The seed file: local zones, allows, blocklists and resolver settings.
//!
//! A [`Seed`] exists only if the whole file is right, and it never changes. A changed
//! file gives a new one (see [`watch`]). `docs/seed.md` describes the format.
//!
//! - `yaml` turns text into a tree with line numbers.
//! - `read` turns the tree into a [`Seed`] and collects everything that is wrong.
//! - `write` gives the one canonical form, whose hash names the version.
//!
//! The order of entries never has a meaning, so that the canonical form can sort
//! them. **One [`Entry`] holds all values of one name and type:** the runtime layer of
//! milestone 6 replaces or removes entries as a whole.

mod read;
pub mod watch;
mod write;
mod yaml;

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use data_encoding::HEXLOWER;
use hickory_proto::rr::{Name, RecordType};
use ipnet::IpNet;
use ring::digest::{SHA256, digest};

use crate::{
    block::{AllowRule, Source},
    pipeline::BlockedForm,
    zone::is_reserved,
};

/// The version of the format that this program reads.
pub const FORMAT_VERSION: u32 = 1;

/// The largest file, in bytes. A `ConfigMap` cannot hold more.
pub const MAX_BYTES: usize = 1 << 20;

/// How many digits of the hash are shown.
const HASH_DIGITS: usize = 12;

/// The TTL of records whose zone has none.
pub const DEFAULT_TTL: u32 = 60;

/// A seed file that has passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed {
    zones: Vec<Zone>,
    reverse: Vec<Reverse>,
    allow: Vec<Allow>,
    private_answers: Vec<Allow>,
    blocklists: Vec<Blocklist>,
    blocking: Blocking,
    resolver: Resolver,
    hash: Arc<str>,
    serial: u32,
}

/// One local zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    /// Its name.
    pub name: Name,
    /// Whether names that are not in the file do not exist, rather than being looked
    /// up publicly.
    pub lockdown: bool,
    /// Whether a name with records is local for every type, or only for the types it
    /// has. Always so in lockdown, and by default in zones that exist only at home.
    pub whole_names: bool,
    /// The TTL of entries without one, and of negative answers.
    pub ttl: u32,
    /// For people.
    pub note: Option<String>,
    /// Its records.
    pub entries: Vec<Entry>,
}

impl Zone {
    /// Whether nothing in the zone is ever looked up publicly.
    fn is_closed(&self) -> bool {
        self.lockdown || is_reserved(&self.name)
    }
}

/// All values of one name and type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The full name, in the letter case of the file. May begin with `*`.
    pub name: Name,
    /// `None` means that of the zone.
    pub ttl: Option<u32>,
    /// The type and its values.
    pub data: Data,
    /// Whether to generate PTR records for the addresses.
    pub ptr: bool,
    /// For people.
    pub note: Option<String>,
}

/// The values of an [`Entry`]: at least one, sorted, none twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Data {
    /// IPv4 addresses.
    A(Vec<Ipv4Addr>),
    /// IPv6 addresses.
    Aaaa(Vec<Ipv6Addr>),
    /// The name that this one is an alias of.
    Cname(Name),
    /// Texts.
    Txt(Vec<String>),
    /// Services.
    Srv(Vec<Srv>),
    /// Names, usually of an address.
    Ptr(Vec<Name>),
}

impl Data {
    /// The type of the records.
    pub fn record_type(&self) -> RecordType {
        match self {
            Self::A(_) => RecordType::A,
            Self::Aaaa(_) => RecordType::AAAA,
            Self::Cname(_) => RecordType::CNAME,
            Self::Txt(_) => RecordType::TXT,
            Self::Srv(_) => RecordType::SRV,
            Self::Ptr(_) => RecordType::PTR,
        }
    }
}

/// Where a service is.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Srv {
    /// Lower ones are tried first.
    pub priority: u16,
    /// The share among those of the same priority.
    pub weight: u16,
    /// The port.
    pub port: u16,
    /// The host.
    pub target: Name,
}

/// A network to generate PTR records for, besides the private ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reverse {
    /// The network.
    pub network: IpNet,
    /// For people.
    pub note: Option<String>,
}

/// A name that is never blocked, or that may have private addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allow {
    /// The name, with or without everything under it.
    pub rule: AllowRule,
    /// For people.
    pub note: Option<String>,
}

/// A blocklist to download.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blocklist {
    /// Its address and format.
    pub source: Source,
    /// For people.
    pub note: Option<String>,
}

/// How blocked names are answered. `None` means that the file does not say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Blocking {
    /// The answer.
    pub response: Option<BlockedForm>,
    /// Its TTL.
    pub ttl: Option<u32>,
}

/// Settings of the resolver. `None` means that the file does not say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Resolver {
    /// How long after expiry an answer may be used.
    pub serve_stale: Option<Duration>,
    /// Whether to look names up again before they expire.
    pub prefetch: Option<bool>,
}

/// The parts of a [`Seed`] that its hash is made from.
#[derive(Clone, Debug, Default)]
struct Parts {
    zones: Vec<Zone>,
    reverse: Vec<Reverse>,
    allow: Vec<Allow>,
    private_answers: Vec<Allow>,
    blocklists: Vec<Blocklist>,
    blocking: Blocking,
    resolver: Resolver,
}

impl Seed {
    /// Reads and checks the content of a file. `path` is only for messages.
    pub fn parse(content: &[u8], path: &Path) -> Result<Self, Rejected> {
        let mut errors = Errors::default();
        let seed = Self::try_parse(content, &mut errors);
        match seed {
            Some(seed) if errors.is_empty() => Ok(seed),
            _ => Err(Rejected {
                path: path.display().to_string(),
                errors,
            }),
        }
    }

    fn try_parse(content: &[u8], errors: &mut Errors) -> Option<Self> {
        if content.len() > MAX_BYTES {
            errors.add(1, format!("the file is larger than {MAX_BYTES} bytes"));
            return None;
        }
        let text = match std::str::from_utf8(content) {
            Ok(text) => text,
            Err(error) => {
                let before = content.get(..error.valid_up_to()).unwrap_or_default();
                let line = before.split(|byte| *byte == b'\n').count();
                errors.add(line, "this is not text in UTF-8");
                return None;
            }
        };
        let root = yaml::parse(text, errors)?;
        let parts = read::read(root, errors)?;
        let seed = Self::from_parts(parts);
        // After the errors, because a file is easier to correct than to shorten.
        if errors.is_empty()
            && let Err(size) = seed
        {
            errors.add(
                1,
                format!(
                    "the file is too large: written out in its canonical form it has {size} \
                     bytes, and {MAX_BYTES} are possible, so an export could not be loaded"
                ),
            );
        }
        seed.ok()
    }

    /// Fails with the size of the canonical form if that is too large to be read again.
    fn from_parts(mut parts: Parts) -> Result<Self, usize> {
        parts.sort();
        let canonical = write::canonical(&parts);
        if canonical.len() > MAX_BYTES {
            return Err(canonical.len());
        }
        let digest = digest(&SHA256, canonical.as_bytes());
        let mut hash = HEXLOWER.encode(digest.as_ref());
        hash.truncate(HASH_DIGITS);
        let serial = digest.as_ref().first_chunk().copied().unwrap_or_default();
        Ok(Self {
            zones: parts.zones,
            reverse: parts.reverse,
            allow: parts.allow,
            private_answers: parts.private_answers,
            blocklists: parts.blocklists,
            blocking: parts.blocking,
            resolver: parts.resolver,
            hash: hash.into(),
            serial: u32::from_be_bytes(serial),
        })
    }

    /// The local zones.
    pub fn zones(&self) -> &[Zone] {
        &self.zones
    }

    /// Networks with generated PTR records, besides the private ones.
    pub fn reverse(&self) -> &[Reverse] {
        &self.reverse
    }

    /// Names that are never blocked.
    pub fn allow(&self) -> &[Allow] {
        &self.allow
    }

    /// Public names that may lead to private addresses.
    pub fn private_answers(&self) -> &[Allow] {
        &self.private_answers
    }

    /// Blocklists.
    pub fn blocklists(&self) -> &[Blocklist] {
        &self.blocklists
    }

    /// How blocked names are answered.
    pub fn blocking(&self) -> Blocking {
        self.blocking
    }

    /// Settings of the resolver.
    pub fn resolver(&self) -> Resolver {
        self.resolver
    }

    /// Names this content. Two files that say the same have the same hash, whatever
    /// their comments, order and layout are.
    pub fn hash(&self) -> &Arc<str> {
        &self.hash
    }

    /// The serial number of the SOA records: a part of the hash, so that instances
    /// with the same content agree. It does not grow, which only matters to
    /// secondary servers, and there are none.
    pub fn serial(&self) -> u32 {
        self.serial
    }

    /// How many entries all zones have.
    pub fn records(&self) -> usize {
        self.zones.iter().map(|zone| zone.entries.len()).sum()
    }

    /// What is allowed, but often not what somebody wants.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        for zone in self.zones.iter().filter(|zone| !zone.lockdown) {
            if is_home_only(&zone.name) {
                if !zone.whole_names && zone.is_closed() {
                    warnings.push(format!(
                        "\"whole_names: false\" has no effect in {}, because nothing in this \
                         domain is ever looked up publicly",
                        write::plain_name(&zone.name)
                    ));
                } else if !zone.whole_names {
                    warnings.push(format!(
                        "types that a name in {} does not have here are looked up publicly, \
                         where nobody has such names; that takes time and fails without the \
                         Internet. Leave out \"whole_names: false\" to avoid it",
                        write::plain_name(&zone.name)
                    ));
                }
                continue;
            }
            if zone.is_closed() {
                continue;
            }
            for entry in zone.entries.iter().filter(|it| it.name.is_wildcard()) {
                let name = write::plain_name(&entry.name);
                let hidden = if zone.whole_names {
                    "for every type, so also _acme-challenge, which certificates need".to_owned()
                } else {
                    format!("for type {}", entry.data.record_type())
                };
                warnings.push(format!(
                    "{name} hides the public names that it matches and this file does not \
                     list, {hidden}"
                ));
            }
        }
        warnings
    }

    /// Which rule applies to names in the zones, and why: one line for each rule in use.
    pub fn rules(&self) -> Vec<String> {
        const MOST: usize = 10;
        type Applies = fn(&Zone) -> bool;
        let rules: [(&str, Applies); 6] = [
            (
                "in lockdown, so names that are not listed do not exist",
                |zone| zone.lockdown,
            ),
            (
                "names that are not listed do not exist, because nothing in this domain is ever \
                 looked up publicly, whatever \"lockdown\" and \"whole_names\" say",
                |zone| !zone.lockdown && is_reserved(&zone.name),
            ),
            (
                "listed names are local for every type, the default for zones that exist only \
                 at home",
                |zone| !zone.is_closed() && zone.whole_names && is_home_only(&zone.name),
            ),
            (
                "listed names are local for every type, because of \"whole_names: true\"",
                |zone| !zone.is_closed() && zone.whole_names && !is_home_only(&zone.name),
            ),
            (
                "only the listed types of a name are local, the default for zones that can \
                 also exist publicly",
                |zone| !zone.is_closed() && !zone.whole_names && !is_home_only(&zone.name),
            ),
            (
                "only the listed types of a name are local, because of \"whole_names: false\"",
                |zone| !zone.is_closed() && !zone.whole_names && is_home_only(&zone.name),
            ),
        ];
        let line = |(rule, applies): (&str, Applies)| {
            let zones: Vec<_> = self.zones.iter().filter(|zone| applies(zone)).collect();
            let names = zones.iter().take(MOST);
            let mut names: Vec<_> = names.map(|zone| write::plain_name(&zone.name)).collect();
            if zones.len() > MOST {
                names.push(format!("and {} more", zones.len() - MOST));
            }
            (!names.is_empty()).then(|| format!("{}: {rule}", names.join(", ")))
        };
        rules.into_iter().filter_map(line).collect()
    }

    /// The file in its canonical form: sorted, without comments and defaults.
    pub fn to_yaml(&self) -> String {
        write::canonical(&Parts {
            zones: self.zones.clone(),
            reverse: self.reverse.clone(),
            allow: self.allow.clone(),
            private_answers: self.private_answers.clone(),
            blocklists: self.blocklists.clone(),
            blocking: self.blocking,
            resolver: self.resolver,
        })
    }
}

impl Parts {
    fn sort(&mut self) {
        self.zones.sort_by(|a, b| a.name.cmp(&b.name));
        for zone in &mut self.zones {
            zone.entries.sort_by(|a, b| {
                let kind = |entry: &Entry| u16::from(entry.data.record_type());
                a.name.cmp(&b.name).then(kind(a).cmp(&kind(b)))
            });
        }
        self.reverse.sort_by_key(|reverse| reverse.network);
        self.allow.sort_by_key(|allow| allow.rule.to_string());
        self.private_answers
            .sort_by_key(|allow| allow.rule.to_string());
        self.blocklists
            .sort_by(|a, b| a.source.url.cmp(&b.source.url));
    }
}

/// How many errors are kept. Whoever has more needs the first ones first.
const MAX_ERRORS: usize = 100;

/// The most characters in one message.
const MAX_MESSAGE: usize = 400;

/// What is wrong with a file, by line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Errors {
    found: Vec<(usize, String)>,
    more: usize,
}

impl Errors {
    fn add(&mut self, line: usize, message: impl Into<String>) {
        if self.found.len() < MAX_ERRORS {
            // Characters that move the cursor or turn the direction of text could make
            // a log or a terminal show something else.
            let harmless = |c: char| match c {
                '"' | '\'' | '\\' => c.to_string(),
                _ => c.escape_debug().to_string(),
            };
            let message = message.into();
            let message = message.chars().take(MAX_MESSAGE).map(harmless);
            self.found.push((line, message.collect()));
        } else {
            self.more += 1;
        }
    }

    fn is_empty(&self) -> bool {
        self.found.is_empty()
    }
}

/// Text from the file as a message shows it. Not if it looks like a URL, which can
/// contain a password and end up in the wrong place by mistake.
fn shown(text: &str) -> String {
    const MOST: usize = 80;
    if text.contains("://") {
        return "this URL".to_owned();
    }
    let mut short: String = text.chars().take(MOST).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    format!("\"{short}\"")
}

/// Domains that exist only at home, with everything under them. Nobody has a public
/// name there today, for one of these reasons:
///
/// - Reserved: `home.arpa` for homes (RFC 8375), `internal` for private use (ICANN),
///   `local` for multicast DNS (RFC 6762) and `test` for tests (RFC 6761).
/// - Not given away by ICANN, because so many networks use them: `corp` and `home`.
/// - Common in private networks, but **not reserved**: `intranet`, `lan`, `localdomain`
///   and `private`.
///
/// `docs/seed.md` has the same list. A change to it changes what existing files mean.
/// All but `test` are never looked up publicly, see [`is_reserved`].
pub(crate) const HOME_ONLY: [&str; 10] = [
    "corp",
    "home",
    "home.arpa",
    "internal",
    "intranet",
    "lan",
    "local",
    "localdomain",
    "private",
    "test",
];

/// Whether a name is in one of the domains that exist only at home, or is one.
fn is_home_only(name: &Name) -> bool {
    HOME_ONLY
        .iter()
        .any(|zone| Name::from_ascii(format!("{zone}.")).is_ok_and(|zone| zone.zone_of(name)))
}

/// A seed file that cannot be used, and everything that is wrong with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejected {
    path: String,
    errors: Errors,
}

impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut found: Vec<_> = self.errors.found.iter().collect();
        found.sort();
        for (index, (line, message)) in found.into_iter().enumerate() {
            let separator = if index == 0 { "" } else { "\n" };
            write!(f, "{separator}{}:{line}: {message}", self.path)?;
        }
        if self.errors.more > 0 {
            write!(f, "\nand {} more", self.errors.more)?;
        }
        Ok(())
    }
}

impl std::error::Error for Rejected {}

#[cfg(test)]
mod tests;
