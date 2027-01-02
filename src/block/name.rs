//! Names in the form that lists are searched in.

use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
};

use hickory_proto::rr::{LowerName, Name};

/// The longest name, without the empty root label at its end.
const MAX_BYTES: usize = 254;

/// The most labels that fit in a name: each takes at least two bytes.
const MAX_LABELS: usize = MAX_BYTES / 2;

/// The longest label.
const MAX_LABEL: usize = 63;

/// The longest text worth decoding as an international name. One byte on the
/// wire never needs more than four in UTF-8.
const MAX_UNICODE_TEXT: usize = 4 * MAX_BYTES;

/// A name as it is on the wire, lowercased and without the root label.
///
/// Text would not do, because a label may contain a dot: `a\.b.example` is not
/// `a.b.example`. Holds everything in place, so that no query and no line of a
/// list needs an allocation.
#[derive(Clone, Copy, Debug)]
pub struct WireName {
    bytes: [u8; MAX_BYTES],
    length: u8,
    /// Where each label starts, from the first.
    starts: [u8; MAX_LABELS],
    labels: u8,
}

/// Why some text is not a name that a list can hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a valid domain name")]
pub struct InvalidName;

impl WireName {
    fn empty() -> Self {
        Self {
            bytes: [0; MAX_BYTES],
            length: 0,
            starts: [0; MAX_LABELS],
            labels: 0,
        }
    }

    /// Adds a label at the end, lowercased.
    fn push(&mut self, label: &[u8]) -> Result<(), InvalidName> {
        let size = u8::try_from(label.len()).map_err(|_| InvalidName)?;
        if label.is_empty() || label.len() > MAX_LABEL {
            return Err(InvalidName);
        }
        let start = usize::from(self.length);
        let end = start + 1 + label.len();
        let space = self.bytes.get_mut(start..end).ok_or(InvalidName)?;
        let slot = self
            .starts
            .get_mut(usize::from(self.labels))
            .ok_or(InvalidName)?;
        if let Some((first, rest)) = space.split_first_mut() {
            *first = size;
            for (to, from) in rest.iter_mut().zip(label) {
                *to = from.to_ascii_lowercase();
            }
        }
        *slot = self.length;
        self.labels += 1;
        self.length = u8::try_from(end).map_err(|_| InvalidName)?;
        Ok(())
    }

    /// Reads a name from text that comes from a list or a flag.
    ///
    /// Stricter than DNS, where any byte is fine: letters, digits, hyphens and
    /// underscores only, and the last label cannot be a number, which keeps
    /// addresses out. International names may be given in either form and become
    /// punycode. One dot at the end is ignored.
    pub fn from_text(text: &[u8]) -> Result<Self, InvalidName> {
        let mut name = Self::empty();
        if text.is_ascii() {
            let text = text.strip_suffix(b".").unwrap_or(text);
            if text.len() >= MAX_BYTES {
                return Err(InvalidName);
            }
            for label in text.split(|byte| *byte == b'.') {
                name.push(plain(label)?)?;
            }
        } else {
            let text = std::str::from_utf8(text).map_err(|_| InvalidName)?;
            // A backslash would start an escape.
            if text.len() > MAX_UNICODE_TEXT || text.contains('\\') {
                return Err(InvalidName);
            }
            // Decoding takes time that grows with the square of the length of a
            // label, and a label never gets shorter by it. Not quite: accents can
            // melt into their letters, but nobody needs a name like that.
            if text
                .split('.')
                .any(|label| label.chars().count() > MAX_LABEL)
            {
                return Err(InvalidName);
            }
            let decoded = Name::from_utf8(text).map_err(|_| InvalidName)?;
            for label in decoded.iter() {
                name.push(plain(label)?)?;
            }
        }
        let last = name.label(name.labels().saturating_sub(1));
        if last.iter().all(u8::is_ascii_digit) {
            return Err(InvalidName);
        }
        Ok(name)
    }

    /// The number of labels, not counting the root.
    pub fn labels(&self) -> usize {
        self.labels.into()
    }

    /// The bytes of the name.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes
            .get(..usize::from(self.length))
            .unwrap_or_default()
    }

    /// The name without its first `skip` labels: the name itself, then its
    /// parent, and so on.
    pub fn parent(&self, skip: usize) -> &[u8] {
        let whole = self.as_bytes();
        match self.starts.get(..self.labels()).and_then(|s| s.get(skip)) {
            Some(start) => whole.get(usize::from(*start)..).unwrap_or_default(),
            None => &[],
        }
    }

    fn label(&self, index: usize) -> &[u8] {
        match self.parent(index).split_first() {
            Some((size, rest)) => rest.get(..usize::from(*size)).unwrap_or_default(),
            None => &[],
        }
    }
}

/// Accepts the characters that names of hosts and services use.
fn plain(label: &[u8]) -> Result<&[u8], InvalidName> {
    label
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        .then_some(label)
        .ok_or(InvalidName)
}

impl From<&LowerName> for WireName {
    /// Any name that arrived in a query. One that did not fit would become the
    /// empty name, which is in no list; no valid name is too long.
    fn from(name: &LowerName) -> Self {
        let mut wire = Self::empty();
        for label in name.iter() {
            if wire.push(label).is_err() {
                return Self::empty();
            }
        }
        wire
    }
}

/// The hashes of a name and of each of its parents.
///
/// Computed once for each query and used for every list. The hash goes from the
/// last label to the first, so all of them together cost one pass over the name,
/// however many labels a client puts in it.
#[derive(Clone, Copy, Debug)]
pub struct Hashes([u64; MAX_LABELS]);

impl Hashes {
    /// `keys` must be the ones that the lists were built with. They are random, so
    /// nobody can write a list whose names all collide.
    pub fn new(name: &WireName, keys: &RandomState) -> Self {
        let mut hashes = [0; MAX_LABELS];
        let mut hasher = keys.build_hasher();
        for index in (0..name.labels()).rev() {
            hasher.write(name.label(index));
            // A length before each label would be read backwards as well.
            hasher.write_u8(0);
            if let Some(hash) = hashes.get_mut(index) {
                *hash = hasher.finish();
            }
        }
        Self(hashes)
    }

    /// The hash of [`WireName::parent`] for the same `skip`.
    pub fn parent(&self, skip: usize) -> u64 {
        self.0.get(skip).copied().unwrap_or_default()
    }
}

/// The hash of one name in the form of [`WireName::as_bytes`].
pub fn hash_wire(wire: &[u8], keys: &RandomState) -> u64 {
    let mut name = WireName::empty();
    let mut rest = wire;
    while let Some((size, tail)) = rest.split_first() {
        let Some((label, tail)) = tail.split_at_checked(usize::from(*size)) else {
            break;
        };
        if name.push(label).is_err() {
            break;
        }
        rest = tail;
    }
    let mut hasher = keys.build_hasher();
    for index in (0..name.labels()).rev() {
        hasher.write(name.label(index));
        hasher.write_u8(0);
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(input: &str) -> Result<Vec<u8>, InvalidName> {
        WireName::from_text(input.as_bytes()).map(|name| name.as_bytes().to_vec())
    }

    #[test]
    fn text_becomes_the_wire_form_of_the_same_query() {
        for (input, asked) in [
            ("example.com", "example.com."),
            ("Example.COM.", "example.com."),
            ("_dmarc.a-b.example", "_dmarc.a-b.example."),
            ("münchen.example", "xn--mnchen-3ya.example."),
            ("xn--mnchen-3ya.example", "xn--mnchen-3ya.example."),
            ("com", "com."),
        ] {
            let asked: LowerName = asked.parse().unwrap();
            assert_eq!(text(input).unwrap(), WireName::from(&asked).as_bytes());
        }
    }

    #[test]
    fn what_is_not_a_name_is_refused() {
        let long_label = format!("{}.example", "a".repeat(64));
        let long_name = "a.".repeat(127) + "example";
        for input in [
            "",
            ".",
            "..",
            "a..b",
            ".example.com",
            "example.com..",
            "0.0.0.0",
            "192.0.2.1",
            "::1",
            "a b.com",
            "a/b.com",
            "*.example.com",
            "||example.com^",
            "exa\0mple.com",
            "ex\\ample.com",
            "é\\046b.com",
            "\u{fffd}.com",
            &long_label,
            &long_name,
        ] {
            assert_eq!(text(input), Err(InvalidName), "{input:?}");
        }
        assert!(WireName::from_text(b"\xff\xfe.com").is_err());
    }

    /// Decoding a long label is what costs time. This one would fit once its accents
    /// have melted into the letters, so only a check before that refuses it.
    #[test]
    fn long_international_labels_are_refused_before_they_are_decoded() {
        let name = |letters| format!("{}.example", "e\u{301}".repeat(letters));
        assert!(text(&name(31)).is_ok());
        assert_eq!(text(&name(32)), Err(InvalidName));
        assert!(text(&format!("{}.example", "\u{e9}".repeat(32))).is_ok());
    }

    #[test]
    fn the_longest_names_fit() {
        // 253 characters of text, 255 bytes on the wire with the root.
        let longest = format!("{}com", "a.".repeat(125));
        assert_eq!(longest.len(), 253);
        assert_eq!(text(&longest).unwrap().len(), 254);
        let asked: LowerName = format!("{longest}.").parse().unwrap();
        assert_eq!(WireName::from(&asked).as_bytes().len(), 254);
        let deepest: LowerName = ("a.".repeat(127)).parse().unwrap();
        assert_eq!(WireName::from(&deepest).labels(), 127);
    }

    #[test]
    fn a_dot_inside_a_label_is_not_a_separator() {
        let sneaky = Name::from_labels([&b"a.b"[..], b"com"]).unwrap();
        let sneaky = WireName::from(&LowerName::new(&sneaky));
        assert_eq!(sneaky.labels(), 2);
        assert_ne!(sneaky.as_bytes(), text("a.b.com").unwrap());
    }

    #[test]
    fn parents_have_the_hash_they_would_have_alone() {
        let keys = RandomState::new();
        let name = WireName::from_text(b"a.b.example.com").unwrap();
        let hashes = Hashes::new(&name, &keys);
        for (skip, parent) in ["a.b.example.com", "b.example.com", "example.com", "com"]
            .into_iter()
            .enumerate()
        {
            assert_eq!(name.parent(skip), text(parent).unwrap());
            assert_eq!(hashes.parent(skip), hash_wire(name.parent(skip), &keys));
        }
        assert!(name.parent(4).is_empty());
    }
}
