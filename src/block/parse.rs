//! Reads downloaded lists: hosts files and plain lists of domains.
//!
//! Whoever runs the list's server chooses these bytes, so anything may be in
//! them. A line that makes no sense is counted and skipped.

use std::{
    collections::hash_map::RandomState,
    net::IpAddr,
    str,
    time::{Duration, Instant},
};

use super::{
    name::WireName,
    store::{Matching, NameSet, NameSetBuilder},
};

/// The longest time for reading one list. The largest that is allowed takes a few
/// seconds on a small computer, so this only stops one that is made to be slow.
const TIME_LIMIT: Duration = Duration::from_secs(30);

/// After how many lines and names to look at the clock.
const CLOCK_EVERY: u32 = 256;

/// How the names of a source are to be matched.
///
/// Lines are read the same way in every case. Only what a name stands for
/// depends on this.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Format {
    /// Like a hosts file if most entries begin with an address, and otherwise
    /// like a list of domains.
    #[default]
    Auto,
    /// Names match exactly.
    Hosts,
    /// Names match themselves and everything under them.
    Domains,
}

/// What a list came to.
#[derive(Debug)]
pub struct Parsed {
    /// The names.
    pub names: NameSet,
    /// How many entries were neither a usable name nor a comment.
    pub rejected: u64,
}

/// Why a list as a whole is of no use.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// More names than the limit.
    #[error("it has more than {0} names")]
    TooManyNames(usize),
    /// Made to be slow, or the machine is overloaded.
    #[error("reading it took longer than {0:?}")]
    TooSlow(Duration),
    /// Nothing in it was a name, as in an error page or an unknown format.
    #[error("it has no usable names, and {rejected} lines that make no sense")]
    NoNames {
        /// The number of entries that were not names.
        rejected: u64,
    },
}

/// What one line of a list holds.
#[derive(Clone, Copy)]
enum Line<'a> {
    Nothing,
    /// The part of a hosts entry after its address.
    Hosts(&'a [u8]),
    /// One name on its own.
    Domain(&'a [u8]),
    Junk,
}

/// Reads a whole list.
pub fn parse(
    bytes: &[u8],
    format: Format,
    max_names: usize,
    keys: &RandomState,
) -> Result<Parsed, ParseError> {
    let started = Instant::now();
    parse_by(|| started.elapsed(), bytes, format, max_names, keys)
}

/// Reads a list by a clock that tells how much time has passed since the start.
fn parse_by(
    mut elapsed: impl FnMut() -> Duration,
    bytes: &[u8],
    format: Format,
    max_names: usize,
    keys: &RandomState,
) -> Result<Parsed, ParseError> {
    let mut ticks = 0_u32;
    let mut tick = || {
        ticks = ticks.wrapping_add(1);
        if ticks.is_multiple_of(CLOCK_EVERY) && elapsed() > TIME_LIMIT {
            return Err(ParseError::TooSlow(TIME_LIMIT));
        }
        Ok(())
    };
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let mut names = NameSetBuilder::default();
    let mut rejected = 0;
    let (mut hosts_lines, mut domain_lines) = (0_u64, 0_u64);
    let mut add = |text: &[u8]| {
        match WireName::from_text(text) {
            // A single label is the name of a machine or a whole top-level domain.
            Ok(name) if name.labels() >= 2 => names.push(&name),
            _ => return Ok(false),
        }
        if names.len() > max_names {
            return Err(ParseError::TooManyNames(max_names));
        }
        Ok(true)
    };
    for line in bytes.split(|byte| *byte == b'\n') {
        tick()?;
        match classify(line) {
            Line::Nothing => {}
            Line::Junk => rejected += 1,
            Line::Domain(text) => {
                if is_boilerplate(text) {
                    continue;
                }
                // `*.example.com` is another way to say what a list of domains
                // means anyway.
                let text = text.strip_prefix(b"*.").unwrap_or(text);
                if add(text)? {
                    domain_lines += 1;
                } else {
                    rejected += 1;
                }
            }
            Line::Hosts(texts) => {
                for text in words(texts).filter(|text| !is_boilerplate(text)) {
                    tick()?;
                    if add(text)? {
                        hosts_lines += 1;
                    } else {
                        rejected += 1;
                    }
                }
            }
        }
    }
    if names.len() == 0 {
        return Err(ParseError::NoNames { rejected });
    }
    let matching = match format {
        Format::Hosts => Matching::Exact,
        Format::Domains => Matching::Subdomains,
        // In doubt, block less.
        Format::Auto if hosts_lines >= domain_lines => Matching::Exact,
        Format::Auto => Matching::Subdomains,
    };
    Ok(Parsed {
        names: names.build(matching, keys),
        rejected,
    })
}

fn classify(line: &[u8]) -> Line<'_> {
    let line = line.trim_ascii();
    // `!` and `;` begin comments in other formats, whose headers are common.
    if matches!(line.first(), None | Some(b'#' | b'!' | b';')) {
        return Line::Nothing;
    }
    let line = line.split(|byte| *byte == b'#').next().unwrap_or(line);
    let mut parts = words(line);
    let Some(first) = parts.next() else {
        return Line::Nothing;
    };
    let rest = line.get(first.len()..).unwrap_or_default();
    match address(first) {
        // Hosts files start with entries for the machine itself.
        _ if words(rest).next().is_some() && words(rest).all(is_boilerplate) => Line::Nothing,
        Some(address) if address.is_unspecified() || address.is_loopback() => Line::Hosts(rest),
        // Any other address is a real entry, which redirects a name and does not
        // block it.
        Some(_) => Line::Junk,
        None if parts.next().is_none() => Line::Domain(first),
        None => Line::Junk,
    }
}

fn words(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty())
}

/// Reads an address, whose interface name does not matter (`fe80::1%lo0`).
fn address(text: &[u8]) -> Option<IpAddr> {
    // Quick, because nearly every line of a list of domains ends here.
    if !text.first()?.is_ascii_hexdigit() && text.first() != Some(&b':') {
        return None;
    }
    let text = str::from_utf8(text).ok()?;
    let text = text.split_once('%').map_or(text, |(address, _)| address);
    text.parse().ok()
}

/// Names from the start of every hosts file. Not worth reporting as errors.
fn is_boilerplate(name: &[u8]) -> bool {
    [
        &b"localhost"[..],
        b"localhost.localdomain",
        b"local",
        b"broadcasthost",
        b"0.0.0.0",
    ]
    .contains(&name)
        || (name.starts_with(b"ip6-") && !name.contains(&b'.'))
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::{LowerName, Name};
    use proptest::prelude::*;

    use super::*;
    use crate::block::name::Hashes;

    struct Read {
        parsed: Parsed,
        keys: RandomState,
    }

    impl Read {
        fn matches(&self, name: &str) -> bool {
            // Hickory's parser refuses labels that begin with a hyphen. Queries can
            // have them all the same.
            let labels = name.split('.').filter(|label| !label.is_empty());
            let name = Name::from_labels(labels.map(str::as_bytes)).unwrap();
            let name = WireName::from(&LowerName::new(&name));
            self.parsed
                .names
                .matches(&name, &Hashes::new(&name, &self.keys))
        }
    }

    fn try_read(text: impl AsRef<[u8]>, format: Format) -> Result<Read, ParseError> {
        let keys = RandomState::new();
        let parsed = parse(text.as_ref(), format, 1000, &keys)?;
        Ok(Read { parsed, keys })
    }

    fn read(text: impl AsRef<[u8]>) -> Read {
        try_read(text, Format::Auto).unwrap()
    }

    #[test]
    fn a_hosts_file_matches_exactly() {
        let list = read(
            "# Title\r\n127.0.0.1 localhost\r\n127.0.0.1 localhost.localdomain\r\n\
             255.255.255.255 broadcasthost\r\n::1 ip6-localhost ip6-loopback\r\n\
             fe80::1%lo0 localhost\r\nff02::1 ip6-allnodes\r\n0.0.0.0 0.0.0.0\r\n\r\n\
             0.0.0.0 ads.example\r\n127.0.0.1\ttracker.example. # why\r\n\
             :: six.example\r\n0.0.0.0  one.example   two.example\r\n",
        );
        assert_eq!(list.parsed.names.len(), 5);
        assert_eq!(list.parsed.rejected, 0);
        for name in ["ads", "tracker", "six", "one", "two"] {
            assert!(list.matches(&format!("{name}.example.")), "{name}");
            assert!(!list.matches(&format!("www.{name}.example.")), "{name}");
        }
        assert!(!list.matches("localhost."));
        assert!(!list.matches("localhost.localdomain."));
    }

    #[test]
    fn a_list_of_domains_matches_subdomains() {
        let list = read(
            "\u{feff}first.example\n! comment\n; comment\n  ads.example  \n*.wild.example\n\
             TRACKER.example.#note\r\nmünchen.example\nxn--mnchen-3ya.test",
        );
        assert_eq!(list.parsed.names.len(), 6);
        assert_eq!(list.parsed.rejected, 0);
        for name in [
            "first.example.",
            "www.ads.example.",
            "wild.example.",
            "a.b.wild.example.",
            "x.tracker.example.",
            "www.xn--mnchen-3ya.example.",
            "xn--mnchen-3ya.test.",
        ] {
            assert!(list.matches(name), "{name}");
        }
        assert!(!list.matches("example."));
    }

    #[test]
    fn the_format_can_be_overridden_both_ways() {
        let hosts = "0.0.0.0 ads.example\n";
        let domains = "ads.example\n";
        for text in [hosts, domains] {
            let exact = try_read(text, Format::Hosts).unwrap();
            let below = try_read(text, Format::Domains).unwrap();
            assert!(exact.matches("ads.example.") && below.matches("ads.example."));
            assert!(!exact.matches("www.ads.example."));
            assert!(below.matches("www.ads.example."));
        }
    }

    #[test]
    fn the_majority_decides_the_format() {
        let mostly_domains = read("0.0.0.0 a.example\nb.example\nc.example\n");
        assert!(mostly_domains.matches("www.a.example."));
        let even = read("0.0.0.0 a.example\nb.example\n");
        assert!(!even.matches("www.b.example."));
    }

    #[test]
    fn junk_is_counted_and_does_no_harm() {
        let list = read(
            "<html>\n||ads.example^\ncom\n.\n*\n*.\n*.com\n192.0.2.1\n192.0.2.1 nas.example\n\
             two words.example\n0.0.0.0\n0.0.0.0 com bad..name\n\0\n127.0.0.1 http://x.example/\n\
             a.*.example\ngood.example\n",
        );
        assert_eq!(list.parsed.names.len(), 1);
        assert!(list.matches("good.example."));
        for name in ["com.", "example.", "nas.example.", "words.example.", "."] {
            assert!(!list.matches(name), "{name}");
        }
        // Two for the line with two names. None for "0.0.0.0" on its own, which is
        // boilerplate where it stands for a name and says nothing here either.
        assert_eq!(list.parsed.rejected, 15);
    }

    /// One line must not block a whole top-level domain, whatever the format and
    /// however it is written.
    #[test]
    fn a_top_level_domain_or_other_single_word_is_rejected() {
        for format in [Format::Auto, Format::Hosts, Format::Domains] {
            for entry in ["com", "com.", "COM", "*.com", "xn--p1ai", "nas"] {
                for line in [entry.to_owned(), format!("0.0.0.0 {entry}")] {
                    let text = format!("{line}\ngood.example\n0.0.0.0 fine.example\n");
                    let list = try_read(&text, format).unwrap();
                    assert_eq!(list.parsed.names.len(), 2, "{line}");
                    assert_eq!(list.parsed.rejected, 1, "{line}");
                    for name in ["com.", "example.com.", "xn--p1ai.", "nas."] {
                        assert!(!list.matches(name), "{line}: {name}");
                    }
                }
            }
        }
    }

    /// By a clock that moves on by a second whenever somebody looks, so the speed of
    /// the machine does not matter.
    #[test]
    fn reading_a_list_stops_at_the_time_limit() {
        let read = |text: &str| {
            let mut seconds = 0;
            let elapsed = || {
                seconds += 1;
                Duration::from_secs(seconds)
            };
            let keys = RandomState::new();
            let result = parse_by(elapsed, text.as_bytes(), Format::Auto, usize::MAX, &keys);
            (result.err(), seconds)
        };
        let limit = TIME_LIMIT.as_secs();
        let in_time = usize::try_from(limit).unwrap() * CLOCK_EVERY as usize;
        let too_slow = Some(ParseError::TooSlow(TIME_LIMIT));
        // Whatever is in it: names, words that are none, and lines that make no sense.
        for line in [
            "a.example\n",
            "0.0.0.0 a.example\n",
            "\u{4e00}.example\n",
            "nonsense!\n",
            "no sense\n",
            "# nothing\n",
        ] {
            // Far more than there is time for. It stops at the first look too late.
            assert_eq!(
                read(&line.repeat(10 * in_time)),
                (too_slow.clone(), limit + 1),
                "{line}"
            );
        }
        // All in one line.
        let names = " a.example".repeat(10 * in_time);
        let result = read(&format!("0.0.0.0{names}"));
        assert_eq!(result, (too_slow, limit + 1));
        // Just in time. What follows the last line break counts as a line.
        let result = read(&"a.example\n".repeat(in_time));
        assert_eq!(result, (None, limit));
    }

    #[test]
    fn a_list_without_names_or_with_too_many_is_an_error() {
        for text in ["", "\n\n", "# nothing\n", "127.0.0.1 localhost\n"] {
            let error = try_read(text, Format::Auto).err();
            assert_eq!(error, Some(ParseError::NoNames { rejected: 0 }));
        }
        let page = "<html>\n<body>Not Found</body>\n";
        let error = try_read(page, Format::Auto).err();
        assert_eq!(error, Some(ParseError::NoNames { rejected: 2 }));

        let list = |count: usize| {
            (0..count)
                .map(|n| format!("n{n}.example\n"))
                .collect::<String>()
        };
        assert!(try_read(list(1000), Format::Auto).is_ok());
        let error = try_read(list(1001), Format::Auto).err();
        assert_eq!(error, Some(ParseError::TooManyNames(1000)));
    }

    proptest! {
        #[test]
        fn any_bytes_can_be_read(bytes in prop::collection::vec(any::<u8>(), 0..2000)) {
            for format in [Format::Auto, Format::Hosts, Format::Domains] {
                let _ = try_read(&bytes, format);
            }
        }

        /// Closer to a real list, to get past the first checks.
        #[test]
        fn anything_like_a_list_can_be_read(
            lines in prop::collection::vec(
                "(0\\.0\\.0\\.0|127\\.0\\.0\\.1|::1?|fe80::1%[a-z]?|\\PC{0,3})[ \t]{0,2}(\\*\\.)?(\\PC{0,8}\\.){0,4}\\PC{0,8}[ \t#\r]{0,2}",
                0..40,
            )
        ) {
            let _ = try_read(lines.join("\n"), Format::Auto);
        }

        /// A name in a list is found again, whatever surrounds it.
        #[test]
        fn a_listed_name_is_found_among_junk(
            before in prop::collection::vec("\\PC{0,30}", 0..10),
            name in "[a-z0-9_-]{1,20}(\\.[a-z0-9_-]{1,20}){0,3}\\.[a-z]{2,10}",
            end in "(|\r)",
        ) {
            let text = format!("{}\n{name}{end}\n", before.join("\n"));
            let list = try_read(&text, Format::Hosts).unwrap();
            let query = format!("{name}.");
            prop_assert!(list.matches(&query), "{}", query);
        }
    }
}
