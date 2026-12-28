//! One list in memory: a set of names that is built once and then only read.
//!
//! The names lie one after the other in a single block, and a hash table with
//! open addressing points into it. A name costs its own length plus 8.25 bytes,
//! with no allocation of its own. The table compares whole names, so nothing is
//! ever blocked because of a hash collision.

use std::collections::hash_map::RandomState;

use super::name::{Hashes, WireName, hash_wire};

/// Which queries an entry of a list matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Matching {
    /// Only the name itself. The meaning of a hosts file.
    Exact,
    /// The name and everything under it. The meaning of a list of domains.
    Subdomains,
}

/// Collects names for a [`NameSet`].
#[derive(Debug, Default)]
pub struct NameSetBuilder {
    /// Each name as its length in one byte and then its bytes.
    names: Vec<u8>,
    count: usize,
}

/// The names of one list.
#[derive(Debug)]
pub struct NameSet {
    names: Box<[u8]>,
    /// One byte of the hash for each slot, or 0 if the slot is empty. Nearly every
    /// name that is not in the list is turned away here, without following an
    /// offset into cold memory.
    tags: Box<[u8]>,
    /// Where in `names` the name of each slot starts.
    offsets: Box<[u32]>,
    count: usize,
    matching: Matching,
}

impl NameSetBuilder {
    /// Adds a name, which may be there already.
    pub fn push(&mut self, name: &WireName) {
        let bytes = name.as_bytes();
        // Never longer than 254.
        let Ok(length) = u8::try_from(bytes.len()) else {
            return;
        };
        self.names.push(length);
        self.names.extend_from_slice(bytes);
        self.count += 1;
    }

    /// How many names were added, repeated ones included.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Builds the table. Repeated names count once.
    pub fn build(self, matching: Matching, keys: &RandomState) -> NameSet {
        // Four fifths full, and never completely.
        let slots = self.count + self.count / 4 + 1;
        let mut set = NameSet {
            names: self.names.into_boxed_slice(),
            tags: vec![0; slots].into_boxed_slice(),
            offsets: vec![0; slots].into_boxed_slice(),
            count: 0,
            matching,
        };
        let mut offset = 0;
        while let Some(name) = name_at(&set.names, offset) {
            let hash = hash_wire(name, keys);
            let next = offset + 1 + name.len();
            if let (Probe::Empty(slot), Ok(start)) = (set.probe(hash, name), u32::try_from(offset))
                && let (Some(tag), Some(entry)) =
                    (set.tags.get_mut(slot), set.offsets.get_mut(slot))
            {
                *tag = tag_of(hash);
                *entry = start;
                set.count += 1;
            }
            offset = next;
        }
        set
    }
}

/// Where the search for a name ended.
enum Probe {
    Found,
    Empty(usize),
}

impl NameSet {
    /// Whether the list matches this name. `hashes` belongs to the name and was
    /// made with the keys that the set was built with.
    pub fn matches(&self, name: &WireName, hashes: &Hashes) -> bool {
        let parents = match self.matching {
            Matching::Exact => 1,
            Matching::Subdomains => name.labels(),
        };
        (0..parents).any(|skip| {
            let wanted = name.parent(skip);
            !wanted.is_empty() && matches!(self.probe(hashes.parent(skip), wanted), Probe::Found)
        })
    }

    /// How many different names there are.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether names under a listed one match too.
    pub fn matches_subdomains(&self) -> bool {
        self.matching == Matching::Subdomains
    }

    /// The memory used, in bytes.
    pub fn bytes(&self) -> usize {
        self.names.len() + self.tags.len() + size_of_val(&*self.offsets)
    }

    /// Looks at one slot after the other until the name or a gap turns up.
    fn probe(&self, hash: u64, wanted: &[u8]) -> Probe {
        let slots = self.tags.len();
        // The high bits choose the slot and the low ones are the tag, so that the
        // two are independent.
        let first = ((u128::from(hash) * slots as u128) >> 64) as usize;
        let tag = tag_of(hash);
        let mut slot = first;
        loop {
            match self.tags.get(slot) {
                None | Some(0) => return Probe::Empty(slot),
                Some(found) if *found == tag => {
                    let offset = self.offsets.get(slot).copied().unwrap_or(u32::MAX);
                    if name_at(&self.names, offset as usize) == Some(wanted) {
                        return Probe::Found;
                    }
                }
                Some(_) => {}
            }
            slot = if slot + 1 < slots { slot + 1 } else { 0 };
            if slot == first {
                // Cannot happen, because the table is never full.
                return Probe::Empty(slots);
            }
        }
    }
}

fn name_at(names: &[u8], offset: usize) -> Option<&[u8]> {
    let (length, rest) = names.get(offset..)?.split_first()?;
    rest.get(..usize::from(*length))
}

/// Never 0, which marks an empty slot.
fn tag_of(hash: u64) -> u8 {
    (hash as u8).max(1)
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, time::Instant};

    use hickory_proto::rr::LowerName;
    use proptest::prelude::*;

    use super::*;

    fn set(names: &[impl AsRef<str>], matching: Matching, keys: &RandomState) -> NameSet {
        let mut builder = NameSetBuilder::default();
        for name in names {
            builder.push(&WireName::from_text(name.as_ref().as_bytes()).unwrap());
        }
        builder.build(matching, keys)
    }

    fn matches(set: &NameSet, name: &str, keys: &RandomState) -> bool {
        let name = WireName::from(&name.parse::<LowerName>().unwrap());
        set.matches(&name, &Hashes::new(&name, keys))
    }

    #[test]
    fn exact_and_subdomain_matching_differ_only_below_the_name() {
        let keys = RandomState::new();
        let names = ["ads.example.com", "tracker.test"];
        for (matching, below) in [(Matching::Exact, false), (Matching::Subdomains, true)] {
            let set = set(&names, matching, &keys);
            for (name, expected) in [
                ("ads.example.com.", true),
                ("ADS.Example.com.", true),
                ("tracker.test.", true),
                ("x.ads.example.com.", below),
                ("a.b.c.tracker.test.", below),
                ("example.com.", false),
                ("com.", false),
                (".", false),
                // Ends in the same letters, but is another name.
                ("myads.example.com.", false),
                ("nottracker.test.", false),
                ("tracker.test.example.", false),
            ] {
                assert_eq!(matches(&set, name, &keys), expected, "{matching:?} {name}");
            }
        }
    }

    #[test]
    fn repeated_names_count_once_and_an_empty_set_matches_nothing() {
        let keys = RandomState::new();
        let repeated = set(&["a.test", "A.test.", "b.test"], Matching::Exact, &keys);
        assert_eq!(repeated.len(), 2);
        let empty = set(&[] as &[&str], Matching::Subdomains, &keys);
        assert_eq!(empty.len(), 0);
        assert!(!matches(&empty, "a.test.", &keys));
        assert!(!matches(&empty, ".", &keys));
    }

    proptest! {
        /// The set agrees with the obvious way to do it.
        #[test]
        fn the_set_agrees_with_a_simple_model(
            listed in prop::collection::vec("([ab]{1,2}\\.){0,3}(x|y)", 0..60),
            asked in prop::collection::vec("([ab]{1,2}\\.){0,4}(x|y)", 1..60),
        ) {
            let keys = RandomState::new();
            let model: HashSet<&str> = listed.iter().map(String::as_str).collect();
            let exact = set(&listed, Matching::Exact, &keys);
            let below = set(&listed, Matching::Subdomains, &keys);
            prop_assert_eq!(exact.len(), model.len());
            for name in &asked {
                let query = format!("{name}.");
                prop_assert_eq!(matches(&exact, &query, &keys), model.contains(name.as_str()));
                let parents = name.match_indices('.').map(|(dot, _)| &name[dot + 1..]);
                let expected = std::iter::once(name.as_str())
                    .chain(parents)
                    .any(|parent| model.contains(parent));
                prop_assert_eq!(matches(&below, &query, &keys), expected);
            }
        }
    }

    /// Checks the memory, and that a million names can be found again. For the times
    /// in the reference documentation, run it with
    /// `cargo test --release --lib a_million_names -- --ignored --nocapture`.
    #[test]
    #[ignore = "slow without optimisation"]
    fn a_million_names() {
        let keys = RandomState::new();
        let names: Vec<String> = (0..1_000_000_u64)
            .map(|n| {
                let mixed = n.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 40;
                format!("{mixed:x}.site-{:05}.example", n % 50_000)
            })
            .collect();
        let start = Instant::now();
        let set = set(&names, Matching::Subdomains, &keys);
        eprintln!("built in {:?}", start.elapsed());
        assert_eq!(set.len(), names.len());
        let on_the_wire: usize = names.iter().map(String::len).sum();
        let overhead = (set.bytes() - on_the_wire) * 100 / names.len();
        eprintln!(
            "{} bytes, 0.01 * {overhead} for each name on top of it",
            set.bytes()
        );
        assert!(overhead <= 830);
        for (under, found) in [("", true), ("not-", false)] {
            let queries: Vec<LowerName> = names
                .iter()
                .step_by(7)
                .map(|name| format!("{under}{name}.").parse().unwrap())
                .collect();
            let start = Instant::now();
            for query in &queries {
                let name = WireName::from(query);
                assert_eq!(set.matches(&name, &Hashes::new(&name, &keys)), found);
            }
            let each = start.elapsed() / u32::try_from(queries.len()).unwrap();
            eprintln!("{each:?} for a name whose presence is {found}");
        }
    }
}
