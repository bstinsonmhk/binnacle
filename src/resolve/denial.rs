//! Our own reading of NSEC and NSEC3 records, for the cases that Hickory gets
//! wrong.
//!
//! A wildcard's records are signed for the wildcard, so anyone can present them
//! under any name below it. What makes them valid for a name is proof that
//! nothing closer exists. Hickory 0.26.4 rejects correct NSEC proof for names one
//! label below the wildcard, and accepts proof that shows a closer name.
//!
//! Only records that Hickory marked secure count here. When in doubt, the answer
//! is no.

use hickory_proto::{
    dnssec::{
        Nsec3HashAlgorithm,
        rdata::{DNSSECRData, NSEC, NSEC3, sig::SigInput},
    },
    rr::{Name, RData, Record, RecordType},
};

use super::recursor::NSEC3_SOFT_ITERATIONS;

/// A wildcard's records shown at `name`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Expansion<'a> {
    pub(super) name: &'a Name,
    /// Labels of the wildcard without its asterisk, from its signature.
    pub(super) labels: usize,
    /// The zone that signed it.
    pub(super) zone: &'a Name,
}

/// Whether the wildcard applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Wildcard {
    /// Proven with NSEC.
    Nsec,
    /// Proven with NSEC3. With `opt_out`, an unsigned delegation may be there.
    Nsec3 { opt_out: bool },
    /// The zone's NSEC3 records take too many iterations to check, which makes it
    /// insecure (RFC 9276 section 3.2).
    TooCostly,
    /// Not proven, or disproven.
    Unproven,
}

impl Expansion<'_> {
    /// Looks for the proof among `authorities` (RFC 4035 section 5.3.4, RFC 5155
    /// section 8.8).
    pub(super) fn check(&self, authorities: &[Record]) -> Wildcard {
        if self.labels >= self.name.iter().count() || !self.zone.zone_of(self.name) {
            return Wildcard::Unproven;
        }
        let usable = |record: &&Record| {
            record.proof.is_secure() && signed_by(self.zone, record, authorities)
        };
        for record in authorities.iter().filter(usable) {
            match &record.data {
                RData::DNSSEC(DNSSECRData::NSEC(nsec)) if self.nsec_allows(&record.name, nsec) => {
                    return Wildcard::Nsec;
                }
                RData::DNSSEC(DNSSECRData::NSEC3(nsec3))
                    if nsec3.iterations() > NSEC3_SOFT_ITERATIONS =>
                {
                    return Wildcard::TooCostly;
                }
                RData::DNSSEC(DNSSECRData::NSEC3(nsec3))
                    if self.nsec3_allows(&record.name, nsec3) =>
                {
                    return Wildcard::Nsec3 {
                        opt_out: nsec3.opt_out(),
                    };
                }
                _ => {}
            }
        }
        Wildcard::Unproven
    }

    /// The NSEC that covers a name proves that it does not exist, and its two ends
    /// show the closest name above it that does. Only the wildcard directly below
    /// that one applies (RFC 4592 section 3.3.1).
    fn nsec_allows(&self, owner: &Name, nsec: &NSEC) -> bool {
        nsec_denies(owner, nsec, self.zone, self.name)
            && closest_encloser(self.name, owner, nsec.next_domain_name()) == self.labels
    }

    /// The signature shows that the wildcard's parent exists. What is left to prove
    /// is that the next name towards ours does not.
    fn nsec3_allows(&self, owner: &Name, nsec3: &NSEC3) -> bool {
        let next_closer = self.name.trim_to(self.labels + 1);
        hash(nsec3, &next_closer).is_some_and(|hash| covers(owner, nsec3, self.zone, &hash))
    }
}

/// Whether the NSEC record at `owner`, from the zone `zone`, proves that nothing
/// exists at or below `name`.
fn nsec_denies(owner: &Name, nsec: &NSEC, zone: &Name, name: &Name) -> bool {
    let next = nsec.next_domain_name();
    // Below a delegation or a DNAME, this zone knows nothing (RFC 6840 section 4.1).
    if !zone.zone_of(owner) || owner.zone_of(name) && nsec.is_ancestor_delegation() {
        return false;
    }
    // The last NSEC of a zone points back to the zone's own name.
    let covered = zone.zone_of(name) && owner < name && (name < next || next == zone);
    // If the next name is below `name`, then `name` exists without records.
    covered && !name.zone_of(next)
}

/// Labels of the longest name that is above `name` and also above, or equal to,
/// one of two existing names.
fn closest_encloser(name: &Name, before: &Name, after: &Name) -> usize {
    (0..name.iter().count())
        .rev()
        .find(|&labels| {
            let ancestor = name.trim_to(labels);
            ancestor.zone_of(before) || ancestor.zone_of(after)
        })
        .unwrap_or(0)
}

/// Whether a proven denial still leaves room for an unsigned delegation at
/// `name`, because the zone does not list those (RFC 5155 section 9.2).
///
/// That is so if the record that covers the name below the closest encloser says
/// so. What other records say does not matter, nor is there doubt about a name
/// that has a record of its own.
pub(super) fn opt_out_leaves_doubt(name: &Name, authorities: &[Record]) -> bool {
    let nsec3s = || {
        authorities.iter().filter_map(|record| match &record.data {
            RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) => Some((&record.name, nsec3)),
            _ => None,
        })
    };
    let Some((_, opt_out)) = nsec3s().find(|(_, nsec3)| nsec3.opt_out()) else {
        return false;
    };
    // A zone uses the same parameters throughout, so each name is hashed only once,
    // however many records there are.
    let comparable = || {
        nsec3s().filter(|(_, nsec3)| {
            nsec3.salt() == opt_out.salt() && nsec3.iterations() == opt_out.iterations()
        })
    };
    let mut next_closer: Option<Vec<u8>> = None;
    for labels in (0..=name.iter().count()).rev() {
        let Some(hash) = hash(opt_out, &name.trim_to(labels)) else {
            return true;
        };
        let exists = comparable()
            .any(|(owner, _)| hashed_owner(owner, &owner.base_name()).as_ref() == Some(&hash));
        if !exists {
            next_closer = Some(hash);
            continue;
        }
        // Without a next closer name, the match is `name` itself.
        return next_closer.is_some_and(|next_closer| {
            let mut covering = comparable()
                .filter(|(owner, nsec3)| covers(owner, nsec3, &owner.base_name(), &next_closer))
                .peekable();
            covering.peek().is_none() || covering.any(|(_, nsec3)| nsec3.opt_out())
        });
    }
    true
}

/// Whether `hash` is strictly between the two in an NSEC3 record of the zone
/// `zone`.
fn covers(owner: &Name, nsec3: &NSEC3, zone: &Name, hash: &[u8]) -> bool {
    let Some(start) = hashed_owner(owner, zone) else {
        return false;
    };
    let (start, end) = (start.as_slice(), nsec3.next_hashed_owner_name());
    if start < end {
        start < hash && hash < end
    } else {
        // The last record of the chain wraps around.
        start < hash || hash < end
    }
}

fn hash(nsec3: &NSEC3, name: &Name) -> Option<Vec<u8>> {
    if nsec3.iterations() > NSEC3_SOFT_ITERATIONS {
        return None;
    }
    let algorithm: Nsec3HashAlgorithm = nsec3.hash_algorithm();
    let digest = algorithm
        .hash(nsec3.salt(), name, nsec3.iterations())
        .ok()?;
    Some(digest.as_ref().to_vec())
}

/// The hash in an NSEC3 record's name, which is directly below its zone.
fn hashed_owner(owner: &Name, zone: &Name) -> Option<Vec<u8>> {
    if owner.is_root() || owner.base_name() != *zone {
        return None;
    }
    let label = owner.iter().next()?.to_ascii_uppercase();
    data_encoding::BASE32HEX_NOPAD.decode(&label).ok()
}

/// Whether every NSEC and NSEC3 record among `authorities` is signed by `zone`.
pub(super) fn signed_by_zone(zone: &Name, authorities: &[Record]) -> bool {
    authorities
        .iter()
        .filter(|record| matches!(record.record_type(), RecordType::NSEC | RecordType::NSEC3))
        .all(|record| signed_by(zone, record, authorities))
}

/// Whether the signature that Hickory verified for `record` is `zone`'s.
fn signed_by(zone: &Name, record: &Record, records: &[Record]) -> bool {
    records.iter().any(|other| {
        other.name == record.name
            && other.proof.is_secure()
            && signature_over(other, record.record_type())
                .is_some_and(|signature| signature.signer_name == *zone)
    })
}

/// How many labels a signature made for exactly `name` states. The root and a
/// leading asterisk do not count (RFC 4034 section 3.1.3).
pub(super) fn signed_labels(name: &Name) -> usize {
    name.iter().count() - usize::from(name.is_wildcard())
}

/// The details of `record` if it is a signature over `kind`.
pub(super) fn signature_over(record: &Record, kind: RecordType) -> Option<&SigInput> {
    signature(record).filter(|signature| signature.type_covered == kind)
}

pub(super) fn signature(record: &Record) -> Option<&SigInput> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::RRSIG(signature)) => Some(signature.input()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolve::{
        fake::{TTL, name},
        outcome::test_records::{nsec, secure_signature},
    };
    use hickory_proto::dnssec::Proof;

    use RecordType::{A, DNAME, NS, SOA};

    /// Whether an NSEC from `before` to `after` lets `*.<parent>` in the zone `z.`
    /// apply at `name`.
    fn allows(
        asked: &str,
        parent: &str,
        (before, after): (&str, &str),
        types: &[RecordType],
    ) -> bool {
        let zone = name("z.");
        let authorities = [
            nsec(before, after, types),
            secure_signature(before, RecordType::NSEC, 9, "z."),
        ];
        let expansion = Expansion {
            name: &name(asked),
            labels: name(parent).iter().count(),
            zone: &zone,
        };
        expansion.check(&authorities) == Wildcard::Nsec
    }

    #[test]
    fn nsec_allows_the_wildcard_at_the_closest_encloser_only() {
        // The zone: z., *.w.z., real.w.z., a.b.c.z.
        for (asked, parent, gap, expected) in [
            // One label and two labels below the wildcard's parent.
            ("x.w.z.", "w.z.", ("real.w.z.", "z."), true),
            ("x.y.w.z.", "w.z.", ("real.w.z.", "z."), true),
            ("b.w.z.", "w.z.", ("*.w.z.", "real.w.z."), true),
            // Case does not matter.
            ("X.w.Z.", "W.z.", ("REAL.w.z.", "z."), true),
            // `real` exists, so nothing below it comes from `*.w`.
            ("q.real.w.z.", "w.z.", ("real.w.z.", "z."), false),
            ("q.real.w.z.", "w.z.", ("*.w.z.", "x.real.w.z."), false),
            // The name itself exists, at either end or as a parent of the next one.
            ("real.w.z.", "w.z.", ("real.w.z.", "z."), false),
            ("real.w.z.", "w.z.", ("*.w.z.", "real.w.z."), false),
            ("b.c.z.", "c.z.", ("c.z.", "a.b.c.z."), false),
            // The gap is elsewhere, before or after.
            ("x.w.z.", "w.z.", ("*.w.z.", "real.w.z."), false),
            ("b.w.z.", "w.z.", ("real.w.z.", "z."), false),
            // `w` exists, so the zone's own wildcard does not apply below it.
            ("x.w.z.", "z.", ("real.w.z.", "z."), false),
            // The gap does not show that `w` exists, so `*.z` applies, not `*.w.z`.
            ("x.w.z.", "z.", ("a.z.", "z."), true),
            ("x.w.z.", "w.z.", ("a.z.", "z."), false),
        ] {
            let types = [A];
            assert_eq!(
                allows(asked, parent, gap, &types),
                expected,
                "{asked} {parent} {gap:?}"
            );
        }
    }

    #[test]
    fn nsec_from_above_a_zone_cut_says_nothing_about_names_below() {
        let gap = ("w.z.", "z.");
        assert!(allows("x.w.z.", "w.z.", gap, &[A]));
        assert!(allows("x.w.z.", "w.z.", gap, &[NS, SOA]));
        assert!(!allows("x.w.z.", "w.z.", gap, &[NS]));
        assert!(!allows("x.w.z.", "w.z.", gap, &[DNAME]));
        // Beside a cut it does.
        assert!(allows("x.z.", "z.", gap, &[NS]));
    }

    #[test]
    fn nsec_must_be_secure_and_from_the_signing_zone() {
        let zone = name("z.");
        let asked = name("x.w.z.");
        let expansion = Expansion {
            name: &asked,
            labels: 2,
            zone: &zone,
        };
        let record = nsec("real.w.z.", "z.", &[A]);
        let signature = |signer| secure_signature("real.w.z.", RecordType::NSEC, 3, signer);
        assert_eq!(
            expansion.check(&[record.clone(), signature("z.")]),
            Wildcard::Nsec
        );

        assert_eq!(expansion.check(&[]), Wildcard::Unproven);
        assert_eq!(
            expansion.check(std::slice::from_ref(&record)),
            Wildcard::Unproven
        );
        for signer in [".", "w.z.", "other."] {
            let authorities = [record.clone(), signature(signer)];
            assert_eq!(
                expansion.check(&authorities),
                Wildcard::Unproven,
                "{signer}"
            );
        }
        for proof in [Proof::Insecure, Proof::Bogus, Proof::Indeterminate] {
            let mut unproven = record.clone();
            unproven.proof = proof;
            let authorities = [unproven, signature("z.")];
            assert_eq!(expansion.check(&authorities), Wildcard::Unproven, "{proof}");
        }
    }

    /// An NSEC3 record from just before `from`'s hash to just after `to`'s.
    fn nsec3(from: &str, to: &str, iterations: u16, opt_out: bool) -> [Record; 2] {
        let digest = |text: &str| {
            let hash = Nsec3HashAlgorithm::SHA1.hash(&[7], &name(text), iterations);
            hash.unwrap().as_ref().to_vec()
        };
        let (mut start, mut end) = (digest(from), digest(to));
        // Far enough for the test and far from any other hash.
        start[19] = start[19].wrapping_sub(1);
        end[19] = end[19].wrapping_add(1);
        let owner = data_encoding::BASE32HEX_NOPAD.encode(&start).to_lowercase() + ".z.";
        let algorithm = Nsec3HashAlgorithm::SHA1;
        let data = NSEC3::try_new(algorithm, opt_out, iterations, vec![7], end, [A]).unwrap();
        let data = RData::DNSSEC(DNSSECRData::NSEC3(data));
        let mut record = Record::from_rdata(name(&owner), TTL, data);
        record.proof = Proof::Secure;
        [record, secure_signature(&owner, RecordType::NSEC3, 2, "z.")]
    }

    #[test]
    fn nsec3_must_cover_the_next_closer_name() {
        let zone = name("z.");
        let check = |asked: &str, labels, authorities: &[Record]| {
            let name = &name(asked);
            Expansion {
                name,
                labels,
                zone: &zone,
            }
            .check(authorities)
        };
        let proven = Wildcard::Nsec3 { opt_out: false };
        let covers_x = nsec3("x.w.z.", "x.w.z.", 0, false);
        assert_eq!(check("x.w.z.", 2, &covers_x), proven);
        assert_eq!(check("deep.x.w.z.", 2, &covers_x), proven);
        // It covers `x.w`, not `y.w`, nor `w`, nor what is below `x.w`.
        assert_eq!(check("y.w.z.", 2, &covers_x), Wildcard::Unproven);
        assert_eq!(check("x.w.z.", 1, &covers_x), Wildcard::Unproven);
        assert_eq!(check("deep.x.w.z.", 3, &covers_x), Wildcard::Unproven);

        let opt_out = nsec3("x.w.z.", "x.w.z.", 0, true);
        assert_eq!(
            check("x.w.z.", 2, &opt_out),
            Wildcard::Nsec3 { opt_out: true }
        );
        let slow = nsec3("x.w.z.", "x.w.z.", NSEC3_SOFT_ITERATIONS + 1, false);
        assert_eq!(check("x.w.z.", 2, &slow), Wildcard::TooCostly);
        // An unsigned record must not have that effect.
        assert_eq!(check("x.w.z.", 2, &slow[..1]), Wildcard::Unproven);

        // The last record of the chain covers both ends of the range.
        let (mut low, mut high) = ("x.w.z.", "y.w.z.");
        let digest = |text| hash_of(text);
        if digest(low) > digest(high) {
            (low, high) = (high, low);
        }
        let last = nsec3(high, low, 0, false);
        assert_eq!(check(low, 2, &last), proven);
        assert_eq!(check(high, 2, &last), proven);
    }

    fn hash_of(text: &str) -> Vec<u8> {
        let hash = Nsec3HashAlgorithm::SHA1.hash(&[7], &name(text), 0);
        hash.unwrap().as_ref().to_vec()
    }

    /// An NSEC3 record at the hash of `at` itself.
    fn nsec3_at(at: &str, opt_out: bool) -> [Record; 2] {
        let [mut record, signature] = nsec3(at, at, 0, opt_out);
        let label = data_encoding::BASE32HEX_NOPAD.encode(&hash_of(at));
        record.name = name(&format!("{label}.z."));
        [record, signature]
    }

    #[test]
    fn opt_out_makes_missing_names_uncertain() {
        let doubt = |sets: &[[Record; 2]]| opt_out_leaves_doubt(&name("a.x.z."), &sets.concat());
        for others in [true, false] {
            let encloser = nsec3_at("z.", others);
            let wildcard = nsec3("*.z.", "*.z.", 0, others);
            // `x` is the name that would be delegated. Only its record matters.
            for covering in [true, false] {
                let covering_x = nsec3("x.z.", "x.z.", 0, covering);
                let sets = [covering_x, encloser.clone(), wildcard.clone()];
                assert_eq!(doubt(&sets), covering, "{others}");
            }
        }
        // Without a record that covers it, or an encloser, nothing is certain.
        assert!(doubt(&[nsec3_at("z.", true)]));
        assert!(doubt(&[nsec3("x.z.", "x.z.", 0, true)]));
        // The name exists, so there is no doubt.
        assert!(!doubt(&[nsec3_at("a.x.z.", true)]));
        assert!(!doubt(&[]));
    }

    #[test]
    fn signed_labels_ignore_the_asterisk_and_the_root() {
        for (text, labels) in [
            (".", 0),
            ("z.", 1),
            ("*.z.", 1),
            ("a.*.z.", 3),
            ("*.*.z.", 2),
        ] {
            assert_eq!(signed_labels(&name(text)), labels, "{text}");
        }
    }
}
