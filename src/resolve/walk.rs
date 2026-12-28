//! Finds zone cuts in long names with few questions.
//!
//! Hickory asks for the name servers of every name between the root and the name it
//! wants, one label at a time and one after the other. An IPv6 reverse name has 34
//! labels. To validate, Hickory then walks back up the same way.
//!
//! RFC 9156 section 2.3 suggests to stop that after a few labels and to take several
//! at a time from there on. So when Hickory asks about one label, [`Walk::probe`]
//! names a longer one to ask about first. The reply settles all the labels between:
//! a referral says where the next zone begins, and a denial says which zone the
//! server found the name in, so that there is no cut below that.
//!
//! Nothing here is trusted for security. A wrong reply can at worst hide a zone cut,
//! and then the lookup or its validation fails.

use hickory_proto::{
    op::Message,
    rr::{Name, RecordType},
};

/// Labels to take one at a time, so that the servers near the root learn no more
/// than they must.
const SINGLE_STEPS: usize = 4;

/// Into how many steps to divide the rest.
const LONG_STEPS: usize = 4;

/// The least number of labels that make a step worth its extra question.
const SHORTEST_STEP: usize = 4;

/// What is known about the names between the root and `target`.
#[derive(Debug, Default)]
pub(super) struct Walk {
    target: Option<Name>,
    settled: Vec<Stretch>,
    /// Set once a probe was no use. The rest is walked in single steps.
    gave_up: bool,
}

/// Names above `below` or at it, and strictly under `above`.
#[derive(Debug)]
struct Stretch {
    above: Name,
    below: Name,
    /// Whether `below` is a zone cut. None of the others is.
    ends_in_cut: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Settled {
    NoCut,
    /// The parent has sent a referral for this very name.
    Cut,
}

impl Walk {
    /// Starts to walk towards `target`, unless that is what we are doing.
    pub(super) fn head_for(&mut self, target: &Name) {
        if self.target.as_ref() != Some(target) {
            *self = Self {
                target: Some(target.clone()),
                ..Self::default()
            };
        }
    }

    /// Whether `name` is a zone cut, if that is known.
    pub(super) fn settled(&self, name: &Name) -> Option<Settled> {
        let stretch = self.settled.iter().find(|stretch| {
            stretch.above != *name && stretch.above.zone_of(name) && name.zone_of(&stretch.below)
        })?;
        if stretch.ends_in_cut && stretch.below == *name {
            Some(Settled::Cut)
        } else {
            Some(Settled::NoCut)
        }
    }

    /// A longer name to ask about before asking about `name`, if that may help.
    pub(super) fn probe(&self, name: &Name) -> Option<Name> {
        let target = self.target.as_ref()?;
        let (from, to) = (name.iter().len(), target.iter().len());
        // We already know of a zone further down that the servers have as well.
        // What is in between has to be asked for.
        let is_above_known_zone = (self.settled.iter()).any(|stretch| name.zone_of(&stretch.above));
        if self.gave_up
            || is_above_known_zone
            || from <= SINGLE_STEPS
            || from + 2 > to
            || !name.zone_of(target)
        {
            return None;
        }
        let step = (to - SINGLE_STEPS).div_ceil(LONG_STEPS).max(SHORTEST_STEP);
        Some(target.trim_to((from - 1 + step).min(to)))
    }

    /// Takes note of the reply to a probe for `probed`, sent instead of `name`.
    ///
    /// Returns the zone that the reply refers to, if any.
    pub(super) fn learn(&mut self, name: &Name, probed: &Name, reply: &Message) -> Option<Name> {
        let is_between = |zone: &Name| name.zone_of(zone) && zone.zone_of(probed);
        let owner_of = |kind| {
            let mut records = reply.authorities.iter();
            records
                .find(|record| record.record_type() == kind)
                .map(|record| record.name.to_lowercase())
        };
        let parent = name.base_name();
        if reply.answers.is_empty() {
            let cut = owner_of(RecordType::NS).filter(|cut| is_between(cut));
            if let Some(cut) = cut.filter(|_| !reply.authoritative) {
                self.settled.push(Stretch {
                    above: parent,
                    below: cut.clone(),
                    ends_in_cut: true,
                });
                return Some(cut);
            }
            if let Some(zone) = owner_of(RecordType::SOA).filter(|zone| zone.zone_of(probed)) {
                // A server speaks for no more than what it was asked about.
                let above = if is_between(&zone) { zone } else { parent };
                self.settled.push(Stretch {
                    above,
                    below: probed.clone(),
                    ends_in_cut: false,
                });
                return None;
            }
        }
        self.gave_up = true;
        None
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::{RData, Record, rdata};

    use super::*;

    const TARGET: &str = "12.11.10.9.8.7.6.5.4.3.2.1.";

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    fn walk() -> Walk {
        let mut walk = Walk::default();
        walk.head_for(&name(TARGET));
        walk
    }

    fn reply(owner: &str, kind: RecordType) -> Message {
        let data = match kind {
            RecordType::NS => RData::NS(rdata::NS(name("ns."))),
            _ => RData::SOA(rdata::SOA::new(name("ns."), name("a."), 1, 1, 1, 1, 1)),
        };
        let mut reply = Message::query().into_response();
        reply.add_authority(Record::from_rdata(name(owner), 60, data));
        reply
    }

    #[test]
    fn the_first_labels_and_other_names_are_not_skipped() {
        let walk = walk();
        assert_eq!(walk.probe(&name("4.3.2.1.")), None);
        assert_eq!(walk.probe(&name("other.4.3.2.1.")), None);
        assert_eq!(
            walk.probe(&name("5.4.3.2.1.")),
            Some(name("8.7.6.5.4.3.2.1."))
        );
        assert_eq!(
            walk.probe(&name("10.9.8.7.6.5.4.3.2.1.")),
            Some(name(TARGET))
        );
        // Nothing left to skip.
        assert_eq!(walk.probe(&name("11.10.9.8.7.6.5.4.3.2.1.")), None);
        assert_eq!(Walk::default().probe(&name("5.4.3.2.1.")), None);
    }

    #[test]
    fn a_referral_settles_everything_down_to_the_cut() {
        let mut walk = walk();
        let (asked, probed) = (name("5.4.3.2.1."), name("8.7.6.5.4.3.2.1."));
        let cut = walk.learn(&asked, &probed, &reply("7.6.5.4.3.2.1.", RecordType::NS));
        assert_eq!(cut, Some(name("7.6.5.4.3.2.1.")));
        assert_eq!(walk.settled(&name("4.3.2.1.")), None);
        assert_eq!(walk.settled(&asked), Some(Settled::NoCut));
        assert_eq!(walk.settled(&name("7.6.5.4.3.2.1.")), Some(Settled::Cut));
        assert_eq!(walk.settled(&probed), None);
        assert_eq!(walk.settled(&name("other.4.3.2.1.")), None);
    }

    #[test]
    fn a_denial_settles_only_what_is_below_the_zone_it_comes_from() {
        let (asked, probed) = (name("5.4.3.2.1."), name("8.7.6.5.4.3.2.1."));
        let mut inner = walk();
        inner.learn(&asked, &probed, &reply("6.5.4.3.2.1.", RecordType::SOA));
        assert_eq!(inner.settled(&asked), None);
        assert_eq!(inner.settled(&name("6.5.4.3.2.1.")), None);
        assert_eq!(inner.settled(&name("7.6.5.4.3.2.1.")), Some(Settled::NoCut));
        assert_eq!(inner.settled(&probed), Some(Settled::NoCut));
        assert_eq!(inner.probe(&name("6.5.4.3.2.1.")), None);
        assert!(inner.probe(&name("9.8.7.6.5.4.3.2.1.")).is_some());

        // Not even the root's servers settle names that they were not asked about.
        let mut outer = walk();
        outer.learn(&asked, &probed, &reply(".", RecordType::SOA));
        assert_eq!(outer.settled(&name("4.3.2.1.")), None);
        assert_eq!(outer.settled(&asked), Some(Settled::NoCut));
    }

    #[test]
    fn a_reply_that_makes_no_sense_ends_the_long_steps() {
        let (asked, probed) = (name("5.4.3.2.1."), name("8.7.6.5.4.3.2.1."));
        for useless in [
            reply("4.3.2.1.", RecordType::NS),
            reply("elsewhere.", RecordType::NS),
            reply("elsewhere.", RecordType::SOA),
            Message::query().into_response(),
        ] {
            let mut walk = walk();
            assert_eq!(walk.learn(&asked, &probed, &useless), None);
            assert_eq!(walk.settled(&asked), None);
            assert_eq!(walk.probe(&asked), None);
        }
    }
}
