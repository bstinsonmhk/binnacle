//! Turns a client's question into a [`Reply`], one alias at a time.
//!
//! Hickory follows CNAMEs itself, but its verdict on the result cannot be used
//! (see [`super::outcome`]). So every name is asked for and judged separately:
//!
//! 1. Ask for the type at the name. If it is there, or proven not to be, done.
//! 2. Otherwise ask for a CNAME at the name. It must hold up by itself. A CNAME
//!    without what it leads to is never taken to mean "no such records".
//! 3. Go on with the CNAME's target.
//!
//! The reply is as trustworthy as its weakest step. Hickory answers most of the
//! repeated questions from its cache; an alias costs about one extra round trip.

use std::future::Future;

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{Name, Record, RecordType},
};
use hickory_resolver::recursor::RecursorError;

use super::{
    ResolveError,
    guard::Usage,
    outcome::{self, Finding, Nothing},
};
use crate::dns::{DnssecStatus, Reply};

/// CNAMEs to follow for one question. Long chains at content networks have six or
/// seven.
pub(super) const MAX_ALIASES: usize = 12;

/// Zones above a bogus name to look at.
const MAX_PARENTS: usize = 8;

/// Resolves `name` and `kind`, with `ask` putting single questions to Hickory.
pub(super) async fn resolve<F>(
    question: Name,
    kind: RecordType,
    usage: &Usage,
    ask: impl Fn(Name, RecordType) -> F,
) -> Result<Reply, ResolveError>
where
    F: Future<Output = Result<Message, RecursorError>>,
{
    let mut name = question;
    let mut visited = Vec::new();
    let mut chain = Chain::default();
    let mut rescue = Rescue::default();
    loop {
        let sent = usage.queries();
        let result = ask(name.clone(), kind).await;
        let from_cache = usage.queries() == sent;
        chain.remember(&result);
        let mut rejected = None;
        let finding = outcome::examine(&name, kind, result, usage)?;
        // If there may be an alias, its own record decides whether that is needed.
        let finding = if kind == RecordType::CNAME || finding.is_about(&name, kind) {
            rescue.reconsider(finding, &name, kind, usage, &ask).await
        } else {
            finding
        };
        let (answers, bogus, denial) = match finding {
            Finding::Answer {
                records,
                wildcard_proof,
                dnssec,
            } => {
                chain.add(records, wildcard_proof, dnssec);
                return Ok(chain.finish(ResponseCode::NoError));
            }
            // Between unsigned zones, Hickory reports the target's denial as if it
            // were the alias's. It is correct but lacks the CNAME. If a server sent
            // one, or if there was no server to notice, look for it.
            Finding::Denial {
                code,
                authorities,
                dnssec: DnssecStatus::Insecure,
            } if kind != RecordType::CNAME && (from_cache || usage.saw_alias(&name)) => {
                (Vec::new(), false, Some((code, authorities)))
            }
            Finding::Denial {
                code,
                authorities,
                dnssec,
            } => {
                chain.add(Vec::new(), authorities, dnssec);
                return Ok(chain.finish(code));
            }
            Finding::Unproven {
                answers,
                denial,
                bogus,
            } => {
                rejected = denial;
                (answers, bogus, None)
            }
        };

        let alias = if kind == RecordType::CNAME {
            Finding::Unproven {
                answers: Vec::new(),
                denial: None,
                bogus,
            }
        } else {
            let result = ask(name.clone(), RecordType::CNAME).await;
            chain.remember(&result);
            let alias = outcome::examine(&name, RecordType::CNAME, result, usage)?;
            (rescue.reconsider(alias, &name, RecordType::CNAME, usage, &ask)).await
        };
        let (target, records, wildcard_proof, dnssec) = match alias {
            Finding::Answer {
                records,
                wildcard_proof,
                dnssec,
            } => match outcome::alias_target(&records) {
                Some(target) => (target, records, wildcard_proof, dnssec),
                None => return Err(ResolveError::Internal("several CNAMEs at a name".into())),
            },
            alias => {
                let bogus = bogus || matches!(alias, Finding::Unproven { bogus: true, .. });
                if let Some((code, authorities)) = denial.filter(|_| !bogus) {
                    chain.add(Vec::new(), authorities, DnssecStatus::Insecure);
                    return Ok(chain.finish(code));
                }
                if let Some((code, authorities)) = &rejected
                    && rescue.covers(&name)
                {
                    chain.add(Vec::new(), authorities.clone(), DnssecStatus::Insecure);
                    return Ok(chain.finish(*code));
                }
                return chain.give_up(&answers, rejected, &name, kind, bogus);
            }
        };

        chain.add(records, wildcard_proof, dnssec);
        visited.push(name);
        if visited.contains(&target) {
            return Err(ResolveError::LimitExceeded("CNAME loop".into()));
        }
        if visited.len() > MAX_ALIASES {
            return Err(ResolveError::LimitExceeded("CNAME chain".into()));
        }
        name = target;
        // With everything cached, nothing else on the way gives other tasks a turn.
        tokio::task::yield_now().await;
    }
}

/// Corrects findings that are only bogus because Hickory lost track of an insecure
/// zone. Everything below such a zone is insecure (RFC 4035 section 5.2), but
/// Hickory calls a zone bogus if its DS record is in an insecure zone.
///
/// Costs a few queries, so a question gets only one attempt that leads nowhere.
#[derive(Default)]
struct Rescue {
    /// A name in a zone that is proven to be insecure.
    insecure: Option<Name>,
    failed: bool,
}

impl Rescue {
    /// Whether `name` is known to be insecure.
    fn covers(&self, name: &Name) -> bool {
        (self.insecure.as_ref()).is_some_and(|insecure| insecure.zone_of(name))
    }

    async fn reconsider<F>(
        &mut self,
        finding: Finding,
        name: &Name,
        kind: RecordType,
        usage: &Usage,
        ask: &impl Fn(Name, RecordType) -> F,
    ) -> Finding
    where
        F: Future<Output = Result<Message, RecursorError>>,
    {
        if !matches!(finding, Finding::Unproven { bogus: true, .. }) {
            return finding;
        }
        if !self.covers(name) && !self.failed {
            let found = insecure_name_above(name, finding.apex(name), usage, ask).await;
            self.failed = found.is_none();
            self.insecure = found.or(self.insecure.take());
        }
        if self.covers(name) {
            finding.without_validation(name, kind)
        } else {
            finding
        }
    }
}

/// Looks above `name` for one that is in a zone proven to be insecure.
///
/// Goes from zone to parent zone. `apex` and the records on the way only say where
/// to look next. What counts is Hickory's verdict on the SOA record of a zone above
/// `name`: the first that is secure or insecure settles it.
async fn insecure_name_above<F>(
    name: &Name,
    apex: Option<Name>,
    usage: &Usage,
    ask: &impl Fn(Name, RecordType) -> F,
) -> Option<Name>
where
    F: Future<Output = Result<Message, RecursorError>>,
{
    let mut below = apex.unwrap_or_else(|| name.clone());
    for _ in 0..MAX_PARENTS {
        // This name is in the zone above, if `below` is where a zone begins.
        let above = below.base_name();
        if above.is_root() {
            return None;
        }
        let result = ask(above.clone(), RecordType::SOA).await;
        let finding = outcome::examine(&above, RecordType::SOA, result, usage).ok()?;
        match finding.zone_status(&above) {
            Some(DnssecStatus::Secure) => return None,
            Some(DnssecStatus::Insecure) => return Some(above),
            _ => {}
        }
        below = finding.apex(&above).unwrap_or(above);
    }
    None
}

/// The reply as collected so far.
#[derive(Default)]
struct Chain {
    answers: Vec<Record>,
    authorities: Vec<Record>,
    /// Set once any step was insecure.
    insecure: bool,
    /// Every answer record that Hickory returned along the way.
    seen: Vec<Record>,
}

impl Chain {
    fn add(&mut self, answers: Vec<Record>, authorities: Vec<Record>, dnssec: DnssecStatus) {
        self.answers.extend(answers);
        for record in authorities {
            if !self.authorities.contains(&record) {
                self.authorities.push(record);
            }
        }
        self.insecure |= dnssec != DnssecStatus::Secure;
    }

    fn remember(&mut self, result: &Result<Message, RecursorError>) {
        if let Ok(message) = result {
            self.seen.extend(message.answers.iter().cloned());
        }
    }

    fn finish(mut self, code: ResponseCode) -> Reply {
        self.restore_ttls();
        Reply {
            response_code: code,
            answers: self.answers,
            authorities: self.authorities,
            authoritative: false,
            dnssec: if self.insecure {
                DnssecStatus::Insecure
            } else {
                DnssecStatus::Secure
            },
            extended_error: None,
        }
    }

    /// Asking for a target again gets Hickory's cached copy, whose TTL is capped
    /// (see `LEAF_TTL`). The copy from a moment ago has the real one.
    fn restore_ttls(&mut self) {
        for record in &mut self.answers {
            let same = self.seen.iter().filter(|seen| {
                seen.proof == record.proof && seen.data == record.data && seen.name == record.name
            });
            record.ttl = same.map(|seen| seen.ttl).fold(record.ttl, u32::max);
        }
    }

    /// Ends the search at `name`. Data that failed validation is passed on, marked
    /// as such, if there is any.
    fn give_up(
        mut self,
        answers: &[Record],
        rejected: Option<Nothing>,
        name: &Name,
        kind: RecordType,
        bogus: bool,
    ) -> Result<Reply, ResolveError> {
        if !bogus {
            // Such as records of another class, or about something else. The server
            // is at fault, not the zone's signatures and not us.
            return Err(ResolveError::Upstream(ResponseCode::FormErr));
        }
        let (rest, is_complete) = outcome::unchecked_chain(answers, name, kind);
        // An alias without what it leads to would look like "no such records".
        let (code, authorities) = match rejected {
            _ if is_complete => (ResponseCode::NoError, Vec::new()),
            Some(nothing) => nothing,
            None => return Err(ResolveError::Bogus),
        };
        self.answers.extend(rest);
        Ok(Reply {
            answers: self.answers,
            authorities,
            dnssec: DnssecStatus::Bogus,
            ..Reply::empty(code)
        })
    }
}
