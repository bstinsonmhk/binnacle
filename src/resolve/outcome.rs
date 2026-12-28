//! Judges what Hickory's recursor returned for one name and one type.
//!
//! Hickory 0.26.4 cannot be taken at its word in either direction:
//!
//! - A forged answer comes back as `Ok`, NOERROR, with the forged records in it.
//!   Only the proof attached to each record says that it is bogus. An ordinary
//!   "no such name" comes back as an error.
//! - It calls valid data bogus: any alias that leads to a denial, and a wildcard
//!   expanded by one label in a zone that uses NSEC.
//! - It calls bogus data secure: an alias whose target's denial was removed, and
//!   a wildcard applied below a name that stops it.
//!
//! So a result counts only for the very name and type that were asked for.
//! [`examine`] fails closed: whatever it does not recognise is not an answer.
//! [`super::chase`] builds the reply out of these single steps.

use hickory_proto::{
    dnssec::{Proof, rdata::DNSSECRData},
    op::{Message, ResponseCode},
    rr::{Name, RData, Record, RecordType},
};
use hickory_resolver::{
    net::{DnsError, NetError},
    recursor::RecursorError,
};

use super::{
    ResolveError,
    denial::{
        Expansion, Wildcard, opt_out_leaves_doubt, signature, signature_over, signed_by_zone,
        signed_labels,
    },
    guard::Usage,
};
use crate::dns::DnssecStatus;

/// What one recursor result says about the name and type that were asked for.
#[derive(Debug)]
pub(super) enum Finding {
    /// Records of that type at that name, with their signatures. Never bogus.
    Answer {
        records: Vec<Record>,
        /// The denial that shows that a wildcard was allowed to apply.
        wildcard_proof: Vec<Record>,
        dnssec: DnssecStatus,
    },
    /// Nothing there: NXDOMAIN, or NODATA (NOERROR). Never bogus.
    Denial {
        code: ResponseCode,
        authorities: Vec<Record>,
        dnssec: DnssecStatus,
    },
    /// Neither of the two was established. An alias may explain it.
    Unproven {
        /// Whatever came back, for clients that disabled checking.
        answers: Vec<Record>,
        /// Likewise, if what came back says that there is nothing.
        denial: Option<Nothing>,
        /// Whether validation failed, as opposed to a server that sent something
        /// it was not asked for.
        bogus: bool,
    },
}

/// NXDOMAIN or NODATA (NOERROR), and the authority section that came with it.
pub(super) type Nothing = (ResponseCode, Vec<Record>);

/// Judges the result of asking for `name` and `kind`.
///
/// | Recursor returns | Finding |
/// | --- | --- |
/// | `Ok` with the type at the name | an answer, if [`rrset_status`] agrees |
/// | `Ok` without any record | insecure NODATA: Hickory lets this through only for unsigned zones |
/// | `Ok` with other records, such as a lone CNAME | unproven, never NODATA |
/// | `Ok` with a code other than NOERROR | an error |
/// | `NoRecordsFound` or `Negative` | a denial, with the status of its records |
/// | `Nsec`, proof insecure (NSEC3 iterations over the soft limit) | as above, but insecure at best |
/// | `Nsec`, any other proof, with a wildcard's records | an answer if [`Expansion::check`] finds NSEC proof |
/// | `Nsec`, any other proof | unproven |
/// | any other error | an error |
pub(super) fn examine(
    name: &Name,
    kind: RecordType,
    result: Result<Message, RecursorError>,
    usage: &Usage,
) -> Result<Finding, ResolveError> {
    let finding = match result {
        Ok(message) if message.response_code != ResponseCode::NoError => {
            return Err(ResolveError::Upstream(message.response_code));
        }
        Ok(message) if message.answers.is_empty() && message.authorities.is_empty() => {
            denial(name, ResponseCode::NoError, None, &[])?
        }
        Ok(message) => answer(name, kind, message, Hickory::Accepts),
        Err(RecursorError::Net(NetError::Dns(DnsError::Nsec {
            response, proof, ..
        }))) => rejected(name, kind, response.into_message(), proof)?,
        Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(none)))) => denial(
            name,
            none.response_code,
            none.soa.map(|soa| soa.into_record_of_rdata()),
            none.authorities.as_deref().unwrap_or_default(),
        )?,
        Err(RecursorError::Negative(none)) => denial(
            name,
            if none.is_nx_domain() {
                ResponseCode::NXDomain
            } else {
                ResponseCode::NoError
            },
            none.soa.map(|soa| soa.into_record_of_rdata()),
            none.authorities.as_deref().unwrap_or_default(),
        )?,
        Err(error) => return Err(failure(&error, usage)),
    };
    // Validation also fails when a limit stopped it from fetching a key. Say so,
    // instead of blaming the zone's signatures.
    match limit_reached(usage) {
        Some(limit) if matches!(finding, Finding::Unproven { .. }) => Err(limit),
        _ => Ok(finding),
    }
}

/// A message whose NSEC or NSEC3 records did not prove it, in Hickory's opinion.
fn rejected(
    name: &Name,
    kind: RecordType,
    message: Message,
    proof: Proof,
) -> Result<Finding, ResolveError> {
    if kind == RecordType::DS && name.is_root() && root_has_no_ds(&message) {
        return denial(name, message.response_code, None, &message.authorities);
    }
    if proof != Proof::Insecure {
        return Ok(answer(name, kind, message, Hickory::Rejects));
    }
    let finding = if message.answers.is_empty() {
        denial(name, message.response_code, None, &message.authorities)?
    } else {
        answer(name, kind, message, Hickory::Accepts)
    };
    Ok(finding.at_best_insecure())
}

/// Whether the root zone itself proves that it has no DS record.
///
/// Hickory rejects that, because a DS record is the parent's business and a denial
/// by the zone itself proves nothing. The root has no parent.
fn root_has_no_ds(message: &Message) -> bool {
    message.response_code == ResponseCode::NoError
        && message.answers.is_empty()
        && message.authorities.iter().any(|record| {
            record.name.is_root()
                && record.proof.is_secure()
                && matches!(
                    &record.data,
                    RData::DNSSEC(DNSSECRData::NSEC(nsec))
                        if !nsec.type_set().contains(RecordType::DS)
                )
        })
}

impl Finding {
    fn records(&self) -> impl Iterator<Item = &Record> {
        let (answers, authorities): (&[_], &[_]) = match self {
            Self::Answer { records, .. } => (records, &[]),
            Self::Denial { authorities, .. } => (&[], authorities),
            Self::Unproven {
                answers, denial, ..
            } => (answers, denial.as_ref().map_or(&[], |(_, records)| records)),
        };
        answers.iter().chain(authorities)
    }

    /// Whether there are records of type `kind` at `name`, proven or not.
    pub(super) fn is_about(&self, name: &Name, kind: RecordType) -> bool {
        self.records()
            .any(|record| record.name == *name && record.record_type() == kind)
    }

    /// Where the zone of `name` begins, according to unproven records.
    pub(super) fn apex(&self, name: &Name) -> Option<Name> {
        let claims =
            self.records()
                .filter_map(|record| match (signature(record), record.record_type()) {
                    (Some(signature), _) => Some(&signature.signer_name),
                    (None, RecordType::SOA) => Some(&record.name),
                    _ => None,
                });
        // The longest, because a denial may be about what an alias leads to.
        claims
            .filter(|apex| apex.zone_of(name))
            .max_by_key(|apex| apex.num_labels())
            .map(Name::to_lowercase)
    }

    /// Hickory's verdict on the SOA record of the zone that `name` is in.
    ///
    /// If the zone above `name` is secure, no record can be made to look insecure
    /// here, whatever name it claims: every zone further up is secure too.
    pub(super) fn zone_status(&self, name: &Name) -> Option<DnssecStatus> {
        let is_soa =
            |record: &&Record| record.record_type() == RecordType::SOA && record.name.zone_of(name);
        weakest(self.records().filter(is_soa))
    }

    /// What this finding would be if the zone of `name` were not signed. Only for
    /// zones that are proven to be insecure.
    pub(super) fn without_validation(self, name: &Name, kind: RecordType) -> Self {
        let Self::Unproven {
            answers, denial, ..
        } = &self
        else {
            return self;
        };
        let has_type = |record: &Record| record.name == *name && record.record_type() == kind;
        if answers.iter().any(has_type) {
            return Self::Answer {
                records: lowercase(rrset_with_signatures(answers, name, kind)),
                wildcard_proof: Vec::new(),
                dnssec: DnssecStatus::Insecure,
            };
        }
        match denial {
            Some((code, authorities)) if answers.is_empty() => Self::Denial {
                code: *code,
                authorities: authorities.clone(),
                dnssec: DnssecStatus::Insecure,
            },
            _ => self,
        }
    }

    fn at_best_insecure(mut self) -> Self {
        if let Self::Answer { dnssec, .. } | Self::Denial { dnssec, .. } = &mut self {
            *dnssec = DnssecStatus::Insecure;
        }
        self
    }
}

/// Hickory's own opinion of a whole message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hickory {
    Accepts,
    Rejects,
}

fn answer(name: &Name, kind: RecordType, message: Message, hickory: Hickory) -> Finding {
    match rrset_status(name, kind, &message, hickory) {
        Some((dnssec, expanded)) if dnssec != DnssecStatus::Bogus => Finding::Answer {
            records: lowercase(rrset_with_signatures(&message.answers, name, kind)),
            wildcard_proof: if expanded {
                lowercase(message.authorities.iter().filter(|record| {
                    is_denial(record) && record.proof.is_secure() || covers(record, is_denial_type)
                }))
            } else {
                Vec::new()
            },
            dnssec,
        },
        status => Finding::Unproven {
            bogus: status.is_some()
                || hickory == Hickory::Rejects
                || weakest(&message.answers) == Some(DnssecStatus::Bogus),
            denial: (hickory == Hickory::Rejects && message.answers.is_empty())
                .then(|| nothing(message.response_code, None, &message.authorities)),
            answers: message.answers,
        },
    }
}

/// The status of the records of type `kind` at `name`, and whether a wildcard
/// produced them. `None` if there are none.
///
/// This looks at that record set alone. Other records in the message, good or
/// bad, say nothing about it.
fn rrset_status(
    name: &Name,
    kind: RecordType,
    message: &Message,
    hickory: Hickory,
) -> Option<(DnssecStatus, bool)> {
    const BOGUS: Option<(DnssecStatus, bool)> = Some((DnssecStatus::Bogus, false));
    if kind == RecordType::RRSIG {
        // Signatures are not signed themselves (RFC 4035 section 2.2), so there is
        // nothing to validate, and never a reason to call them secure.
        let is_signature = |r: &Record| r.name == *name && r.record_type() == kind;
        let found = message.answers.iter().any(is_signature);
        return found.then_some((DnssecStatus::Insecure, false));
    }
    let records = message
        .answers
        .iter()
        .filter(|record| record.name == *name && record.record_type() == kind);
    match weakest(records)? {
        DnssecStatus::Secure => {}
        status if hickory == Hickory::Accepts => return Some((status, false)),
        _ => return BOGUS,
    }

    // Hickory marks the one signature that it verified.
    let Some(signature) = message
        .answers
        .iter()
        .filter(|record| record.name == *name && record.proof.is_secure())
        .find_map(|record| signature_over(record, kind))
    else {
        return BOGUS;
    };
    let labels = usize::from(signature.num_labels);
    if labels == signed_labels(name) {
        // Signed for exactly this name. Hickory has no known reason to reject
        // that wrongly, so do not overrule it.
        return match hickory {
            Hickory::Accepts => Some((DnssecStatus::Secure, false)),
            Hickory::Rejects => BOGUS,
        };
    }

    // The signature is a wildcard's. It is only valid here if no closer name
    // exists, which takes a denial from the same zone.
    let expansion = Expansion {
        name,
        labels,
        zone: &signature.signer_name,
    };
    Some(match expansion.check(&message.authorities) {
        // Hickory has no known reason to reject a correct NSEC3 proof wrongly.
        Wildcard::Nsec3 { .. } | Wildcard::TooCostly if hickory == Hickory::Rejects => {
            (DnssecStatus::Bogus, false)
        }
        Wildcard::Nsec | Wildcard::Nsec3 { opt_out: false } => (DnssecStatus::Secure, true),
        Wildcard::Nsec3 { opt_out: true } | Wildcard::TooCostly => (DnssecStatus::Insecure, true),
        Wildcard::Unproven => (DnssecStatus::Bogus, false),
    })
}

/// NXDOMAIN or NODATA. Hickory has matched the denial against the name; what is
/// left is to keep only the records that carry it, so that padding can neither
/// spoil nor embellish it, and to claim no more than they prove.
fn denial(
    name: &Name,
    code: ResponseCode,
    soa: Option<Record>,
    authorities: &[Record],
) -> Result<Finding, ResolveError> {
    if !matches!(code, ResponseCode::NoError | ResponseCode::NXDomain) {
        return Err(ResolveError::Upstream(code));
    }
    let (code, authorities) = nothing(code, soa, authorities);
    let soa = (authorities.first()).filter(|record| record.record_type() == RecordType::SOA);
    let dnssec = match weakest(&authorities) {
        Some(DnssecStatus::Secure) => match soa {
            // A signed SOA alone denies nothing.
            _ if !authorities.iter().any(is_denial) => DnssecStatus::Insecure,
            Some(soa) if signed_by_zone(&soa.name, &authorities) => {
                if opt_out_leaves_doubt(name, &authorities) {
                    DnssecStatus::Insecure
                } else {
                    DnssecStatus::Secure
                }
            }
            _ => DnssecStatus::Bogus,
        },
        Some(status) => status,
        None => DnssecStatus::Insecure,
    };
    Ok(match dnssec {
        DnssecStatus::Bogus => Finding::Unproven {
            answers: Vec::new(),
            denial: Some((code, authorities)),
            bogus: true,
        },
        _ => Finding::Denial {
            code,
            authorities,
            dnssec,
        },
    })
}

/// Picks the records that belong to a denial. The SOA record comes first.
fn nothing(code: ResponseCode, soa: Option<Record>, authorities: &[Record]) -> Nothing {
    let soa = soa.as_ref().or_else(|| {
        authorities
            .iter()
            .find(|record| record.record_type() == RecordType::SOA)
    });
    let authorities = soa.into_iter().chain(authorities.iter().filter(|record| {
        is_denial(record)
            || covers(record, |kind| {
                kind == RecordType::SOA || is_denial_type(kind)
            })
    }));
    (code, lowercase(authorities))
}

/// The status of the least trustworthy record, or `None` if there is none.
///
/// Signatures are skipped: Hickory marks only the one that it used.
/// `Indeterminate` means that nobody judged the record, so it counts as bogus.
fn weakest<'a>(records: impl IntoIterator<Item = &'a Record>) -> Option<DnssecStatus> {
    let mut status = None;
    for record in records {
        match record.proof {
            _ if record.record_type() == RecordType::RRSIG => {}
            Proof::Secure => _ = status.get_or_insert(DnssecStatus::Secure),
            Proof::Insecure => status = Some(DnssecStatus::Insecure),
            Proof::Bogus | Proof::Indeterminate => return Some(DnssecStatus::Bogus),
        }
    }
    status
}

/// The records of type `kind` at `name`, and the signatures over them.
fn rrset_with_signatures<'a>(
    records: &'a [Record],
    name: &'a Name,
    kind: RecordType,
) -> impl Iterator<Item = &'a Record> {
    records.iter().filter(move |record| {
        record.name == *name
            && (record.record_type() == kind || covers(record, |covered| covered == kind))
    })
}

/// The records that a client would read as the answer to `name` and `kind`,
/// following aliases without regard to validity, and whether they get there.
///
/// Only for clients that disabled checking.
pub(super) fn unchecked_chain(
    records: &[Record],
    name: &Name,
    kind: RecordType,
) -> (Vec<Record>, bool) {
    let mut name = name.clone();
    let mut chain = Vec::new();
    // Each step uses up a CNAME, so this ends even if the chain loops.
    for _ in 0..=records.len() {
        let has = |kind| {
            records
                .iter()
                .any(|record| record.name == name && record.record_type() == kind)
        };
        if has(kind) {
            chain.extend(lowercase(rrset_with_signatures(records, &name, kind)));
            return (chain, true);
        }
        let step = lowercase(rrset_with_signatures(records, &name, RecordType::CNAME));
        let Some(target) = alias_target(&step) else {
            break;
        };
        name = target;
        chain.extend(step);
    }
    (chain, false)
}

/// Where a CNAME record set points. `None` unless it holds exactly one CNAME.
pub(super) fn alias_target(records: &[Record]) -> Option<Name> {
    let mut targets = records.iter().filter_map(|record| match &record.data {
        RData::CNAME(target) => Some(&target.0),
        _ => None,
    });
    let target = targets.next()?;
    targets.next().is_none().then(|| target.to_lowercase())
}

/// Copies records with lowercase owner names, whatever case a server prefers.
fn lowercase<'a>(records: impl IntoIterator<Item = &'a Record>) -> Vec<Record> {
    records
        .into_iter()
        .map(|record| {
            let mut record = record.clone();
            record.name = record.name.to_lowercase();
            record
        })
        .collect()
}

fn is_denial(record: &Record) -> bool {
    is_denial_type(record.record_type())
}

fn is_denial_type(kind: RecordType) -> bool {
    matches!(kind, RecordType::NSEC | RecordType::NSEC3)
}

/// Whether `record` is a signature over a type that `kind` accepts.
fn covers(record: &Record, kind: impl Fn(RecordType) -> bool) -> bool {
    signature(record).is_some_and(|signature| kind(signature.type_covered))
}

/// The limit of ours that got in the way, if one did.
fn limit_reached(usage: &Usage) -> Option<ResolveError> {
    let limit = usage.exceeded()?;
    Some(ResolveError::LimitExceeded(limit.into()))
}

/// Explains a failure. The messages name no zones or hosts: they end up in logs.
fn failure(error: &RecursorError, usage: &Usage) -> ResolveError {
    if let Some(limit) = limit_reached(usage) {
        return limit;
    }
    match error {
        RecursorError::Timeout | RecursorError::Net(NetError::Timeout) => ResolveError::Timeout,
        RecursorError::RecursionLimitExceeded { .. } => {
            ResolveError::LimitExceeded("recursion depth".into())
        }
        RecursorError::QueryBudgetExceeded => {
            ResolveError::LimitExceeded("upstream queries".into())
        }
        RecursorError::MaxRecordLimitExceeded { .. } => {
            ResolveError::LimitExceeded("CNAME chain".into())
        }
        RecursorError::Net(NetError::Truncated) => from_text("truncated", usage),
        RecursorError::ForwardNS(_) => ResolveError::Unreachable("unexpected referral".into()),
        RecursorError::Net(NetError::Dns(DnsError::DnssecBogus)) => ResolveError::Bogus,
        RecursorError::Net(NetError::Dns(DnsError::ResponseCode(code))) => {
            ResolveError::Upstream(*code)
        }
        RecursorError::Message(text) | RecursorError::Net(NetError::Message(text)) => {
            from_text(text, usage)
        }
        RecursorError::Msg(text) | RecursorError::Net(NetError::Msg(text)) => {
            from_text(text, usage)
        }
        RecursorError::Net(error) if error.is_transport_error() => from_usage(usage)
            .unwrap_or_else(|| ResolveError::Unreachable("connection failed".into())),
        _ => ResolveError::Internal("unexpected recursor error".into()),
    }
}

/// Explains an error that is only text.
///
/// While validating, Hickory turns every error except "no records" into a string
/// (`impl From<RecursorError> for NetError`). This is the one place that matches
/// on that text. If an upgrade changes the wording, the failure stays a failure
/// and only its description gets vaguer.
fn from_text(text: &str, usage: &Usage) -> ResolveError {
    const LIMITS: [(&str, &str); 6] = [
        ("maximum recursion limit", "recursion depth"),
        ("query budget exceeded", "upstream queries"),
        ("maximum record limit", "CNAME chain"),
        ("CNAME loop", "CNAME loop"),
        ("already on the resolution stack", "resolution loop"),
        ("max validation depth", "validation depth"),
    ];
    for (phrase, limit) in LIMITS {
        if text.contains(phrase) {
            return ResolveError::LimitExceeded(limit.into());
        }
    }
    if text.contains("truncated") {
        return ResolveError::Unreachable("truncated over UDP, and no TCP".into());
    }
    // Hickory gives up on a whole message for one record of another class.
    if text.contains("foreign class record") {
        return ResolveError::Upstream(ResponseCode::FormErr);
    }
    if let Some(cause) = from_usage(usage) {
        return cause;
    }
    const UNREACHABLE: [&str; 5] = [
        "no nameserver found",
        "no glue found",
        "no connections available",
        "connection closed",
        "io error",
    ];
    if UNREACHABLE.iter().any(|phrase| text.contains(phrase)) {
        return ResolveError::Unreachable("no usable name server for the zone".into());
    }
    ResolveError::Internal("unexpected recursor error".into())
}

/// The likely cause, judging by how the servers we asked behaved.
fn from_usage(usage: &Usage) -> Option<ResolveError> {
    if usage.timed_out() {
        return Some(ResolveError::Timeout);
    }
    usage.failure_code().map(ResolveError::Upstream)
}

/// Records as Hickory hands them over: with proofs, but never really signed.
#[cfg(test)]
pub(super) mod test_records {
    use hickory_proto::dnssec::{
        Algorithm, Proof,
        rdata::{DNSSECRData, NSEC, RRSIG, sig::SigInput},
    };
    use hickory_proto::rr::{RData, Record, RecordType, SerialNumber};

    use crate::resolve::fake::{TTL, name};

    pub(crate) fn proven(mut record: Record, proof: Proof) -> Record {
        record.proof = proof;
        record
    }

    pub(crate) fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record {
        let nsec = NSEC::new(name(next), types.iter().copied());
        let data = RData::DNSSEC(DNSSECRData::NSEC(nsec));
        proven(Record::from_rdata(name(owner), TTL, data), Proof::Secure)
    }

    pub(crate) fn secure_signature(
        owner: &str,
        kind: RecordType,
        labels: u8,
        signer: &str,
    ) -> Record {
        let input = SigInput {
            type_covered: kind,
            algorithm: Algorithm::ED25519,
            num_labels: labels,
            original_ttl: TTL,
            sig_expiration: SerialNumber::new(0),
            sig_inception: SerialNumber::new(0),
            key_tag: 1,
            signer_name: name(signer),
        };
        let data = RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0])));
        proven(Record::from_rdata(name(owner), TTL, data), Proof::Secure)
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::{op::Query, rr::rdata};
    use hickory_resolver::net::NoRecords;

    use super::{
        test_records::{nsec, proven, secure_signature},
        *,
    };
    use crate::resolve::fake::{TTL, a, cname, name};

    use RecordType::{A, CNAME};

    fn judge(
        asked: &str,
        kind: RecordType,
        result: Result<Message, RecursorError>,
    ) -> Result<Finding, ResolveError> {
        examine(&name(asked), kind, result, &Usage::default())
    }

    fn message(answers: Vec<Record>, authorities: Vec<Record>) -> Message {
        let mut message = Message::query();
        message.answers = answers;
        message.authorities = authorities;
        message
    }

    /// `Bogus`, `Unproven`, or what was found and its status.
    fn summary(finding: Result<Finding, ResolveError>) -> String {
        match finding {
            Ok(Finding::Answer { dnssec, .. }) => format!("answer {dnssec:?}"),
            Ok(Finding::Denial { code, dnssec, .. }) => format!("{code:?} {dnssec:?}"),
            Ok(Finding::Unproven { bogus: true, .. }) => "bogus".into(),
            Ok(Finding::Unproven { bogus: false, .. }) => "unproven".into(),
            Err(error) => format!("{error:?}"),
        }
    }

    fn soa(zone: &str, proof: Proof) -> Record {
        let soa = rdata::SOA::new(name("ns."), name("admin."), 1, 2, 3, 4, 5);
        proven(Record::from_rdata(name(zone), TTL, RData::SOA(soa)), proof)
    }

    #[test]
    fn an_answer_counts_only_with_the_type_at_the_name() {
        use Proof::{Bogus, Indeterminate, Insecure, Secure};
        let signed = |record: Record| {
            let kind = record.record_type();
            let labels = u8::try_from(record.name.iter().count()).unwrap();
            let signature = secure_signature(&record.name.to_string(), kind, labels, "z.");
            vec![proven(record, Secure), signature]
        };
        let with = |proof| vec![proven(a("x.z.", 1), proof)];
        for (answers, expected) in [
            (signed(a("x.z.", 1)), "answer Secure"),
            (signed(a("X.z.", 1)), "answer Secure"),
            (with(Insecure), "answer Insecure"),
            (with(Bogus), "bogus"),
            (with(Indeterminate), "bogus"),
            // Secure, but nothing shows which signature made it so.
            (with(Secure), "bogus"),
            // One bad record spoils the set; order does not matter.
            ([with(Bogus), signed(a("x.z.", 2))].concat(), "bogus"),
            ([signed(a("x.z.", 2)), with(Bogus)].concat(), "bogus"),
            (
                [signed(a("x.z.", 2)), with(Insecure)].concat(),
                "answer Insecure",
            ),
            // Records elsewhere neither help nor hurt.
            (
                [signed(a("x.z.", 1)), vec![proven(a("y.z.", 1), Bogus)]].concat(),
                "answer Secure",
            ),
            ([with(Bogus), signed(a("y.z.", 1))].concat(), "bogus"),
            // Never NODATA: not an alias, not someone else's record.
            (signed(cname("x.z.", "y.z.")), "unproven"),
            (signed(a("y.z.", 1)), "unproven"),
            (vec![proven(cname("x.z.", "y.z."), Bogus)], "bogus"),
        ] {
            let result = judge("x.z.", A, Ok(message(answers.clone(), vec![])));
            assert_eq!(summary(result), expected, "{answers:?}");
        }
        let alias = signed(cname("x.z.", "y.z."));
        assert_eq!(
            summary(judge("x.z.", CNAME, Ok(message(alias, vec![])))),
            "answer Secure"
        );
    }

    #[test]
    fn an_empty_answer_is_insecure_and_authorities_alone_are_nothing() {
        assert_eq!(
            summary(judge("x.z.", A, Ok(message(vec![], vec![])))),
            "NoError Insecure"
        );
        let authorities = vec![soa("z.", Proof::Secure)];
        assert_eq!(
            summary(judge("x.z.", A, Ok(message(vec![], authorities)))),
            "unproven"
        );
        let mut failed = message(vec![], vec![]);
        failed.metadata.response_code = ResponseCode::NXDomain;
        assert_eq!(summary(judge("x.z.", A, Ok(failed))), "Upstream(NXDomain)");
    }

    #[test]
    fn a_wildcard_needs_its_denial() {
        let wildcard = vec![
            proven(a("x.w.z.", 1), Proof::Secure),
            secure_signature("x.w.z.", A, 2, "z."),
        ];
        let denial = vec![
            nsec("w.z.", "z.", &[A]),
            secure_signature("w.z.", RecordType::NSEC, 2, "z."),
        ];
        let ok = |authorities| judge("x.w.z.", A, Ok(message(wildcard.clone(), authorities)));
        assert_eq!(summary(ok(vec![])), "bogus");
        let Ok(Finding::Answer {
            wildcard_proof,
            dnssec,
            ..
        }) = ok(denial.clone())
        else {
            panic!("not an answer");
        };
        assert_eq!(
            (dnssec, wildcard_proof),
            (DnssecStatus::Secure, denial.clone())
        );

        // Hickory rejects this correct proof; it may be overruled for that alone.
        let rejected = |answers, authorities, proof| {
            super::rejected(&name("x.w.z."), A, message(answers, authorities), proof)
        };
        let bogus = Proof::Bogus;
        assert_eq!(
            summary(rejected(wildcard.clone(), denial.clone(), bogus)),
            "answer Secure"
        );
        assert_eq!(summary(rejected(wildcard.clone(), vec![], bogus)), "bogus");
        let exact = vec![wildcard[0].clone(), secure_signature("x.w.z.", A, 3, "z.")];
        assert_eq!(summary(rejected(exact, denial.clone(), bogus)), "bogus");
        let unsigned = vec![proven(a("x.w.z.", 1), Proof::Insecure)];
        assert_eq!(summary(rejected(unsigned.clone(), denial, bogus)), "bogus");
        assert_eq!(summary(rejected(vec![], vec![], bogus)), "bogus");
        assert_eq!(
            summary(rejected(vec![], vec![], Proof::Indeterminate)),
            "bogus"
        );
        // Too many NSEC3 iterations: insecure, whatever the records say.
        let insecure = Proof::Insecure;
        assert_eq!(
            summary(rejected(wildcard.clone(), vec![], insecure)),
            "bogus"
        );
        assert_eq!(
            summary(rejected(unsigned, vec![], insecure)),
            "answer Insecure"
        );
        assert_eq!(
            summary(rejected(vec![], vec![], insecure)),
            "NoError Insecure"
        );
    }

    #[test]
    fn a_denial_claims_no_more_than_its_records_prove() {
        use Proof::{Bogus, Insecure, Secure};
        let gap = |proof| proven(nsec("a.z.", "z.", &[A]), proof);
        let signature = |signer| secure_signature("a.z.", RecordType::NSEC, 2, signer);
        for (soa, rest, expected) in [
            (
                soa("z.", Secure),
                vec![gap(Secure), signature("z.")],
                "Secure",
            ),
            (soa("z.", Secure), vec![], "Insecure"),
            (soa("z.", Insecure), vec![], "Insecure"),
            (
                soa("z.", Insecure),
                vec![gap(Secure), signature("z.")],
                "Insecure",
            ),
            (
                soa("z.", Secure),
                vec![gap(Bogus), signature("z.")],
                "bogus",
            ),
            (
                soa("z.", Bogus),
                vec![gap(Secure), signature("z.")],
                "bogus",
            ),
            (soa("z.", Secure), vec![gap(Secure)], "bogus"),
            (
                soa("z.", Secure),
                vec![gap(Secure), signature("y.")],
                "bogus",
            ),
            // Padding is dropped before judging.
            (
                soa("z.", Secure),
                vec![gap(Secure), signature("z."), a("p.z.", 1)],
                "Secure",
            ),
        ] {
            for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
                let mut none = NoRecords::new(Query::query(name("x.z."), A), code);
                let RData::SOA(data) = &soa.data else {
                    panic!()
                };
                let mut ref_soa = Record::from_rdata(soa.name.clone(), TTL, data.clone());
                ref_soa.proof = soa.proof;
                none.soa = Some(Box::new(ref_soa));
                none.authorities = Some(rest.clone().into());
                let result = judge(
                    "x.z.",
                    A,
                    Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(
                        none,
                    )))),
                );
                let expected = match expected {
                    "bogus" => "bogus".to_owned(),
                    status => format!("{code:?} {status}"),
                };
                assert_eq!(summary(result), expected, "{rest:?}");
            }
        }
        let refused = NoRecords::new(Query::query(name("x.z."), A), ResponseCode::Refused);
        let refused = RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(refused)));
        assert_eq!(summary(judge("x.z.", A, Err(refused))), "Upstream(Refused)");
    }

    #[test]
    fn errors_stay_errors_and_keep_their_cause() {
        let text = |text: &str| RecursorError::Net(NetError::Msg(text.into()));
        for (error, expected) in [
            (RecursorError::Timeout, "Timeout"),
            (RecursorError::Net(NetError::Timeout), "Timeout"),
            (
                RecursorError::Net(NetError::Dns(DnsError::DnssecBogus)),
                "Bogus",
            ),
            (
                RecursorError::Net(NetError::Dns(DnsError::ResponseCode(
                    ResponseCode::ServFail,
                ))),
                "Upstream(ServFail)",
            ),
            (
                text("maximum recursion limit exceeded: 25 queries"),
                "LimitExceeded(\"recursion depth\")",
            ),
            (
                text("no nameserver found for x."),
                "Unreachable(\"no usable name server for the zone\")",
            ),
            (
                text("something new"),
                "Internal(\"unexpected recursor error\")",
            ),
        ] {
            assert_eq!(summary(judge("x.z.", A, Err(error))), expected);
        }
    }

    #[test]
    fn unchecked_chains_follow_aliases_and_end() {
        let records = [cname("a.", "b."), a("b.", 1), cname("l.", "l."), a("z.", 2)];
        let (chain, is_complete) = unchecked_chain(&records, &name("a."), A);
        assert!(is_complete);
        assert_eq!(chain, records[..2]);
        assert!(!unchecked_chain(&records, &name("l."), A).1);
        assert_eq!(
            unchecked_chain(&records, &name("other."), A),
            (vec![], false)
        );
        assert_eq!(alias_target(&[cname("a.", "b."), cname("a.", "c.")]), None);
        assert_eq!(alias_target(&[cname("a.", "B.")]), Some(name("b.")));
    }
}
