//! The vocabulary shared by every other module: what was asked and what we say.
//!
//! These types use `hickory-proto` records, names and codes directly. Only the
//! recursor is experimental upstream; the wire types are not what we need to be
//! able to replace, and wrapping them would cost a conversion per record.

use hickory_proto::{
    op::ResponseCode,
    rr::{DNSClass, LowerName, Record, RecordType},
};

/// One question. Also the cache key: names compare without regard to case.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Question {
    /// The name asked for, lowercased and fully qualified.
    pub name: LowerName,
    /// The record type asked for. Any 16-bit value can arrive from the network.
    pub record_type: RecordType,
    /// The class asked for. Normally [`DNSClass::IN`], but any can arrive.
    pub class: DNSClass,
}

/// The header and EDNS bits of a request that can change its answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueryFlags {
    /// EDNS DO: the client wants DNSSEC records in the response.
    pub dnssec_ok: bool,
    /// CD: the client does its own validation and wants bogus data too.
    pub checking_disabled: bool,
    /// AD in a query: the client understands the AD bit in a response
    /// (RFC 6840 section 5.7), even without DO.
    pub authentic_data: bool,
    /// RD: the client asks for recursion.
    pub recursion_desired: bool,
}

/// What DNSSEC validation concluded about a whole [`Reply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnssecStatus {
    /// Every record, or the proof that none exist, validated to a trust anchor.
    Secure,
    /// The zone is provably unsigned.
    Insecure,
    /// Validation failed. [`Pipeline`](crate::pipeline::Pipeline) turns this
    /// into SERVFAIL unless the client set CD.
    Bogus,
    /// Nobody checked: local and blocked answers, or validation is off.
    Unchecked,
}

/// An answer, from whichever stage produced it.
///
/// Negative answers are replies too: NXDOMAIN and NODATA carry the zone's SOA in
/// [`authorities`](Self::authorities). A reply always holds its DNSSEC records
/// (RRSIG, NSEC, NSEC3) when they are known, whether or not the client set DO.
/// That lets one cache entry serve every client; [`server`](crate::server)
/// removes them on the way out.
#[derive(Clone, Debug)]
pub struct Reply {
    /// The response code.
    pub response_code: ResponseCode,
    /// The answer section. A CNAME chain is in order, starting at the question.
    pub answers: Vec<Record>,
    /// The authority section, including the SOA of a negative answer.
    pub authorities: Vec<Record>,
    /// Whether this server is authoritative for the answer (the AA bit).
    pub authoritative: bool,
    /// What validation concluded.
    pub dnssec: DnssecStatus,
}

impl Reply {
    /// A reply with no records.
    pub fn empty(response_code: ResponseCode) -> Self {
        Self {
            response_code,
            answers: Vec::new(),
            authorities: Vec::new(),
            authoritative: false,
            dnssec: DnssecStatus::Unchecked,
        }
    }
}
