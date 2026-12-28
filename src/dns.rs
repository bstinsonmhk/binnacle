//! The vocabulary shared by every other module: what was asked and what we say.
//!
//! These types use `hickory-proto` records, names and codes directly. Only the
//! recursor is experimental upstream; the wire types are not what we need to be
//! able to replace, and wrapping them would cost a conversion per record.

use std::net::{IpAddr, Ipv6Addr};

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

/// Who a share of something is charged to, when clients have to share.
///
/// An IPv6 device can use any address in its /64, so the whole network counts as
/// one client. An IPv4 address is one client, however it is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientKey(IpAddr);

impl From<IpAddr> for ClientKey {
    fn from(client: IpAddr) -> Self {
        Self(match client.to_canonical() {
            IpAddr::V6(address) => {
                Ipv6Addr::from_bits(address.to_bits() & (u128::MAX << 64)).into()
            }
            address => address,
        })
    }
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
    /// More about a failure than the response code can say. Sent to clients that
    /// use EDNS.
    pub extended_error: Option<ExtendedError>,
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
            extended_error: None,
        }
    }

    /// The same reply with an extended error attached.
    pub fn with_error(mut self, error: ExtendedError) -> Self {
        self.extended_error = Some(error);
        self
    }
}

/// An Extended DNS Error code (RFC 8914), limited to the ones we can mean.
///
/// `error as u16` is the code on the wire. Only the code is ever sent: the
/// optional text would have to come from somewhere, and text from another name
/// server must not be passed on as if it were ours.
///
/// [`StaleAnswer`](Self::StaleAnswer) and [`CachedError`](Self::CachedError) are
/// not sent yet. Serving stale answers is off; before it is turned on, stale
/// answers have to carry the first of them, or clients cannot tell that their
/// answer is old. A remembered failure is reported with its original cause, which
/// says more than the second.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ExtendedError {
    /// A failure no other code describes.
    Other = 0,
    /// The answer is older than its TTL allows.
    StaleAnswer = 3,
    /// DNSSEC validation failed, for a reason not covered below.
    DnssecBogus = 6,
    /// A signature needed for validation has expired.
    SignatureExpired = 7,
    /// A signature needed for validation is not valid yet.
    SignatureNotYetValid = 8,
    /// The parent's DS record matches no DNSKEY of the zone.
    DnskeyMissing = 9,
    /// A zone that must be signed sent no signatures.
    RrsigsMissing = 10,
    /// The proof that a name or type does not exist is missing.
    NsecMissing = 12,
    /// An earlier failure, remembered for a few seconds.
    CachedError = 13,
    /// The name is on a blocklist.
    Blocked = 15,
    /// This client may not use this server.
    Prohibited = 18,
    /// The client did not ask for recursion, and that is all we do.
    NotAuthoritative = 20,
    /// This server does not implement what was asked.
    NotSupported = 21,
    /// No name server for the zone answered.
    NoReachableAuthority = 22,
    /// A name server answered with something unusable.
    NetworkError = 23,
}
