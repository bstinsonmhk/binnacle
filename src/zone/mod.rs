//! Authoritative answers from the local zones of a [`Seed`].
//!
//! [`Zones`] is built once from a seed and never changes. Finding out that a name is
//! in no zone takes a few hash lookups, because every query passes here.
//!
//! The rules, which `docs/seed.md` explains to users:
//!
//! - The zone with the longest name that fits decides alone.
//! - The types that a name has in the file are local. The others are looked up
//!   publicly, or do not exist if the zone has whole names.
//! - A name that is not in the file is looked up publicly, or does not exist if the
//!   zone is in lockdown.
//! - Names that public DNS knows nothing about, such as those in `home.arpa`, are never
//!   looked up. Their zones exist without a seed file and are always in lockdown.
//! - DS and DNSKEY are part of the chain of trust and are passed on, except in a zone
//!   in lockdown. DS for the zone's own name always is: the parent holds it.
//! - Nothing is signed, and no answer claims to be validated.

mod reserved;
pub mod reverse;

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use hickory_proto::{
    op::ResponseCode,
    rr::{
        DNSClass, LowerName, Name, RData, Record, RecordType,
        rdata::{CNAME, PTR, SOA, SRV, TXT},
    },
};

pub use self::reserved::is_reserved;
use crate::{
    block::WireName,
    dns::{DnssecStatus, Question, Reply},
    seed::{self, Data, Seed},
};

/// How many local aliases in a row are followed. The resolver has the same limit for
/// public ones.
pub const MAX_ALIASES: usize = 12;

/// The longest piece of text in a TXT record.
const MAX_TXT_PIECE: usize = 255;

/// The times in SOA records that only matter to secondary servers.
const SOA_REFRESH: i32 = 3600;
const SOA_RETRY: i32 = 600;
const SOA_EXPIRE: i32 = 86_400;

/// A name on the wire, in lower case.
type Key = Box<[u8]>;

/// All local zones, those for reverse lookups included.
#[derive(Debug, Default)]
pub struct Zones {
    zones: HashMap<Key, Zone>,
}

/// What the local zones make of a question.
#[derive(Clone, Debug)]
pub enum Answer {
    /// They have nothing to do with it.
    Pass,
    /// This is the answer.
    Reply(Reply),
    /// They have a part of it.
    Partly(Box<Part>),
}

/// The local part of an answer whose rest comes from public DNS.
#[derive(Clone, Debug)]
pub struct Part {
    /// Aliases, starting at the question. Can be empty.
    aliases: Vec<Record>,
    /// What to look up: where the aliases lead, or else the name asked for.
    target: LowerName,
    /// The SOA record of the zone, if `target` exists in it with other types.
    exists: Option<Record>,
}

impl Part {
    /// The name to look up publicly instead of the one asked for, if it is another.
    pub fn alias_target(&self) -> Option<&LowerName> {
        (!self.aliases.is_empty()).then_some(&self.target)
    }

    /// The aliases alone, for a client that does not want us to look anything up.
    /// `None` if there are none.
    pub fn without_public(self) -> Option<Reply> {
        (!self.aliases.is_empty()).then(|| Reply {
            answers: self.aliases,
            authoritative: true,
            ..Reply::empty(ResponseCode::NoError)
        })
    }

    /// Joins the two parts.
    pub fn complete(self, public: Reply) -> Reply {
        if !matches!(
            public.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ) {
            return public;
        }
        // Public DNS says that the name does not exist, but it does, here. A program
        // that asks for A and AAAA would get two answers that contradict each other.
        if let Some(soa) = self.exists
            && public.response_code == ResponseCode::NXDomain
            && public.answers.is_empty()
            && public.dnssec != DnssecStatus::Bogus
        {
            return Reply {
                answers: self.aliases,
                authorities: vec![soa],
                authoritative: true,
                extended_error: public.extended_error,
                ..Reply::empty(ResponseCode::NoError)
            };
        }
        if self.aliases.is_empty() {
            return public;
        }
        let mut answers = self.aliases;
        answers.extend(public.answers);
        Reply {
            answers,
            // It describes the first name in the answer (RFC 1035 section 4.1.1).
            authoritative: true,
            // Nobody signed the aliases. Data that failed validation has to stay
            // recognisable, though: only a client that validates may see it.
            dnssec: match public.dnssec {
                DnssecStatus::Bogus => DnssecStatus::Bogus,
                _ => DnssecStatus::Unchecked,
            },
            ..public
        }
    }
}

#[derive(Debug)]
struct Zone {
    /// Sent with negative answers.
    soa: Record,
    lockdown: bool,
    whole_names: bool,
    /// Every name that exists: those with records, and those above them, which have
    /// none.
    names: HashMap<Key, Vec<Record>>,
}

/// What there is for one name, before aliases are followed.
enum Found<'a> {
    /// Nothing is known about the name.
    Pass,
    /// The name exists, but whether it has this type is for public DNS to say.
    OtherTypes(&'a Record),
    /// One record or more.
    Records(Vec<Record>),
    Alias(Box<Record>, &'a Name),
    /// The name exists, but not with this type.
    NoData(&'a Record),
    NoName(&'a Record),
}

impl Zones {
    /// Builds the zones of a seed.
    pub fn new(seed: &Seed) -> Self {
        Self::build(seed.zones(), seed.reverse(), seed.serial())
    }

    /// The zones that exist without a seed: only names that are never looked up.
    pub fn without_seed() -> Self {
        Self::build(&[], &[], 0)
    }

    pub(crate) fn build(zones: &[seed::Zone], reverse: &[seed::Reverse], serial: u32) -> Self {
        let mut all = Self::reserved(serial);
        // Each replaces a reserved one of the same name.
        for zone in zones {
            all.zones.insert(
                key(&zone.name),
                Zone::new(
                    &zone.name,
                    zone.lockdown || is_reserved(&zone.name),
                    zone.whole_names,
                    zone.ttl,
                    serial,
                ),
            );
        }
        let networks = reverse::networks(reverse.iter().map(|reverse| reverse.network));
        for name in networks.iter().copied().flat_map(reverse::zones_of) {
            // A zone in the file has its own settings.
            all.zones
                .entry(key(&name))
                .or_insert_with(|| Zone::new(&name, true, true, seed::DEFAULT_TTL, serial));
        }

        all.connect();

        // Addresses, and the names and TTLs that lead to them.
        let mut generated: HashMap<IpAddr, Vec<(&Name, u32)>> = HashMap::new();
        for zone in zones {
            for entry in &zone.entries {
                let ttl = entry.ttl.unwrap_or(zone.ttl);
                for data in records(&entry.data) {
                    let address = match &data {
                        RData::A(address) => Some(IpAddr::V4(address.0)),
                        RData::AAAA(address) => Some(IpAddr::V6(address.0)),
                        _ => None,
                    };
                    all.insert(&entry.name, ttl, data);
                    if let Some(address) = address
                        && entry.ptr
                        && !entry.name.is_wildcard()
                        && networks.iter().any(|network| network.contains(&address))
                    {
                        let names = generated.entry(address).or_default();
                        names.push((&entry.name, ttl));
                    }
                }
            }
        }
        for (address, mut names) in generated {
            let name = reverse::address_name(address);
            // The file wins.
            if all.count_records(&name) > 0 {
                continue;
            }
            // All records of one name and type have the same TTL (RFC 2181).
            let ttl = names.iter().map(|(_, ttl)| *ttl).min().unwrap_or_default();
            names.sort();
            for (target, _) in names {
                all.insert(&name, ttl, RData::PTR(PTR(target.clone())));
            }
        }
        all
    }

    fn reserved(serial: u32) -> Self {
        let mut all = Self::default();
        for name in reserved::zones() {
            let zone = Zone::new(&name, true, true, seed::DEFAULT_TTL, serial);
            all.zones.insert(key(&name), zone);
        }
        let (v4, v6) = (Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST);
        let names = [reserved::LOCALHOST, "*.localhost."].map(Name::from_ascii);
        let [Ok(localhost), Ok(below)] = names else {
            return all;
        };
        for name in [&localhost, &below] {
            all.insert(name, seed::DEFAULT_TTL, RData::A(v4.into()));
            all.insert(name, seed::DEFAULT_TTL, RData::AAAA(v6.into()));
        }
        for address in [v4.into(), v6.into()] {
            let name = reverse::address_name(address);
            let data = RData::PTR(PTR(localhost.clone()));
            all.insert(&name, seed::DEFAULT_TTL, data);
        }
        all
    }

    /// Adds the names between each zone and the one above it. They exist, because they
    /// have something below them.
    fn connect(&mut self) {
        let names: Vec<_> = self
            .zones
            .values()
            .map(|zone| zone.soa.name.clone())
            .collect();
        for name in names {
            let wire = WireName::from(&LowerName::new(&name));
            let Some(depth) = self.depth(&wire, 1) else {
                continue;
            };
            if let Some(above) = self.zones.get_mut(wire.parent(depth)) {
                for skip in 1..depth {
                    above.names.entry(wire.parent(skip).into()).or_default();
                }
            }
        }
    }

    /// Adds a record to the zone it belongs to, and the names between the two.
    fn insert(&mut self, name: &Name, ttl: u32, data: RData) {
        let wire = WireName::from(&LowerName::new(name));
        let Some(depth) = self.depth(&wire, 0) else {
            return;
        };
        let Some(zone) = self.zones.get_mut(wire.parent(depth)) else {
            return;
        };
        for skip in 1..depth {
            zone.names.entry(wire.parent(skip).into()).or_default();
        }
        let records = zone.names.entry(wire.as_bytes().into()).or_default();
        records.push(Record::from_rdata(name.clone(), ttl, data));
    }

    fn count_records(&self, name: &Name) -> usize {
        let wire = WireName::from(&LowerName::new(name));
        self.depth(&wire, 0)
            .and_then(|depth| self.zones.get(wire.parent(depth)))
            .and_then(|zone| zone.names.get(wire.as_bytes()))
            .map_or(0, |records| records.len())
    }

    /// How many records there are for a reverse lookup of this address.
    pub(crate) fn names_of(&self, address: IpAddr) -> usize {
        self.count_records(&reverse::address_name(address))
    }

    /// How many labels to leave out, at least `from`, to get from a name to its zone.
    fn depth(&self, name: &WireName, from: usize) -> Option<usize> {
        if self.zones.is_empty() {
            return None;
        }
        (from..name.labels()).find(|skip| self.zones.contains_key(name.parent(*skip)))
    }

    /// Answers a question as far as the zones can.
    pub fn answer(&self, question: &Question) -> Answer {
        let mut target = question.name.clone();
        let mut chain = Vec::new();
        loop {
            let (code, soa) = match self.find(&target, question.record_type) {
                Found::Pass if chain.is_empty() => return Answer::Pass,
                Found::Pass => {
                    return Answer::Partly(Box::new(Part {
                        aliases: chain,
                        target,
                        exists: None,
                    }));
                }
                Found::OtherTypes(soa) => {
                    return Answer::Partly(Box::new(Part {
                        aliases: chain,
                        target,
                        exists: Some(soa.clone()),
                    }));
                }
                Found::Alias(record, next) => {
                    target = LowerName::new(next);
                    chain.push(*record);
                    // The check of the seed file sees to it that this cannot happen.
                    if chain.len() > MAX_ALIASES {
                        return Answer::Reply(Reply::empty(ResponseCode::ServFail));
                    }
                    continue;
                }
                Found::Records(records) => {
                    chain.extend(records);
                    (ResponseCode::NoError, None)
                }
                Found::NoData(soa) => (ResponseCode::NoError, Some(soa)),
                Found::NoName(soa) => (ResponseCode::NXDomain, Some(soa)),
            };
            return Answer::Reply(Reply {
                answers: chain,
                authorities: soa.cloned().into_iter().collect(),
                authoritative: true,
                ..Reply::empty(code)
            });
        }
    }

    /// Whether following this alias comes to no end within [`MAX_ALIASES`].
    pub(crate) fn is_endless(&self, name: &Name) -> bool {
        let question = Question {
            name: LowerName::new(name),
            record_type: RecordType::A,
            class: DNSClass::IN,
        };
        matches!(
            self.answer(&question),
            Answer::Reply(Reply {
                response_code: ResponseCode::ServFail,
                ..
            })
        )
    }

    fn find(&self, name: &LowerName, record_type: RecordType) -> Found<'_> {
        let wire = WireName::from(name);
        // The zone above has the DS records of a zone.
        let is_zone = self.zones.contains_key(wire.as_bytes());
        let asks_parent = is_zone && record_type == RecordType::DS;
        let Some(depth) = self.depth(&wire, asks_parent.into()) else {
            return Found::Pass;
        };
        let Some(zone) = self.zones.get(wire.parent(depth)) else {
            return Found::Pass;
        };
        if !zone.lockdown && matches!(record_type, RecordType::DS | RecordType::DNSKEY) {
            return Found::Pass;
        }
        if asks_parent {
            return Found::NoData(&zone.soa);
        }

        let (records, by_wildcard) = match zone.names.get(wire.as_bytes()) {
            Some(records) => (records, false),
            None => match zone.wildcard(&wire) {
                Some(records) => (records, true),
                None if zone.lockdown => return Found::NoName(&zone.soa),
                None => return Found::Pass,
            },
        };
        let copy = |record: &Record| {
            let mut record = record.clone();
            if by_wildcard {
                record.name = Name::from(name);
            }
            record
        };
        if record_type != RecordType::CNAME
            && let [alias] = &records[..]
            && let RData::CNAME(CNAME(target)) = &alias.data
        {
            return Found::Alias(Box::new(copy(alias)), target);
        }
        let matching: Vec<_> = records
            .iter()
            .filter(|record| record.record_type() == record_type)
            .map(copy)
            .collect();
        if !matching.is_empty() {
            return Found::Records(matching);
        }
        // A name that only has others below it has no records of its own to protect.
        let is_ours = zone.lockdown || (zone.whole_names && !records.is_empty());
        match (is_ours, record_type) {
            (true, RecordType::SOA) if is_zone => Found::Records(vec![zone.soa.clone()]),
            (true, _) => Found::NoData(&zone.soa),
            (false, _) => Found::OtherTypes(&zone.soa),
        }
    }
}

impl Zone {
    fn new(name: &Name, lockdown: bool, whole_names: bool, ttl: u32, serial: u32) -> Self {
        Self {
            soa: soa(name, ttl, serial),
            lockdown,
            whole_names,
            names: HashMap::from([(key(name), Vec::new())]),
        }
    }

    /// The records of the wildcard for a name that does not exist (RFC 4592): the one
    /// directly below the closest name above it that does.
    fn wildcard(&self, name: &WireName) -> Option<&Vec<Record>> {
        let closest = (1..name.labels())
            .map(|skip| name.parent(skip))
            .find(|parent| self.names.contains_key(*parent))?;
        let wildcard = [&[1, b'*'], closest].concat();
        self.names.get(&wildcard[..])
    }
}

fn key(name: &Name) -> Key {
    WireName::from(&LowerName::new(name)).as_bytes().into()
}

/// The SOA record of a zone. The name server is the zone itself, because Binnacle has
/// no name of its own, and the mailbox is the usual one. Nobody uses either.
fn soa(zone: &Name, ttl: u32, serial: u32) -> Record {
    // Fails if the zone's name is almost as long as a name can be.
    let mailbox = zone
        .prepend_label("hostmaster")
        .unwrap_or_else(|_| zone.clone());
    let soa = SOA::new(
        zone.clone(),
        mailbox,
        serial,
        SOA_REFRESH,
        SOA_RETRY,
        SOA_EXPIRE,
        ttl,
    );
    Record::from_rdata(zone.clone(), ttl, RData::SOA(soa))
}

fn records(data: &Data) -> Vec<RData> {
    match data {
        Data::A(all) => all.iter().map(|it| RData::A((*it).into())).collect(),
        Data::Aaaa(all) => all.iter().map(|it| RData::AAAA((*it).into())).collect(),
        Data::Cname(target) => vec![RData::CNAME(CNAME(target.clone()))],
        Data::Ptr(all) => all.iter().map(|it| RData::PTR(PTR(it.clone()))).collect(),
        Data::Srv(all) => all
            .iter()
            .map(|srv| {
                let target = srv.target.clone();
                RData::SRV(SRV::new(srv.priority, srv.weight, srv.port, target))
            })
            .collect(),
        Data::Txt(all) => all
            .iter()
            // Cannot fail: the pieces are short enough, and so is the whole.
            .filter_map(|text| TXT::try_new(text.as_bytes().chunks(MAX_TXT_PIECE)).ok())
            .map(RData::TXT)
            .collect(),
    }
}

#[cfg(test)]
mod tests;
