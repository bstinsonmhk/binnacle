//! One authoritative zone: its data, its signatures, and what a correct server
//! answers from it.
//!
//! Written from RFC 1034, 4035 and 5155 instead of using `hickory-server`, whose
//! in-memory zones give wrong DNSSEC proofs in several cases. A wrong proof here
//! would look like a resolver bug. `hickory-proto` supplies the record types, the
//! wire format and Ed25519; which records to send is decided here.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{SystemTime, UNIX_EPOCH},
};

use hickory_proto::{
    dnssec::{
        DigestType, Nsec3HashAlgorithm, PublicKeyBuf, SigningKey, TBS,
        crypto::Ed25519SigningKey,
        rdata::{DNSKEY, DNSSECRData, DS, NSEC, NSEC3, NSEC3PARAM, RRSIG, SigInput},
    },
    op::ResponseCode,
    rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber},
    serialize::{binary::BinDecodable, txt::Parser},
};

/// TTL of everything a zone file does not give a TTL.
pub const TTL: u32 = 300;
const DAY: i64 = 86_400;

pub fn name(text: &str) -> Name {
    assert!(text.ends_with('.'), "{text:?} must be absolute");
    text.parse::<Name>().unwrap().to_lowercase()
}

/// How a zone proves that something does not exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Unsigned,
    Nsec,
    Nsec3 { iterations: u16, opt_out: bool },
}

impl Denial {
    pub const NSEC3: Self = Self::Nsec3 {
        iterations: 0,
        opt_out: false,
    };
}

/// A zone's single key, signing both its DNSKEY set and its data.
pub struct Key {
    private: Ed25519SigningKey,
    public: PublicKeyBuf,
    dnskey: DNSKEY,
}

impl Key {
    pub fn generate() -> Self {
        let der = Ed25519SigningKey::generate_pkcs8().unwrap();
        let private = Ed25519SigningKey::from_pkcs8(&der).unwrap();
        let public = private.to_public_key().unwrap();
        let dnskey = DNSKEY::from_key(&public);
        Self {
            private,
            public,
            dnskey,
        }
    }

    pub fn dnskey(&self) -> RData {
        RData::DNSSEC(DNSSECRData::DNSKEY(self.dnskey.clone()))
    }

    pub fn ds(&self, zone: &Name) -> RData {
        let ds = DS::from_key(&self.public, zone, DigestType::SHA256).unwrap();
        RData::DNSSEC(DNSSECRData::DS(ds))
    }

    /// Signs one RRset as `signer`, valid from `from` to `to` seconds from now.
    pub fn sign(&self, signer: &Name, records: &[Record], from: i64, to: i64) -> Record {
        let first = &records[0];
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        let time = |offset: i64| SerialNumber::new(u32::try_from(now + offset).unwrap());
        let input = SigInput {
            type_covered: first.record_type(),
            algorithm: self.private.algorithm(),
            num_labels: first.name.num_labels(),
            original_ttl: first.ttl,
            sig_expiration: time(to),
            sig_inception: time(from),
            key_tag: self.dnskey.calculate_key_tag().unwrap(),
            signer_name: signer.clone(),
        };
        let tbs = TBS::from_input(&first.name, DNSClass::IN, &input, records.iter()).unwrap();
        let signature = self.private.sign(&tbs).unwrap();
        Record::from_rdata(
            first.name.clone(),
            first.ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, signature))),
        )
    }
}

/// Records of one owner and type, with the signatures over them.
#[derive(Clone, Debug, Default)]
pub struct RrSet {
    pub records: Vec<Record>,
    pub sigs: Vec<Record>,
}

impl RrSet {
    /// The records, followed by the signatures if `dnssec`.
    pub fn all(&self, dnssec: bool) -> Vec<Record> {
        let sigs = if dnssec { self.sigs.as_slice() } else { &[] };
        self.records.iter().chain(sigs).cloned().collect()
    }
}

/// The parts of a response that depend on the zone.
#[derive(Clone, Debug)]
pub struct Sections {
    pub code: ResponseCode,
    pub authoritative: bool,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

#[derive(Clone, Debug)]
pub struct Zone {
    pub origin: Name,
    pub sets: BTreeMap<(Name, RecordType), RrSet>,
    nsec: BTreeMap<Name, RrSet>,
    /// By hash in base32hex, which sorts as the hash itself does.
    nsec3: BTreeMap<String, RrSet>,
    salt: Vec<u8>,
    iterations: u16,
}

impl Zone {
    fn new(origin: Name) -> Self {
        Self {
            origin,
            sets: BTreeMap::new(),
            nsec: BTreeMap::new(),
            nsec3: BTreeMap::new(),
            salt: Vec::new(),
            iterations: 0,
        }
    }

    /// An unsigned zone from master file text.
    pub fn parse(origin: &str, text: &str) -> Self {
        let mut zone = Self::new(name(origin));
        zone.add(text);
        zone
    }

    /// Adds records in master file format, relative to the origin.
    pub fn add(&mut self, text: &str) {
        let text = format!("$TTL {TTL}\n{text}\n");
        let (_, sets) = Parser::new(text.as_str(), None, Some(self.origin.clone()))
            .parse()
            .unwrap_or_else(|error| panic!("zone {}: {error}\n{text}", self.origin));
        for set in sets.values() {
            for record in set.records_without_rrsigs() {
                self.insert(record.clone());
            }
        }
    }

    /// A signed zone as `fixtures/regenerate.py` writes it. Every line is
    /// `owner TTL type-number RDATA-in-hex ; the same as text`.
    pub fn presigned(origin: &str, lines: &str) -> Self {
        let mut zone = Self::new(name(origin));
        for line in lines.lines().filter(|line| !line.starts_with(';')) {
            let mut words = line.split_whitespace();
            let mut word = || words.next().unwrap();
            let owner = name(word());
            let ttl: u32 = word().parse().unwrap();
            let kind: u16 = word().parse().unwrap();
            let hex = word();
            let data: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
                .collect();
            zone.insert(record_from_wire(&owner, kind, ttl, &data));
        }
        zone
    }

    pub fn insert(&mut self, record: Record) {
        let mut record = record;
        record.name = record.name.to_lowercase();
        let owner = record.name.clone();
        let hash = || owner.to_ascii().split('.').next().unwrap().to_owned();
        let kind = record.record_type();
        let covered = match &record.data {
            RData::DNSSEC(DNSSECRData::RRSIG(sig)) => Some(sig.input().type_covered),
            RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) => {
                self.salt = nsec3.salt().to_vec();
                self.iterations = nsec3.iterations();
                None
            }
            _ => None,
        };
        let set = match covered.unwrap_or(kind) {
            RecordType::NSEC => self.nsec.entry(owner).or_default(),
            RecordType::NSEC3 => self.nsec3.entry(hash()).or_default(),
            other => self.sets.entry((owner, other)).or_default(),
        };
        match covered {
            Some(_) => set.sigs.push(record),
            None => set.records.push(record),
        }
    }

    pub fn has(&self, owner: &Name, kind: RecordType) -> bool {
        self.sets.contains_key(&(owner.clone(), kind))
    }

    /// The RRset, to read or to break.
    pub fn set(&mut self, owner: &str, kind: RecordType) -> &mut RrSet {
        self.sets
            .get_mut(&(name(owner), kind))
            .unwrap_or_else(|| panic!("no {owner} {kind} in {}", self.origin))
    }

    // ------------------------------------------------------------- signing

    /// Adds DNSKEY, the NSEC or NSEC3 chain, and signatures.
    pub fn sign(&mut self, key: &Key, denial: Denial) {
        if denial == Denial::Unsigned {
            return;
        }
        self.insert(Record::from_rdata(self.origin.clone(), TTL, key.dnskey()));
        match denial {
            Denial::Unsigned => {}
            Denial::Nsec => self.build_nsec(),
            Denial::Nsec3 {
                iterations,
                opt_out,
            } => self.build_nsec3(iterations, opt_out),
        }
        let sign = |set: &mut RrSet, origin: &Name| {
            set.sigs = vec![key.sign(origin, &set.records, -DAY, 30 * DAY)];
        };
        let owned: Vec<_> = self.authoritative_sets().collect();
        for at in owned {
            sign(self.sets.get_mut(&at).unwrap(), &self.origin);
        }
        for set in self.nsec.values_mut().chain(self.nsec3.values_mut()) {
            sign(set, &self.origin);
        }
    }

    /// Everything this zone signs: not glue, and not the NS set at a cut.
    fn authoritative_sets(&self) -> impl Iterator<Item = (Name, RecordType)> + '_ {
        self.sets
            .keys()
            .filter(|(owner, kind)| match self.cut_above(owner) {
                None => true,
                Some(cut) => cut == *owner && *kind == RecordType::DS,
            })
            .cloned()
    }

    /// Owners in the denial chain, with their type bitmaps before RRSIG is added.
    fn chain_owners(&self) -> BTreeMap<Name, BTreeSet<RecordType>> {
        let mut owners: BTreeMap<Name, BTreeSet<RecordType>> = BTreeMap::new();
        for (owner, kind) in self.sets.keys() {
            let at_cut = match self.cut_above(owner) {
                Some(cut) if cut != *owner => continue,
                cut => cut.is_some(),
            };
            // Glue can share its owner with the cut; it is not in the bitmap.
            if !at_cut || matches!(*kind, RecordType::NS | RecordType::DS) {
                owners.entry(owner.clone()).or_default().insert(*kind);
            }
        }
        owners
    }

    fn build_nsec(&mut self) {
        let owners: Vec<_> = self.chain_owners().into_iter().collect();
        for (index, (owner, kinds)) in owners.iter().enumerate() {
            let next = owners[(index + 1) % owners.len()].0.clone();
            let kinds = kinds
                .iter()
                .copied()
                .chain([RecordType::RRSIG, RecordType::NSEC]);
            let nsec = RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next, kinds)));
            self.insert(Record::from_rdata(owner.clone(), TTL, nsec));
        }
    }

    fn build_nsec3(&mut self, iterations: u16, opt_out: bool) {
        self.iterations = iterations;
        let param = NSEC3PARAM::try_new(Nsec3HashAlgorithm::SHA1, false, iterations, vec![]);
        let param = RData::DNSSEC(DNSSECRData::NSEC3PARAM(param.unwrap()));
        self.insert(Record::from_rdata(self.origin.clone(), 0, param));

        let mut owners = self.chain_owners();
        if opt_out {
            owners.retain(|owner, kinds| {
                *owner == self.origin
                    || !kinds.contains(&RecordType::NS)
                    || kinds.contains(&RecordType::DS)
            });
        }
        // Empty non-terminals are in the chain too, with an empty bitmap.
        for owner in owners.keys().cloned().collect::<Vec<_>>() {
            let mut parent = owner;
            while parent != self.origin {
                owners.entry(parent.clone()).or_default();
                parent = parent.base_name();
            }
        }
        let mut hashed: Vec<_> = owners
            .into_iter()
            .map(|(owner, mut kinds)| {
                let insecure_cut = owner != self.origin
                    && kinds.contains(&RecordType::NS)
                    && !kinds.contains(&RecordType::DS);
                if !kinds.is_empty() && !insecure_cut {
                    kinds.insert(RecordType::RRSIG);
                }
                (self.hash(&owner), kinds)
            })
            .collect();
        hashed.sort();
        for (index, (hash, kinds)) in hashed.iter().enumerate() {
            let next = hashed[(index + 1) % hashed.len()].0.clone();
            let nsec3 = NSEC3::try_new(
                Nsec3HashAlgorithm::SHA1,
                opt_out,
                iterations,
                vec![],
                next,
                kinds.iter().copied(),
            )
            .unwrap();
            let owner = self.origin.prepend_label(base32hex(hash)).unwrap();
            let data = RData::DNSSEC(DNSSECRData::NSEC3(nsec3));
            self.insert(Record::from_rdata(owner, TTL, data));
        }
    }

    fn hash(&self, owner: &Name) -> Vec<u8> {
        Nsec3HashAlgorithm::SHA1
            .hash(&self.salt, owner, self.iterations)
            .unwrap()
            .as_ref()
            .to_vec()
    }

    // ------------------------------------------------------------- answering

    /// The highest delegation at or above `owner`, below the origin.
    fn cut_above(&self, owner: &Name) -> Option<Name> {
        let apex = usize::from(self.origin.num_labels());
        // `num_labels` leaves out a leading asterisk.
        let labels = owner.iter().count();
        (apex + 1..=labels)
            .map(|count| owner.trim_to(count))
            .find(|ancestor| self.has(ancestor, RecordType::NS))
    }

    /// Whether the name owns records or has descendants that do.
    fn exists(&self, owner: &Name) -> bool {
        // Descendants follow their ancestor in the order of names.
        let mut after = self.sets.range((owner.clone(), RecordType::ZERO)..);
        after
            .next()
            .is_some_and(|((found, _), _)| owner.zone_of(found))
    }

    fn closest_encloser(&self, owner: &Name) -> Name {
        let mut encloser = owner.base_name();
        while !self.exists(&encloser) {
            encloser = encloser.base_name();
        }
        encloser
    }

    /// What a correct authoritative server says, chasing CNAMEs inside the zone
    /// as BIND, NSD and Knot do.
    pub fn answer(&self, question: &Name, kind: RecordType, dnssec: bool) -> Sections {
        let mut reply = Sections {
            code: ResponseCode::NoError,
            authoritative: true,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        let mut owner = question.to_lowercase();
        let mut visited = Vec::new();
        loop {
            match self.cut_above(&owner) {
                Some(cut) if cut != owner || kind != RecordType::DS => {
                    self.refer(&cut, dnssec, &mut reply);
                    return reply;
                }
                _ => {}
            }
            let (source, wildcard) = if self.exists(&owner) {
                (owner.clone(), false)
            } else {
                let encloser = self.closest_encloser(&owner);
                let source = encloser.prepend_label("*").unwrap();
                if !self.exists(&source) {
                    reply.code = ResponseCode::NXDomain;
                    self.deny_name(&owner, dnssec, &mut reply);
                    return reply;
                }
                (source, true)
            };
            if kind == RecordType::RRSIG {
                // Signatures are kept with what they sign.
                let sets = self.sets.iter().filter(|((at, _), _)| *at == source);
                let sigs: Vec<_> = sets.flat_map(|(_, set)| set.sigs.clone()).collect();
                if !sigs.is_empty() {
                    reply.answers.extend(sigs);
                    return reply;
                }
            }
            let found = [kind, RecordType::CNAME]
                .into_iter()
                .find_map(|kind| self.sets.get(&(source.clone(), kind)));
            let Some(set) = found else {
                self.deny_type(&owner, &source, wildcard, dnssec, &mut reply);
                return reply;
            };
            for mut record in set.all(dnssec) {
                record.name = owner.clone();
                reply.answers.push(record);
            }
            if wildcard && dnssec {
                self.prove_expansion(&owner, &mut reply.authorities);
            }
            let RData::CNAME(target) = &set.records[0].data else {
                return reply;
            };
            if kind == RecordType::CNAME {
                return reply;
            }
            visited.push(owner);
            owner = target.0.to_lowercase();
            if !self.origin.zone_of(&owner) || visited.contains(&owner) || visited.len() > 20 {
                return reply;
            }
        }
    }

    fn refer(&self, cut: &Name, dnssec: bool, reply: &mut Sections) {
        // Below a CNAME the server is still authoritative for the first link.
        reply.authoritative = !reply.answers.is_empty();
        let servers = &self.sets[&(cut.clone(), RecordType::NS)];
        reply.authorities.extend(servers.all(false));
        for record in &servers.records {
            let RData::NS(server) = &record.data else {
                continue;
            };
            for kind in [RecordType::A, RecordType::AAAA] {
                if let Some(glue) = self.sets.get(&(server.0.to_lowercase(), kind)) {
                    reply.additionals.extend(glue.all(false));
                }
            }
        }
        if !dnssec {
            return;
        }
        if let Some(ds) = self.sets.get(&(cut.clone(), RecordType::DS)) {
            reply.authorities.extend(ds.all(true));
        } else if !self.nsec.is_empty() {
            add(&mut reply.authorities, self.nsec_for(cut));
        } else if !self.nsec3.is_empty() {
            match self.nsec3_matching(cut) {
                Some(set) => add(&mut reply.authorities, set),
                None => self.prove_encloser(cut, &mut reply.authorities),
            }
        }
    }

    fn soa(&self, dnssec: bool, reply: &mut Sections) {
        let soa = &self.sets[&(self.origin.clone(), RecordType::SOA)];
        reply.authorities.extend(soa.all(dnssec));
    }

    /// NXDOMAIN: the name and the wildcard that could have matched do not exist.
    fn deny_name(&self, owner: &Name, dnssec: bool, reply: &mut Sections) {
        self.soa(dnssec, reply);
        let wildcard = self.closest_encloser(owner).prepend_label("*").unwrap();
        if dnssec && !self.nsec.is_empty() {
            add(&mut reply.authorities, self.nsec_for(owner));
            add(&mut reply.authorities, self.nsec_for(&wildcard));
        } else if dnssec && !self.nsec3.is_empty() {
            self.prove_encloser(owner, &mut reply.authorities);
            add(&mut reply.authorities, self.nsec3_covering(&wildcard));
        }
    }

    /// NODATA: `source` exists, perhaps as a wildcard, but lacks the type.
    fn deny_type(
        &self,
        owner: &Name,
        source: &Name,
        wildcard: bool,
        dnssec: bool,
        reply: &mut Sections,
    ) {
        self.soa(dnssec, reply);
        if dnssec && !self.nsec.is_empty() {
            add(&mut reply.authorities, self.nsec_for(owner));
            add(&mut reply.authorities, self.nsec_for(source));
        } else if dnssec && !self.nsec3.is_empty() {
            if wildcard {
                self.prove_encloser(owner, &mut reply.authorities);
            }
            match self.nsec3_matching(source) {
                Some(set) => add(&mut reply.authorities, set),
                // An unsigned delegation in an opt-out span, asked for its DS.
                None => self.prove_encloser(source, &mut reply.authorities),
            }
        }
    }

    /// Shows that a wildcard answer was not hiding a name that exists.
    fn prove_expansion(&self, owner: &Name, to: &mut Vec<Record>) {
        if !self.nsec.is_empty() {
            add(to, self.nsec_for(owner));
        } else if !self.nsec3.is_empty() {
            add(to, self.nsec3_covering(&self.next_closer(owner)));
        }
    }

    /// The NSEC3 closest encloser proof (RFC 5155 section 7.2.1).
    fn prove_encloser(&self, owner: &Name, to: &mut Vec<Record>) {
        let encloser = self.closest_chained_encloser(owner);
        add(to, self.nsec3_matching(&encloser).unwrap());
        let next = owner.trim_to(encloser.iter().count() + 1);
        add(to, self.nsec3_covering(&next));
    }

    fn next_closer(&self, owner: &Name) -> Name {
        owner.trim_to(self.closest_encloser(owner).iter().count() + 1)
    }

    /// Closest ancestor with an NSEC3 record; opt-out can leave names without one.
    fn closest_chained_encloser(&self, owner: &Name) -> Name {
        let mut encloser = owner.base_name();
        while self.nsec3_matching(&encloser).is_none() {
            encloser = encloser.base_name();
        }
        encloser
    }

    /// The NSEC record that matches the name or covers it.
    pub fn nsec_for(&self, owner: &Name) -> &RrSet {
        let before = self.nsec.range(..=owner.clone()).next_back();
        before.or_else(|| self.nsec.last_key_value()).unwrap().1
    }

    pub fn nsec3_matching(&self, owner: &Name) -> Option<&RrSet> {
        self.nsec3.get(&base32hex(&self.hash(owner)))
    }

    pub fn nsec3_covering(&self, owner: &Name) -> &RrSet {
        let hash = base32hex(&self.hash(owner));
        let before = self.nsec3.range(..hash).next_back();
        before.or_else(|| self.nsec3.last_key_value()).unwrap().1
    }
}

/// Adds a denial record and its signature once.
fn add(to: &mut Vec<Record>, set: &RrSet) {
    if !to.contains(&set.records[0]) {
        to.extend(set.all(true));
    }
}

/// Builds a record of any type from its RDATA in wire format.
pub fn record_from_wire(owner: &Name, kind: u16, ttl: u32, data: &[u8]) -> Record {
    let mut wire = Vec::new();
    for label in owner.iter() {
        wire.push(u8::try_from(label.len()).unwrap());
        wire.extend(label);
    }
    wire.push(0);
    wire.extend(kind.to_be_bytes());
    wire.extend(1_u16.to_be_bytes());
    wire.extend(ttl.to_be_bytes());
    wire.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
    wire.extend(data);
    Record::from_bytes(&wire).unwrap_or_else(|error| panic!("{owner} type {kind}: {error}"))
}

fn base32hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    let (mut bits, mut held) = (0_u32, 0);
    for byte in bytes {
        bits = (bits << 8 | u32::from(*byte)) & 0xFFFF;
        held += 8;
        while held >= 5 {
            held -= 5;
            let digit = (bits >> held) & 31;
            text.push(char::from_digit(digit, 32).unwrap());
        }
    }
    assert_eq!(held, 0, "a SHA-1 hash is 32 whole digits");
    text
}
