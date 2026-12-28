//! A small signed internet on loopback, for this module's tests.
//!
//! Answers are computed and signed per query by the few rules below rather than by
//! `hickory-server`, whose DNSSEC answers are wrong in several cases. Servers share
//! one port and differ by address, as [`UpstreamPort`](super::UpstreamPort) needs.

use std::{
    collections::BTreeMap,
    env, fs,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    process,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering::Relaxed},
    },
    time::Duration,
};

use hickory_proto::{
    dnssec::{
        DigestType, DnssecSigner, PublicKey, SigningKey,
        crypto::Ed25519SigningKey,
        rdata::{DNSKEY, DNSSECRData, DS, NSEC, RRSIG},
    },
    op::{Message, Query, ResponseCode},
    rr::{DNSClass, Name, RData, Record, RecordSet, RecordType, rdata},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinSet,
};

use crate::config::RecursionConfig;

pub(super) const TTL: u32 = 300;

pub(super) fn name(text: &str) -> Name {
    text.parse().unwrap()
}

pub(super) fn a(owner: &str, last: u8) -> Record {
    let address = Ipv4Addr::new(203, 0, 113, last);
    Record::from_rdata(name(owner), TTL, RData::A(address.into()))
}

pub(super) fn cname(owner: &str, target: &str) -> Record {
    let target = rdata::CNAME(name(target));
    Record::from_rdata(name(owner), TTL, RData::CNAME(target))
}

fn ns(owner: &Name, server: &Name) -> Record {
    Record::from_rdata(owner.clone(), TTL, RData::NS(rdata::NS(server.clone())))
}

/// How a server behaves, whatever it is asked.
#[derive(Clone, Debug)]
pub(super) enum Mood {
    Healthy,
    Silent,
    /// Silent while this is set.
    Moody(Arc<AtomicBool>),
    /// With NOERROR, the reply is empty and claims no authority.
    Fails(ResponseCode),
    /// Rejects requests with EDNS. Its replies are never signed.
    Old,
    /// The port is closed.
    Closed,
    /// Refers back to the root, as servers do for zones they do not have.
    Lost,
    /// Does not have the zone, but its parent, and so refers to the zone.
    Lame,
    /// The same, but only for questions about this type.
    LameAbout(RecordType),
}

type Tamper = Arc<dyn Fn(&Query, &Zone, &mut Message) + Send + Sync>;

type Limit = Arc<dyn Fn(&Query, bool) -> Fate + Send + Sync>;

/// What becomes of a reply.
pub(super) enum Fate {
    Sent,
    Lost,
    /// Only the header arrives, with the bit set that asks for TCP.
    Truncated,
}

pub(super) struct Zone {
    pub(super) origin: Name,
    /// `None` for an unsigned zone.
    signer: Option<DnssecSigner>,
    records: BTreeMap<Name, Vec<Record>>,
    servers: Vec<Mood>,
    tamper: Option<Tamper>,
    limit: Option<Limit>,
    refuses_tcp: bool,
    is_island: bool,
}

impl Zone {
    pub(super) fn signed(origin: &str) -> Self {
        let origin = name(origin);
        let der = Ed25519SigningKey::generate_pkcs8().unwrap();
        let key = Ed25519SigningKey::from_pkcs8(&der).unwrap();
        let public = DNSKEY::from_key(&key.to_public_key().unwrap());
        let day = Duration::from_secs(86_400);
        let signer = DnssecSigner::new(public, Box::new(key), origin.clone(), day);
        Self {
            signer: Some(signer),
            ..Self::unsigned(&origin.to_string())
        }
    }

    pub(super) fn unsigned(origin: &str) -> Self {
        let soa = rdata::SOA::new(name("ns."), name("admin."), 1, 3600, 600, 86_400, TTL);
        let mut zone = Self {
            origin: name(origin),
            signer: None,
            records: BTreeMap::new(),
            servers: vec![Mood::Healthy],
            tamper: None,
            limit: None,
            refuses_tcp: false,
            is_island: false,
        };
        zone.add(Record::from_rdata(name(origin), TTL, RData::SOA(soa)));
        zone
    }

    pub(super) fn with(mut self, record: Record) -> Self {
        self.add(record);
        self
    }

    /// One server per mood, tried by the recursor in random order.
    pub(super) fn servers(mut self, moods: &[Mood]) -> Self {
        self.servers = moods.to_vec();
        self
    }

    /// Lets an attacker edit every reply after it was signed.
    pub(super) fn tamper(
        mut self,
        tamper: impl Fn(&Query, &Zone, &mut Message) + Send + Sync + 'static,
    ) -> Self {
        self.tamper = Some(Arc::new(tamper));
        self
    }

    /// Decides what becomes of each reply. The second argument says whether the
    /// question came over UDP.
    pub(super) fn limit(
        mut self,
        limit: impl Fn(&Query, bool) -> Fate + Send + Sync + 'static,
    ) -> Self {
        self.limit = Some(Arc::new(limit));
        self
    }

    pub(super) fn without_tcp(mut self) -> Self {
        self.refuses_tcp = true;
        self
    }

    /// Leaves the DS record out of the parent zone, which makes this one insecure.
    pub(super) fn island(mut self) -> Self {
        self.is_island = true;
        self
    }

    fn add(&mut self, record: Record) {
        let set = self.records.entry(record.name.clone()).or_default();
        set.push(record);
    }

    fn get(&self, owner: &Name, kind: RecordType) -> Vec<Record> {
        let records = self.records.get(owner).into_iter().flatten();
        records
            .filter(|record| record.record_type() == kind)
            .cloned()
            .collect()
    }

    /// A record set with its signature, optionally renamed as a wildcard is.
    pub(super) fn sign(&self, mut records: Vec<Record>, shown_as: Option<&Name>) -> Vec<Record> {
        if let (Some(signer), Some(first)) = (&self.signer, records.first()) {
            let signature = signature(signer, first, &records);
            records.push(signature);
        }
        for record in &mut records {
            record.name = shown_as.unwrap_or(&record.name).clone();
        }
        records
    }

    fn exists(&self, owner: &Name) -> bool {
        self.records.keys().any(|existing| owner.zone_of(existing))
    }

    /// The NSEC record at or before `owner`, signed. Nothing in unsigned zones.
    pub(super) fn nsec(&self, owner: &Name) -> Vec<Record> {
        if self.signer.is_none() {
            return Vec::new();
        }
        let (at, records) = self.records.range(..=owner.clone()).next_back().unwrap();
        let after = (
            std::ops::Bound::Excluded(at.clone()),
            std::ops::Bound::Unbounded,
        );
        let next = self.records.range::<Name, _>(after).next();
        let next = next.map_or(&self.origin, |(next, _)| next);
        let mut types: Vec<RecordType> = records.iter().map(Record::record_type).collect();
        types.extend([RecordType::RRSIG, RecordType::NSEC]);
        let nsec = RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next.clone(), types)));
        self.sign(vec![Record::from_rdata(at.clone(), TTL, nsec)], None)
    }

    pub(super) fn soa(&self) -> Vec<Record> {
        self.sign(self.get(&self.origin, RecordType::SOA), None)
    }

    fn respond(&self, query: &Query, reply: &mut Message) {
        let (qname, kind) = (query.name(), query.query_type());
        // Referral to a child zone, except for its DS record, which is ours.
        let cut = (self.origin.num_labels() + 1..=qname.num_labels())
            .map(|labels| qname.trim_to(labels.into()))
            .find(|cut| !self.get(cut, RecordType::NS).is_empty());
        if let Some(cut) = cut.filter(|cut| kind != RecordType::DS || cut != qname) {
            let servers = self.get(&cut, RecordType::NS);
            for server in &servers {
                let RData::NS(server) = &server.data else {
                    continue;
                };
                reply.add_additionals(self.get(server, RecordType::A));
            }
            reply.add_authorities(servers);
            let ds = self.get(&cut, RecordType::DS);
            reply.add_authorities(if ds.is_empty() {
                self.nsec(&cut)
            } else {
                self.sign(ds, None)
            });
            return;
        }
        reply.metadata.authoritative = true;

        // The name itself, or the wildcard at its closest encloser.
        let mut source = qname.clone();
        let mut encloser = qname.clone();
        if !self.exists(qname) {
            while !self.exists(&encloser) {
                encloser = encloser.base_name();
            }
            source = encloser.prepend_label("*").unwrap();
        }
        if source == *qname || self.exists(&source) {
            for kind in [kind, RecordType::CNAME] {
                let records = self.get(&source, kind);
                if !records.is_empty() {
                    reply.add_answers(self.sign(records, Some(qname)));
                    if source != *qname {
                        reply.add_authorities(self.nsec(qname));
                    }
                    return;
                }
            }
        } else {
            reply.metadata.response_code = ResponseCode::NXDomain;
        }
        reply.add_authorities(self.soa());
        let mut denial = self.nsec(qname);
        for record in self.nsec(&source) {
            if !denial.contains(&record) {
                denial.push(record);
            }
        }
        reply.add_authorities(denial);
    }
}

fn signature(signer: &DnssecSigner, first: &Record, records: &[Record]) -> Record {
    let mut set = RecordSet::new(first.name.clone(), first.record_type(), 0);
    for record in records {
        set.insert(record.clone(), 0);
    }
    let inception = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    let signature = RRSIG::from_rrset(&set, DNSClass::IN, inception, signer).unwrap();
    let signature = RData::DNSSEC(DNSSECRData::RRSIG(signature));
    Record::from_rdata(first.name.clone(), TTL, signature)
}

/// One query as a server saw it.
#[derive(Clone, Debug)]
#[allow(dead_code, reason = "the name is for failure messages")]
pub(super) struct Seen {
    pub(super) server: IpAddr,
    pub(super) name: Name,
    pub(super) kind: RecordType,
}

/// Running servers. They stop when this is dropped.
pub(super) struct Internet {
    port: u16,
    anchor: String,
    log: Arc<Mutex<Vec<Seen>>>,
    directory: PathBuf,
    _servers: JoinSet<()>,
}

impl Internet {
    /// Serves `zones`, of which one must be the root. Delegations are added.
    pub(super) async fn start(mut zones: Vec<Zone>) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);

        // One address per server, the root's first.
        zones.sort_by_key(|zone| zone.origin.num_labels());
        let mut addresses = Vec::new();
        for zone in &mut zones {
            zone.add(Record::from_rdata(
                zone.origin.clone(),
                TTL,
                RData::NS(rdata::NS(server_name(&zone.origin, 0))),
            ));
            for index in 1..zone.servers.len() {
                let record = ns(&zone.origin, &server_name(&zone.origin, index));
                zone.add(record);
            }
            let mut own = Vec::new();
            for index in 0..zone.servers.len() {
                let last = u8::try_from(2 + addresses.iter().map(Vec::len).sum::<usize>() + index);
                let address = Ipv4Addr::new(127, 0, 0, last.unwrap());
                let glue = RData::A(address.into());
                let server = server_name(&zone.origin, index);
                zone.add(Record::from_rdata(server, TTL, glue));
                own.push(address);
            }
            if let Some(signer) = &zone.signer {
                let key = RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey()));
                zone.add(Record::from_rdata(zone.origin.clone(), TTL, key));
            }
            addresses.push(own);
        }
        for child in 1..zones.len() {
            let (parents, rest) = zones.split_at_mut(child);
            let child = &rest[0];
            let parent = parents
                .iter_mut()
                .rev()
                .find(|parent| parent.origin.zone_of(&child.origin))
                .unwrap();
            for record in child.get(&child.origin, RecordType::NS) {
                parent.add(record);
            }
            for index in 0..child.servers.len() {
                for record in child.get(&server_name(&child.origin, index), RecordType::A) {
                    parent.add(record);
                }
            }
            if let Some(signer) = child.signer.as_ref().filter(|_| !child.is_island) {
                let key = signer.to_dnskey();
                let digest = key.to_digest(&child.origin, DigestType::SHA256).unwrap();
                let tag = key.calculate_key_tag().unwrap();
                let algorithm = key.public_key().algorithm();
                let ds = DS::new(tag, algorithm, DigestType::SHA256, digest.as_ref().to_vec());
                let ds = RData::DNSSEC(DNSSECRData::DS(ds));
                parent.add(Record::from_rdata(child.origin.clone(), TTL, ds));
            }
        }

        let anchor = zones[0].signer.as_ref().unwrap().to_dnskey();
        let anchor = format!(". IN DNSKEY {anchor}\n");
        let all: Vec<Ipv4Addr> = addresses.iter().flatten().copied().collect();
        let (port, mut sockets) = bind(&all).await;
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut servers = JoinSet::new();
        for (zone, own) in zones.into_iter().zip(addresses) {
            let zone = Arc::new(zone);
            for (index, address) in own.into_iter().enumerate() {
                let (udp, tcp) = sockets.remove(0);
                if matches!(zone.servers[index], Mood::Closed) {
                    continue;
                }
                let server = Server {
                    zone: zone.clone(),
                    mood: zone.servers[index].clone(),
                    address: address.into(),
                    log: log.clone(),
                };
                servers.spawn(server.clone().serve_udp(udp));
                servers.spawn(server.serve_tcp(tcp));
            }
        }
        let unique = NEXT.fetch_add(1, Relaxed);
        let directory = env::temp_dir().join(format!("binnacle-{}-{unique}", process::id()));
        fs::create_dir_all(&directory).unwrap();
        Self {
            port,
            anchor,
            log,
            directory,
            _servers: servers,
        }
    }

    /// The configuration that the binary would need to use this internet.
    pub(super) fn config(&self) -> RecursionConfig {
        let root_hints = self.directory.join("hints");
        let trust_anchor = self.directory.join("anchor");
        fs::write(&root_hints, ". 1 IN NS ns0.\nns0. 1 IN A 127.0.0.2\n").unwrap();
        fs::write(&trust_anchor, &self.anchor).unwrap();
        RecursionConfig {
            root_hints: Some(root_hints),
            trust_anchor: Some(trust_anchor),
            upstream_port: Some(self.port),
            allow_nameserver_nets: vec!["127.0.0.0/8".parse().unwrap()],
        }
    }

    /// The queries seen since the last call.
    pub(super) fn take_log(&self) -> Vec<Seen> {
        std::mem::take(&mut self.log.lock().unwrap())
    }
}

impl Drop for Internet {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn server_name(origin: &Name, index: usize) -> Name {
    name(&format!("ns{index}."))
        .append_domain(origin)
        .unwrap()
        .to_lowercase()
}

/// Binds every address on UDP and TCP, all on the same port.
async fn bind(addresses: &[Ipv4Addr]) -> (u16, Vec<(UdpSocket, TcpListener)>) {
    'port: for _ in 0..100 {
        let mut port = 0;
        let mut sockets = Vec::new();
        for address in addresses {
            let Ok(tcp) = TcpListener::bind((*address, port)).await else {
                continue 'port;
            };
            port = tcp.local_addr().unwrap().port();
            let Ok(udp) = UdpSocket::bind((*address, port)).await else {
                continue 'port;
            };
            sockets.push((udp, tcp));
        }
        return (port, sockets);
    }
    panic!("no port is free on every address");
}

#[derive(Clone)]
struct Server {
    zone: Arc<Zone>,
    mood: Mood,
    address: IpAddr,
    log: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    fn reply(&self, request: &[u8], over_udp: bool) -> Option<Message> {
        let request = Message::from_vec(request).unwrap();
        let query = request.queries[0].clone();
        self.log.lock().unwrap().push(Seen {
            server: self.address,
            name: query.name().to_lowercase(),
            kind: query.query_type(),
        });
        let fate = (self.zone.limit.as_ref()).map_or(Fate::Sent, |fate| fate(&query, over_udp));
        let has_edns = request.edns.is_some();
        let mut reply = request.into_response();
        reply.queries[0].set_name(query.name().to_lowercase());
        match fate {
            Fate::Sent => {}
            Fate::Lost => return None,
            Fate::Truncated => {
                reply.metadata.truncation = true;
                return Some(reply);
            }
        }
        match &self.mood {
            Mood::Closed | Mood::Silent => return None,
            Mood::Old if has_edns => {
                reply.metadata.response_code = ResponseCode::FormErr;
                reply.edns = None;
            }
            Mood::Moody(silent) if silent.load(Relaxed) => return None,
            Mood::Fails(code) => reply.metadata.response_code = *code,
            Mood::Lost => {
                reply.add_authority(ns(&Name::root(), &name("ns0.")));
            }
            Mood::LameAbout(kind) if *kind != query.query_type() => self.answer(&query, &mut reply),
            Mood::Lame | Mood::LameAbout(_) => {
                reply.add_authorities(self.zone.get(&self.zone.origin, RecordType::NS));
            }
            Mood::Healthy | Mood::Old | Mood::Moody(_) => self.answer(&query, &mut reply),
        }
        Some(reply)
    }

    /// Answers from the zone.
    fn answer(&self, query: &Query, reply: &mut Message) {
        let mut lower = query.clone();
        lower.set_name(query.name().to_lowercase());
        self.zone.respond(&lower, reply);
        if matches!(self.mood, Mood::Old) {
            let unsigned = |record: &Record| !record.record_type().is_dnssec();
            reply.answers.retain(unsigned);
            reply.authorities.retain(unsigned);
        }
        if let Some(tamper) = &self.zone.tamper {
            tamper(&lower, &self.zone, reply);
        }
    }

    /// Encodes a reply the way BIND does: names are compressed to pointers into the
    /// question without regard to case, and the question is echoed as it was sent.
    fn encode(request: &[u8], reply: &Message) -> Vec<u8> {
        const QUESTION: usize = 12;
        let mut bytes = reply.to_vec().unwrap();
        let length = request[QUESTION..].iter().position(|byte| *byte == 0);
        let name = QUESTION..QUESTION + length.unwrap();
        bytes[name.clone()].copy_from_slice(&request[name]);
        bytes
    }

    async fn serve_udp(self, socket: UdpSocket) {
        let mut buffer = [0; 4096];
        loop {
            let (length, client) = socket.recv_from(&mut buffer).await.unwrap();
            let Some(mut reply) = self.reply(&buffer[..length], true) else {
                continue;
            };
            let mut bytes = Self::encode(&buffer[..length], &reply);
            if bytes.len() > 1232 {
                reply.answers.clear();
                reply.authorities.clear();
                reply.additionals.clear();
                reply.metadata.truncation = true;
                bytes = Self::encode(&buffer[..length], &reply);
            }
            socket.send_to(&bytes, client).await.unwrap();
        }
    }

    async fn serve_tcp(self, listener: TcpListener) {
        if self.zone.refuses_tcp {
            return;
        }
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let server = self.clone();
            tokio::spawn(async move {
                while let Ok(length) = stream.read_u16().await {
                    let mut request = vec![0; length.into()];
                    stream.read_exact(&mut request).await.unwrap();
                    if let Some(reply) = server.reply(&request, false) {
                        let bytes = Self::encode(&request, &reply);
                        let length = u16::try_from(bytes.len()).unwrap();
                        stream.write_u16(length).await.unwrap();
                        stream.write_all(&bytes).await.unwrap();
                    }
                }
            });
        }
    }
}
