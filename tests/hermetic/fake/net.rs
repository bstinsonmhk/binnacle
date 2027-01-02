//! Name servers on loopback, and what they saw.
//!
//! Every server listens on UDP and TCP at the same port and has its own address
//! in 127.66.0.0/16. The kernel picks the port, so tests run in parallel and need
//! no privileges.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Edns, Message, ResponseCode},
    rr::{Name, Record, RecordType},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket, tcp::OwnedWriteHalf},
    runtime::Runtime,
    time::sleep,
};

use super::zone::{Denial, Key, Zone, name};

/// The network of fake servers that resolvers are told to allow.
pub const SERVERS: &str = "127.66.0.0/24";

/// The address of fake server `n`.
pub const fn ip(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 66, 0, n)
}

/// One query that reached a fake server.
#[derive(Clone, Debug)]
pub struct Seen {
    pub server: Ipv4Addr,
    pub client: SocketAddr,
    /// As sent, with its letter case.
    pub raw_name: String,
    /// In lower case.
    pub name: String,
    pub kind: RecordType,
    pub tcp: bool,
    pub dnssec_ok: bool,
    pub recursion_desired: bool,
    /// The EDNS payload size, or `None` without EDNS.
    pub edns: Option<u16>,
    pub at: Instant,
}

/// One thing a server does in response to a query. Several run in order.
pub enum Act {
    /// Sends a message, truncated over UDP if the client's buffer is too small.
    Send(Message),
    /// Sends these bytes as they are.
    Raw(Vec<u8>),
    /// Sends from a port the query did not go to. UDP only.
    SendFromElsewhere(Message),
    Wait(Duration),
}

/// Decides what a server does, given the correct response.
pub type Behaviour = Arc<dyn Fn(&Seen, Message) -> Vec<Act> + Send + Sync>;

/// Never answers.
pub fn silent() -> Behaviour {
    Arc::new(|_, _| Vec::new())
}

/// Answers everything with an error code and nothing else.
pub fn fails_with(code: ResponseCode) -> Behaviour {
    Arc::new(move |_, reply| vec![Act::Send(empty(&reply, code))])
}

/// Answers correctly, after a delay.
pub fn slow(delay: Duration) -> Behaviour {
    Arc::new(move |_, reply| vec![Act::Wait(delay), Act::Send(reply)])
}

/// Answers correctly except where `change` alters the message.
pub fn altered(change: impl Fn(&Seen, &mut Message) + Send + Sync + 'static) -> Behaviour {
    Arc::new(move |seen, mut reply| {
        change(seen, &mut reply);
        vec![Act::Send(reply)]
    })
}

/// The same header, question and EDNS with no records.
pub fn empty(reply: &Message, code: ResponseCode) -> Message {
    let mut message = reply.clone();
    message.answers.clear();
    message.authorities.clear();
    message.additionals.clear();
    message.metadata.response_code = code;
    message.metadata.authoritative = false;
    message
}

struct Hosted {
    zone: Zone,
    key: Arc<Key>,
    denial: Denial,
    servers: Vec<Ipv4Addr>,
}

/// A fake internet under construction. Zones may be added in any order.
#[derive(Default)]
pub struct Plan {
    zones: BTreeMap<Name, Hosted>,
    presigned: bool,
    trusted: Option<Key>,
    no_tcp: BTreeSet<Ipv4Addr>,
    closed: BTreeSet<Ipv4Addr>,
}

impl Plan {
    /// Adds a zone from a complete zone file, SOA and NS records included.
    pub fn file(&mut self, origin: &str, server: Ipv4Addr, denial: Denial, text: &str) {
        self.host(Zone::parse(origin, text), vec![server], denial);
    }

    /// Adds a zone that is signed already.
    pub fn presigned(&mut self, origin: &str, server: Ipv4Addr, lines: &str) {
        self.presigned = true;
        let zone = Zone::presigned(origin, lines);
        self.host(zone, vec![server], Denial::Unsigned);
    }

    /// Adds a zone with one name server per address, `ns1` and so on, and
    /// delegates to it with glue from the closest zone above, which must exist.
    pub fn zone(&mut self, origin: &str, servers: &[Ipv4Addr], denial: Denial, text: &str) {
        let mut own = format!("@ SOA ns1 admin 1 3600 600 86400 {}\n", super::zone::TTL);
        let mut delegation = String::new();
        for (index, server) in servers.iter().enumerate() {
            let server = format!(
                "{origin} NS ns{0}.{origin}\nns{0}.{origin} A {server}\n",
                index + 1
            );
            own += &server;
            delegation += &server;
        }
        self.parent_of(origin).add(&delegation);
        self.host(
            Zone::parse(origin, &format!("{own}{text}")),
            servers.to_vec(),
            denial,
        );
    }

    /// Adds a zone without touching its parent. `text` must hold the NS records.
    pub fn undelegated(&mut self, origin: &str, servers: &[Ipv4Addr], text: &str) {
        let text = format!("@ SOA ns1 admin 1 3600 600 86400 300\n{text}");
        self.host(
            Zone::parse(origin, &text),
            servers.to_vec(),
            Denial::Unsigned,
        );
    }

    /// Lets more servers answer for a zone. Its records stay as they are.
    pub fn also_at(&mut self, origin: &str, servers: &[Ipv4Addr]) {
        let hosted = self.zones.get_mut(&name(origin)).unwrap();
        hosted.servers.extend(servers);
    }

    /// The zone, to add records before it is signed.
    pub fn records(&mut self, origin: &str) -> &mut Zone {
        &mut self.zones.get_mut(&name(origin)).unwrap().zone
    }

    /// Refuses TCP connections to this server.
    pub fn no_tcp(&mut self, address: Ipv4Addr) {
        self.no_tcp.insert(address);
    }

    /// Leaves this server's port closed, so that queries bounce.
    pub fn closed(&mut self, address: Ipv4Addr) {
        self.closed.insert(address);
    }

    /// Gives resolvers a trust anchor that signs nothing.
    pub fn wrong_anchor(&mut self) {
        self.trusted = Some(Key::generate());
    }

    fn host(&mut self, zone: Zone, servers: Vec<Ipv4Addr>, denial: Denial) {
        let hosted = Hosted {
            key: Arc::new(Key::generate()),
            denial,
            servers,
            zone,
        };
        let origin = hosted.zone.origin.clone();
        assert!(self.zones.insert(origin, hosted).is_none(), "zone twice");
    }

    fn parent_of(&mut self, origin: &str) -> &mut Zone {
        let origin = name(origin);
        let parent = closest(&self.zones, &origin.base_name()).unwrap();
        &mut self.zones.get_mut(&parent).unwrap().zone
    }

    fn sign(&mut self) {
        if self.presigned {
            return;
        }
        let signed: Vec<_> = self
            .zones
            .iter()
            .filter(|(origin, zone)| zone.denial != Denial::Unsigned && !origin.is_root())
            .map(|(origin, zone)| (origin.clone(), zone.key.ds(origin)))
            .collect();
        for (origin, ds) in signed {
            let parent = closest(&self.zones, &origin.base_name()).unwrap();
            let parent = &mut self.zones.get_mut(&parent).unwrap().zone;
            // A DS already there was put there on purpose.
            if !parent.has(&origin, RecordType::DS) {
                parent.insert(Record::from_rdata(origin, super::zone::TTL, ds));
            }
        }
        for hosted in self.zones.values_mut() {
            hosted.zone.sign(&hosted.key, hosted.denial);
        }
    }

    /// The DNSKEY record resolvers are to trust, in master file format.
    fn anchor(&self) -> String {
        let data = match &self.trusted {
            Some(key) => key.dnskey(),
            None => {
                let root = &self.zones[&Name::root()].zone;
                let keys = &root.sets[&(Name::root(), RecordType::DNSKEY)].records;
                // BIND's root has two keys. The one with the SEP flag is the anchor.
                keys.iter()
                    .map(|record| record.data.clone())
                    .find(|data| data.to_string().starts_with("257 "))
                    .unwrap()
            }
        };
        format!(". 172800 IN DNSKEY {data}\n")
    }

    /// Signs the zones and starts the servers on `port`, or on any if 0.
    pub fn start(mut self, port: u16) -> io::Result<Net> {
        self.sign();
        let anchor = self.anchor();
        let servers = self.zones.values().flat_map(|zone| zone.servers.clone());
        let mut addresses: BTreeSet<_> = servers.collect();
        addresses.retain(|address| !self.closed.contains(address));

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let (port, sockets) = runtime.block_on(bind_all(&addresses, &self.no_tcp, port))?;
        let shared = Arc::new(Shared {
            zones: RwLock::new(self.zones),
            seen: Mutex::default(),
            behaviours: Mutex::default(),
        });
        for (address, udp, tcp) in sockets {
            runtime.spawn(serve_udp(shared.clone(), address, Arc::new(udp)));
            if let Some(tcp) = tcp {
                runtime.spawn(serve_tcp(shared.clone(), address, tcp));
            }
        }
        Ok(Net {
            port,
            anchor,
            shared,
            runtime: Some(runtime),
        })
    }
}

/// The deepest hosted zone at or above `owner`.
fn closest(zones: &BTreeMap<Name, Hosted>, owner: &Name) -> Option<Name> {
    (0..=owner.iter().count())
        .rev()
        .map(|labels| owner.trim_to(labels))
        .find(|origin| zones.contains_key(origin))
}

struct Shared {
    zones: RwLock<BTreeMap<Name, Hosted>>,
    seen: Mutex<Vec<Seen>>,
    behaviours: Mutex<BTreeMap<Ipv4Addr, Behaviour>>,
}

/// A running fake internet. Stops when dropped.
pub struct Net {
    /// The port of every server.
    pub port: u16,
    /// The trust anchor file.
    pub anchor: String,
    shared: Arc<Shared>,
    runtime: Option<Runtime>,
}

impl Drop for Net {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl Net {
    /// The root hints file.
    pub fn hints(&self) -> String {
        let zones = self.shared.zones.read().unwrap();
        let address = zones[&Name::root()].servers[0];
        format!(".  3600000  NS  a.rootsrv.\na.rootsrv.  3600000  A  {address}\n")
    }

    /// Replaces how a server responds, from now on.
    pub fn behave(&self, server: Ipv4Addr, behaviour: Behaviour) {
        let mut behaviours = self.shared.behaviours.lock().unwrap();
        behaviours.insert(server, behaviour);
    }

    /// Lets a server respond correctly again.
    pub fn recover(&self, server: Ipv4Addr) {
        self.shared.behaviours.lock().unwrap().remove(&server);
    }

    /// Changes a zone's signed data. Nothing is signed again unless `change`
    /// does so with the key it gets.
    pub fn edit(&self, origin: &str, change: impl FnOnce(&mut Zone, &Key)) {
        let mut zones = self.shared.zones.write().unwrap();
        let hosted = zones.get_mut(&name(origin)).unwrap();
        let key = hosted.key.clone();
        change(&mut hosted.zone, &key);
    }

    /// A copy of a zone, to take signed records from.
    pub fn zone(&self, origin: &str) -> Zone {
        self.shared.zones.read().unwrap()[&name(origin)]
            .zone
            .clone()
    }

    /// The key of a zone, to forge with.
    pub fn key(&self, origin: &str) -> Arc<Key> {
        self.shared.zones.read().unwrap()[&name(origin)].key.clone()
    }

    /// Every query so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.shared.seen.lock().unwrap().clone()
    }

    pub fn total(&self) -> usize {
        self.shared.seen.lock().unwrap().len()
    }

    /// How many queries asked for this name and type, at any server.
    pub fn count(&self, name: &str, kind: RecordType) -> usize {
        let seen = self.shared.seen.lock().unwrap();
        let matching = seen.iter().filter(|s| s.name == name && s.kind == kind);
        matching.count()
    }

    /// The queries one server got.
    pub fn seen_by(&self, server: Ipv4Addr) -> Vec<Seen> {
        let mut seen = self.seen();
        seen.retain(|query| query.server == server);
        seen
    }

    /// One line per query, for failure messages.
    pub fn log(&self) -> Log {
        Log(self.seen())
    }
}

pub struct Log(Vec<Seen>);

impl fmt::Display for Log {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{} queries reached the fake servers:", self.0.len())?;
        let Some(first) = self.0.first() else {
            return Ok(());
        };
        for seen in self.0.iter().take(150) {
            writeln!(
                f,
                "  {:>5} ms  {:<12} {} {} {}",
                seen.at.duration_since(first.at).as_millis(),
                seen.server,
                if seen.tcp { "tcp" } else { "udp" },
                seen.name,
                seen.kind,
            )?;
        }
        Ok(())
    }
}

type Sockets = Vec<(Ipv4Addr, UdpSocket, Option<TcpListener>)>;

/// Binds every address to one port. If the kernel's choice for the first is taken
/// on another address, starts over.
async fn bind_all(
    addresses: &BTreeSet<Ipv4Addr>,
    no_tcp: &BTreeSet<Ipv4Addr>,
    wanted: u16,
) -> io::Result<(u16, Sockets)> {
    let attempt = async || {
        let mut port = wanted;
        let mut sockets = Vec::new();
        for address in addresses {
            let tcp = TcpListener::bind((*address, port)).await?;
            port = tcp.local_addr()?.port();
            let udp = UdpSocket::bind((*address, port)).await?;
            let tcp = (!no_tcp.contains(address)).then_some(tcp);
            sockets.push((*address, udp, tcp));
        }
        io::Result::Ok((port, sockets))
    };
    for _ in 0..100 {
        match attempt().await {
            // A fixed port can still be held by the previous test's servers.
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                sleep(Duration::from_millis(if wanted == 0 { 0 } else { 20 })).await;
            }
            result => return result,
        }
    }
    Err(io::ErrorKind::AddrInUse.into())
}

/// Logs the query and works out what to do. `None` if it is not a query.
fn respond(
    shared: &Shared,
    server: Ipv4Addr,
    client: SocketAddr,
    tcp: bool,
    bytes: &[u8],
) -> Option<(Vec<Act>, u16)> {
    let request = Message::from_vec(bytes).ok()?;
    let query = request.queries.first()?;
    let seen = Seen {
        server,
        client,
        raw_name: query.name().to_ascii(),
        name: query.name().to_lowercase().to_ascii(),
        kind: query.query_type(),
        tcp,
        dnssec_ok: request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
        recursion_desired: request.metadata.recursion_desired,
        edns: request.edns.as_ref().map(Edns::max_payload),
        at: Instant::now(),
    };
    shared.seen.lock().unwrap().push(seen.clone());

    let reply = correct_reply(shared, server, &request, &seen);
    let behaviour = shared.behaviours.lock().unwrap().get(&server).cloned();
    let acts = match behaviour {
        Some(behaviour) => behaviour(&seen, reply),
        None => vec![Act::Send(reply)],
    };
    Some((acts, seen.edns.unwrap_or(512).clamp(512, 4096)))
}

fn correct_reply(shared: &Shared, server: Ipv4Addr, request: &Message, seen: &Seen) -> Message {
    let query = &request.queries[0];
    let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
    reply.metadata.recursion_desired = seen.recursion_desired;
    reply.add_query(query.clone());
    if request.edns.is_some() {
        let mut edns = Edns::new();
        edns.set_max_payload(1232).set_dnssec_ok(seen.dnssec_ok);
        reply.set_edns(edns);
    }

    let zones = shared.zones.read().unwrap();
    let hosted_here = |origin: &Name| {
        zones
            .get(origin)
            .filter(|hosted| hosted.servers.contains(&server))
    };
    let asked = query.name().to_lowercase();
    let labels = asked.iter().count();
    let mut candidates = (0..=labels)
        .rev()
        .filter_map(|count| hosted_here(&asked.trim_to(count)));
    let mut hosted = candidates.next();
    // The parent answers for DS, if this server has it too.
    if seen.kind == RecordType::DS && hosted.is_some_and(|hosted| hosted.zone.origin == asked) {
        hosted = candidates.next().or(hosted);
    }
    let Some(hosted) = hosted else {
        reply.metadata.response_code = ResponseCode::Refused;
        return reply;
    };
    let sections = hosted.zone.answer(query.name(), seen.kind, seen.dnssec_ok);
    reply.metadata.response_code = sections.code;
    reply.metadata.authoritative = sections.authoritative;
    reply.answers = sections.answers;
    reply.authorities = sections.authorities;
    reply.additionals = sections.additionals;
    // Echo the letter case of the question, as real servers do.
    for record in &mut reply.answers {
        if record.name == *query.name() {
            record.name = query.name().clone();
        }
    }
    reply
}

async fn serve_udp(shared: Arc<Shared>, server: Ipv4Addr, socket: Arc<UdpSocket>) {
    let mut buffer = [0; 4096];
    loop {
        let Ok((length, client)) = socket.recv_from(&mut buffer).await else {
            continue;
        };
        let Some((acts, limit)) = respond(&shared, server, client, false, &buffer[..length]) else {
            continue;
        };
        let socket = socket.clone();
        tokio::spawn(async move {
            for act in acts {
                // A client that has gone away is its own business.
                let _ = match act {
                    Act::Send(message) => socket.send_to(&fit(&message, limit), client).await,
                    Act::Raw(bytes) => socket.send_to(&bytes, client).await,
                    Act::SendFromElsewhere(message) => {
                        let elsewhere = UdpSocket::bind((IpAddr::from(server), 0)).await.unwrap();
                        elsewhere.send_to(&fit(&message, limit), client).await
                    }
                    Act::Wait(time) => {
                        sleep(time).await;
                        Ok(0)
                    }
                };
            }
        });
    }
}

/// Encodes a UDP response, without records and with TC set if it is too large.
fn fit(message: &Message, limit: u16) -> Vec<u8> {
    let bytes = message.to_vec().unwrap();
    if bytes.len() <= limit.into() {
        return bytes;
    }
    let mut truncated = empty(message, message.metadata.response_code);
    truncated.metadata.authoritative = message.metadata.authoritative;
    truncated.metadata.truncation = true;
    truncated.to_vec().unwrap()
}

async fn serve_tcp(shared: Arc<Shared>, server: Ipv4Addr, listener: TcpListener) {
    loop {
        if let Ok((stream, client)) = listener.accept().await {
            tokio::spawn(serve_connection(shared.clone(), server, client, stream));
        }
    }
}

async fn serve_connection(
    shared: Arc<Shared>,
    server: Ipv4Addr,
    client: SocketAddr,
    stream: TcpStream,
) {
    let (mut read, write) = stream.into_split();
    let write = Arc::new(tokio::sync::Mutex::new(write));
    while let Ok(length) = read.read_u16().await {
        let mut bytes = vec![0; length.into()];
        if read.read_exact(&mut bytes).await.is_err() {
            return;
        }
        let Some((acts, _)) = respond(&shared, server, client, true, &bytes) else {
            return;
        };
        let write = write.clone();
        tokio::spawn(async move {
            for act in acts {
                match act {
                    Act::Send(message) => send_tcp(&write, &message.to_vec().unwrap()).await,
                    Act::Raw(bytes) => send_tcp(&write, &bytes).await,
                    Act::SendFromElsewhere(_) => {}
                    Act::Wait(time) => sleep(time).await,
                }
            }
        });
    }
}

async fn send_tcp(write: &tokio::sync::Mutex<OwnedWriteHalf>, bytes: &[u8]) {
    let mut framed = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    framed.extend(bytes);
    let _ = write.lock().await.write_all(&framed).await;
}
