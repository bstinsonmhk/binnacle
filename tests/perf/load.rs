//! Sends DNS queries at fixed times and measures the answers.
//!
//! The load is open loop: the time of every query is decided before the first is
//! sent, and nobody waits for an answer before sending the next. If the server
//! stalls, the queries that fall into the stall are sent all the same and each of
//! them shows it. A client that waits would send none and record the stall once.
//! Latency counts from the time a query was due, so a generator that falls behind
//! makes the result worse, never better, and it reports how late it was.
//!
//! One thread sends and one receives. Usable on its own: build a [`Load`], and
//! [`run`](Load::run) it against any address.

use std::{
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};

use hickory_proto::rr::RecordType;
use tokio::{io::AsyncReadExt, net::UdpSocket, sync::mpsc};

use crate::common;

/// One question and what a right answer looks like.
#[derive(Clone, Debug)]
pub struct Question {
    /// In wire format, with id 0.
    wire: Vec<u8>,
    /// Where the question section ends.
    end: usize,
    expect: Expect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// NOERROR with records.
    Records,
    /// The same, and marked as validated.
    Validated,
    /// NOERROR without records.
    NoData,
    /// NXDOMAIN.
    NoName,
}

impl Question {
    /// Asks as most devices do, with EDNS. Sets the DO bit if the answer has to be
    /// validated, because only then does the AD bit come back.
    pub fn new(name: &str, kind: RecordType, expect: Expect) -> Self {
        let mut request = common::dnssec_question(name, kind);
        if expect != Expect::Validated
            && let Some(edns) = &mut request.edns
        {
            edns.set_dnssec_ok(false);
        }
        request.metadata.id = 0;
        // A name takes one byte more than its text with the final dot.
        let end = 12 + name.len() + 1 + 4;
        Self {
            wire: request.to_vec().unwrap(),
            end,
            expect,
        }
    }

    /// The same question to a server that only returns it.
    pub fn echoed(&self) -> Self {
        Self {
            expect: Expect::NoData,
            ..self.clone()
        }
    }

    fn is_answered_by(&self, response: &[u8]) -> bool {
        if response.len() < self.end || response[12..self.end] != self.wire[12..self.end] {
            return false;
        }
        let code = response[3] & 0x0F;
        let records = response[6..8] != [0, 0];
        let validated = response[3] & 0x20 != 0;
        match self.expect {
            Expect::Records => code == 0 && records,
            Expect::Validated => code == 0 && records && validated,
            Expect::NoData => code == 0 && !records,
            Expect::NoName => code == 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Udp,
    /// One connection per client address.
    Tcp,
}

/// Which question comes next.
#[derive(Clone, Debug)]
pub enum Order {
    /// Any of them, again and again, in an order that is the same in every run.
    Shuffled,
    /// Each once, starting with this one. For names that must not be cached.
    Once(usize),
}

#[derive(Clone, Debug)]
pub struct Load {
    pub server: SocketAddr,
    pub protocol: Protocol,
    /// Client addresses, each with a socket of its own. The server limits what one
    /// client can have in progress, so a home has to look like a home.
    pub clients: Vec<Ipv4Addr>,
    pub questions: Arc<Vec<Question>>,
    pub order: Order,
    /// Queries per second, over all clients.
    pub rate: f64,
    pub length: Duration,
    /// When to give up on an answer.
    pub patience: Duration,
}

/// Addresses for `count` clients, all of which Linux has without being told.
pub fn clients(count: u8) -> Vec<Ipv4Addr> {
    (1..=count).map(|n| Ipv4Addr::new(127, 50, 0, n)).collect()
}

/// What came of it.
#[derive(Clone, Debug)]
pub struct Outcome {
    pub sent: u64,
    /// No answer in time.
    pub lost: u64,
    /// An answer, but not the right one, such as SERVFAIL.
    pub wrong: u64,
    /// Nanoseconds from when each query was due to its right answer, sorted. A
    /// query without one counts with the whole patience.
    latencies: Vec<u64>,
    /// Nanoseconds from when each query was due until it was sent, sorted.
    lateness: Vec<u64>,
    pub elapsed: Duration,
}

impl Outcome {
    pub fn mean_us(&self) -> f64 {
        self.latencies.iter().sum::<u64>() as f64 / self.latencies.len().max(1) as f64 / 1000.0
    }

    pub fn latency_us(&self, share: f64) -> f64 {
        quantile_us(&self.latencies, share)
    }

    /// How far behind the generator itself was.
    pub fn lateness_us(&self, share: f64) -> f64 {
        quantile_us(&self.lateness, share)
    }

    /// The share of queries without a right answer.
    pub fn failed(&self) -> f64 {
        (self.lost + self.wrong) as f64 / self.sent.max(1) as f64
    }
}

/// The smallest value that at least this share of all values do not exceed.
fn quantile_us(sorted: &[u64], share: f64) -> f64 {
    let rank = (sorted.len() as f64 * share).ceil() as usize;
    let value = sorted.get(rank.saturating_sub(1)).copied();
    value.unwrap_or_default() as f64 / 1000.0
}

/// Queries in progress on one socket. The id of a query is its place.
struct Slots {
    /// When the query was due, in nanoseconds after the start, plus 1. 0 is free.
    due: Vec<AtomicU64>,
    question: Vec<AtomicU32>,
}

enum Sender {
    Udp(std::net::UdpSocket),
    Tcp(TcpStream),
}

enum Receiver {
    Udp(std::net::UdpSocket),
    Tcp(TcpStream),
}

impl Sender {
    fn send(&mut self, query: &[u8]) -> bool {
        match self {
            Self::Udp(socket) => socket.send(query).is_ok(),
            Self::Tcp(stream) => {
                let length = u16::try_from(query.len()).unwrap().to_be_bytes();
                let framed = [&length, query].concat();
                let mut rest = framed.as_slice();
                while !rest.is_empty() {
                    match stream.write(rest) {
                        Ok(written) => rest = &rest[written..],
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::yield_now();
                        }
                        Err(_) => return false,
                    }
                }
                true
            }
        }
    }
}

/// Waits between the start of the receiver and the first query.
const HEAD_START: Duration = Duration::from_millis(30);

impl Load {
    /// Sends everything, and returns once every query is answered or given up.
    ///
    /// # Panics
    ///
    /// If a client address cannot be used, or there are too few questions for
    /// [`Order::Once`].
    pub fn run(&self) -> Outcome {
        let total = (self.rate * self.length.as_secs_f64()) as usize;
        if let Order::Once(first) = self.order {
            assert!(first + total <= self.questions.len(), "too few questions");
        }
        // As many ids as there can be, unless that wastes memory and with it the
        // processor's cache.
        let places = if self.clients.len() < 10 {
            65_536
        } else {
            8192
        };
        let mut senders = Vec::new();
        let mut receivers = Vec::new();
        for client in &self.clients {
            let (sender, receiver) = self.connect(*client);
            let slots = Arc::new(Slots {
                due: (0..places).map(|_| AtomicU64::new(0)).collect(),
                question: (0..places).map(|_| AtomicU32::new(0)).collect(),
            });
            senders.push((sender, slots.clone()));
            receivers.push((receiver, slots));
        }
        let start = Instant::now() + HEAD_START;
        let until = start + self.length + self.patience;

        let load = self.clone();
        let sending = thread::spawn(move || load.send_all(total, senders, start));
        let questions = self.questions.clone();
        let patience = self.patience.as_nanos() as u64;
        let receiving = thread::spawn(move || {
            receive_all(total, receivers, &questions, start, until, patience)
        });

        let mut lateness = sending.join().unwrap();
        let (mut latencies, wrong) = receiving.join().unwrap();
        let elapsed = start.elapsed();
        let sent = total as u64;
        let lost = sent - latencies.len() as u64 - wrong;
        latencies.resize(total, patience);
        latencies.sort_unstable();
        lateness.sort_unstable();
        Outcome {
            sent,
            lost,
            wrong,
            latencies,
            lateness,
            elapsed,
        }
    }

    fn connect(&self, client: Ipv4Addr) -> (Sender, Receiver) {
        let kind = match self.protocol {
            Protocol::Udp => socket2::Type::DGRAM,
            Protocol::Tcp => socket2::Type::STREAM,
        };
        let socket = socket2::Socket::new(socket2::Domain::IPV4, kind, None).unwrap();
        // A burst of answers must not be lost here. The kernel may grant less.
        let _ = socket.set_recv_buffer_size(1 << 20);
        let local = SocketAddr::from((IpAddr::from(client), 0));
        socket
            .bind(&local.into())
            .unwrap_or_else(|error| panic!("cannot be a client at {client}: {error}"));
        socket.connect(&self.server.into()).unwrap();
        socket.set_nonblocking(true).unwrap();
        match self.protocol {
            Protocol::Udp => {
                let socket = std::net::UdpSocket::from(socket);
                (
                    Sender::Udp(socket.try_clone().unwrap()),
                    Receiver::Udp(socket),
                )
            }
            Protocol::Tcp => {
                let stream = TcpStream::from(socket);
                stream.set_nodelay(true).unwrap();
                (
                    Sender::Tcp(stream.try_clone().unwrap()),
                    Receiver::Tcp(stream),
                )
            }
        }
    }

    /// Returns how late each query was.
    fn send_all(
        &self,
        total: usize,
        mut senders: Vec<(Sender, Arc<Slots>)>,
        start: Instant,
    ) -> Vec<u64> {
        let gap = 1e9 / self.rate;
        let mut lateness = Vec::with_capacity(total);
        let mut random = 0x9E37_79B9_7F4A_7C15_u64;
        let mut query = Vec::with_capacity(512);
        let clients = senders.len();
        for number in 0..total {
            let chosen = match self.order {
                Order::Once(first) => first + number,
                Order::Shuffled => {
                    // Xorshift: a fixed sequence that is random enough.
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    (random >> 16) as usize % self.questions.len()
                }
            };
            let (sender, slots) = &mut senders[number % clients];
            let place = number / clients % slots.due.len();
            query.clear();
            query.extend_from_slice(&self.questions[chosen].wire);
            query[..2].copy_from_slice(&(place as u16).to_be_bytes());

            let due = (gap * number as f64) as u64;
            lateness.push(wait_until(start, due));
            slots.question[place].store(chosen as u32, Relaxed);
            slots.due[place].store(due + 1, std::sync::atomic::Ordering::Release);
            if !sender.send(&query) {
                slots.due[place].store(0, Relaxed);
            }
        }
        lateness
    }
}

/// Returns by how many nanoseconds it overshot. Never sleeps if already late.
fn wait_until(start: Instant, due: u64) -> u64 {
    // What a sleep can take too long. Shorter waits spin.
    const SLACK: u64 = 70_000;
    let due_at = start + Duration::from_nanos(due);
    loop {
        let now = Instant::now();
        let left = due_at.saturating_duration_since(now).as_nanos() as u64;
        if left == 0 {
            return now.duration_since(due_at).as_nanos() as u64;
        }
        if left > SLACK {
            thread::sleep(Duration::from_nanos(left - SLACK));
        } else {
            // The other threads of the generator may need this core.
            thread::yield_now();
        }
    }
}

/// Collects the latencies of right answers and the number of wrong ones.
fn receive_all(
    total: usize,
    receivers: Vec<(Receiver, Arc<Slots>)>,
    questions: &Arc<Vec<Question>>,
    start: Instant,
    until: Instant,
    patience: u64,
) -> (Vec<u64>, u64) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (results, mut arrived) = mpsc::unbounded_channel::<Option<u64>>();
        for (receiver, slots) in receivers {
            let judge = Judge {
                slots,
                questions: questions.clone(),
                start,
                patience,
                results: results.clone(),
            };
            match receiver {
                Receiver::Udp(socket) => {
                    tokio::spawn(receive_udp(UdpSocket::from_std(socket).unwrap(), judge));
                }
                Receiver::Tcp(stream) => {
                    let stream = tokio::net::TcpStream::from_std(stream).unwrap();
                    tokio::spawn(receive_tcp(stream, judge));
                }
            }
        }
        drop(results);
        let mut latencies = Vec::with_capacity(total);
        let mut wrong = 0;
        let collect = async {
            while latencies.len() as u64 + wrong < total as u64 {
                match arrived.recv().await {
                    Some(Some(latency)) => latencies.push(latency),
                    Some(None) => wrong += 1,
                    None => break,
                }
            }
        };
        let _ = tokio::time::timeout_at(until.into(), collect).await;
        (latencies, wrong)
    })
}

struct Judge {
    slots: Arc<Slots>,
    questions: Arc<Vec<Question>>,
    start: Instant,
    patience: u64,
    /// The latency, or `None` for a wrong answer.
    results: mpsc::UnboundedSender<Option<u64>>,
}

impl Judge {
    fn arrived(&self, response: &[u8]) {
        let now = self.start.elapsed().as_nanos() as u64;
        let Some(id) = response.first_chunk().map(|id| u16::from_be_bytes(*id)) else {
            return;
        };
        let Some(due) = self.slots.due.get(usize::from(id)) else {
            return;
        };
        let due = due.swap(0, std::sync::atomic::Ordering::Acquire);
        let question = self.slots.question[usize::from(id)].load(Relaxed);
        // 0: answered twice.
        let Some(due) = due.checked_sub(1) else {
            return;
        };
        let latency = now.saturating_sub(due);
        if latency > self.patience {
            return;
        }
        let right = self.questions[question as usize].is_answered_by(response);
        let _ = self.results.send(right.then_some(latency));
    }
}

async fn receive_udp(socket: UdpSocket, judge: Judge) {
    let mut buffer = [0; 4096];
    loop {
        // An error is an ICMP message about an earlier query, which counts as lost.
        if let Ok(length) = socket.recv(&mut buffer).await {
            judge.arrived(&buffer[..length]);
        }
    }
}

async fn receive_tcp(mut stream: tokio::net::TcpStream, judge: Judge) {
    let mut buffer = vec![0; 65_536];
    while let Ok(length) = stream.read_u16().await {
        let message = &mut buffer[..length.into()];
        if stream.read_exact(message).await.is_err() {
            return;
        }
        judge.arrived(message);
    }
}

#[test]
fn quantiles_are_values_that_were_measured() {
    let sorted: Vec<u64> = (1..=1000).map(|n| n * 1000).collect();
    for (share, expected) in [(0.5, 500.0), (0.99, 990.0), (0.999, 999.0), (1.0, 1000.0)] {
        assert!((quantile_us(&sorted, share) - expected).abs() < 1e-9);
    }
    assert!(quantile_us(&[], 0.5).abs() < 1e-9);
}

/// A server that answers, stalls, answers wrongly and says nothing, by turns.
#[test]
fn a_stall_a_loss_and_a_wrong_answer_all_show() {
    const STALL: Duration = Duration::from_millis(200);
    if std::net::UdpSocket::bind((clients(1)[0], 0)).is_err() {
        common::skip("this machine has only one loopback address");
        return;
    }
    let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    thread::spawn(move || {
        let mut buffer = [0; 512];
        for number in 0..=i32::MAX {
            let (length, client) = server.recv_from(&mut buffer).unwrap();
            buffer[2] |= 0x80;
            match number {
                50 => thread::sleep(STALL),
                // SERVFAIL.
                150 => buffer[3] = 2,
                160 => continue,
                _ => {}
            }
            server.send_to(&buffer[..length], client).unwrap();
        }
    });
    let load = Load {
        server: address,
        protocol: Protocol::Udp,
        clients: clients(2),
        questions: Arc::new(vec![Question::new(
            "a.test.",
            RecordType::A,
            Expect::NoData,
        )]),
        order: Order::Shuffled,
        rate: 500.0,
        length: Duration::from_millis(400),
        patience: Duration::from_secs(1),
    };
    let outcome = load.run();
    assert_eq!((outcome.sent, outcome.lost, outcome.wrong), (200, 1, 1));
    // The 100 queries that were due during the stall waited 100 ms on average.
    // A client that waits for its answers would have recorded one of them.
    let slow = |outcome: &Outcome| {
        let half = STALL.as_nanos() as u64 / 2;
        outcome.latencies.iter().filter(|l| **l > half).count()
    };
    assert!(slow(&outcome) >= 40, "{}", slow(&outcome));
}
