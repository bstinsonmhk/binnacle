//! Measures how fast the release build answers. It never judges: `ci/perf/judge.py`
//! compares the result with `ci/perf/thresholds.json`.
//!
//! Start it with `ci/perf/run.sh`, which builds the binary as it is shipped, or
//!
//! ```sh
//! BINNACLE_TEST_BINARY=/path/to/binnacle-dns PERF_OUT=result.json \
//!   cargo test --release --test perf -- --ignored --exact measure --nocapture
//! ```
//!
//! - `PERF_SCENARIOS`: comma-separated names from [`SCENARIOS`], instead of all
//!   but the studies.
//! - `PERF_ROUNDS`, `PERF_SECONDS`: how many windows for each scenario, and their
//!   length. 5 and 5.
//! - `PERF_SOAK_NAMES`: how many names the study `soak` asks for.
//!
//! The server gets half of the processors and at most two. The generator and the
//! fake name servers, which are those of the hermetic suite, get the others.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::print_stdout,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::format_push_string
)]

#[path = "../common/mod.rs"]
mod common;
#[allow(dead_code, unused_imports)]
#[path = "../hermetic/fake/mod.rs"]
mod fake;

mod load;
mod machine;
mod world;

use std::{
    env,
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddr},
    process::{Child, ChildStdout, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::{Map, Value, json};

use common::{Launch, Server};
use fake::{Lab, Seen, lists, net::silent};
use load::{Load, Order, Outcome, Protocol, Question, clients};
use machine::{Division, Meter, processor_time};

/// Everything there is to measure, in the order in which it is done. The studies
/// answer a question once and are too slow for every push.
const SCENARIOS: [(&str, &str); 16] = [
    ("yardstick", "a program that only returns the packet"),
    ("cached", "answers from the cache"),
    ("blocked", "names on a list of a million"),
    ("query-log", "answers from the cache, query log on"),
    ("tcp", "answers from the cache over TCP"),
    ("miss", "unsigned names, asked for once each"),
    ("miss-signed", "signed names, asked for once each"),
    ("one-client", "one address looks up more than it may"),
    ("dead-upstream", "cached, while no name server answers"),
    ("stalled-log", "cached, while the query log cannot write"),
    ("list-swap", "cached, while the blocklist is replaced"),
    ("list-load", "a list of 64 MiB, the largest allowed"),
    ("cold", "the first question after a start"),
    ("cross-check", "cached, measured by dnsperf"),
    ("prefetch", "study: names with a TTL of 60 seconds"),
    ("soak", "study: memory over many distinct names"),
];
const STUDIES: [&str; 2] = ["prefetch", "soak"];

/// Clients in a home that is large for this server.
const CLIENTS: u8 = 50;

/// Queries per second at which latency is measured. Far above what a home sends and
/// well below what the server can do.
const RATE: f64 = 10_000.0;
const MISS_RATE: f64 = 200.0;

/// How long each fake name server takes to answer.
const DELAY: Duration = Duration::from_millis(10);

/// Capacity is the highest rate at which no more than this share of queries fails
/// and 99% are answered within the limit.
const CAPACITY_FAILED: f64 = 0.001;
const CAPACITY_P99_US: f64 = 10_000.0;
/// More time for a miss, which has to wait for name servers.
const CAPACITY_MISS_US: f64 = 40_000.0;

/// Beyond these a window does not count, and another takes its place.
const SOUND_LATE_US: f64 = 500.0;
/// Where answers take long, being late matters less: this share of the median.
const SOUND_LATE_SHARE: f64 = 0.05;
const SOUND_STOLEN_PERCENT: f64 = 5.0;

/// The same for the search for the highest rate, whose limit is far higher.
const SEARCH_LATE_US: f64 = 1000.0;

/// When to settle for the best rate so far. Only a noisy machine needs so long.
const SEARCH_TIME: Duration = Duration::from_secs(45);

const SECOND: Duration = Duration::from_secs(1);

#[test]
#[ignore = "takes minutes and needs a quiet machine; see ci/perf/run.sh"]
fn measure() {
    let wanted = env::var("PERF_SCENARIOS").unwrap_or_default();
    let wanted: Vec<_> = wanted.split(',').filter(|name| !name.is_empty()).collect();
    for name in &wanted {
        assert!(
            SCENARIOS.iter().any(|(n, _)| n == name),
            "no scenario {name}"
        );
    }
    let machine = machine::describe(&Division::of_this_machine());
    let mut suite = Suite {
        division: Division::of_this_machine(),
        rounds: number("PERF_ROUNDS", 5),
        window: SECOND * u32::try_from(number("PERF_SECONDS", 5)).unwrap(),
        results: SCENARIOS
            .iter()
            .filter(|(name, _)| match wanted.as_slice() {
                [] => !STUDIES.contains(name),
                wanted => wanted.contains(name),
            })
            .map(|(name, about)| Scenario::new(name, about))
            .collect(),
    };
    suite.division.move_here();
    let start = Instant::now();
    suite.run();

    let result = json!({
        "schema": 1,
        "commit": env::var("GITHUB_SHA").ok(),
        "machine": machine,
        "clients": CLIENTS,
        "listed_names": world::LISTED,
        "upstream_delay_ms": DELAY.as_millis() as u64,
        "took_s": start.elapsed().as_secs(),
        "scenarios": suite.results.iter().map(Scenario::to_json).collect::<Vec<_>>(),
    });
    let text = serde_json::to_string_pretty(&result).unwrap();
    match env::var("PERF_OUT") {
        Ok(path) => std::fs::write(path, text + "\n").unwrap(),
        Err(_) => println!("{text}"),
    }
}

fn number(name: &str, default: usize) -> usize {
    env::var(name).map_or(default, |text| text.parse().expect("not a number"))
}

struct Scenario {
    name: &'static str,
    about: &'static str,
    windows: Vec<Value>,
    /// One per search.
    capacity: Vec<Capacity>,
    more: Map<String, Value>,
}

impl Scenario {
    fn new(name: &'static str, about: &'static str) -> Self {
        Self {
            name,
            about,
            windows: Vec::new(),
            capacity: Vec::new(),
            more: Map::new(),
        }
    }

    fn to_json(&self) -> Value {
        let mut all = self.more.clone();
        all.insert("name".into(), self.name.into());
        all.insert("about".into(), self.about.into());
        all.insert("windows".into(), self.windows.clone().into());
        let rates: Vec<_> = self.capacity.iter().map(|found| found.qps).collect();
        let bounds: Vec<_> = self.capacity.iter().map(|found| found.at_least).collect();
        all.insert("capacity_qps".into(), rates.into());
        all.insert("capacity_at_least".into(), bounds.into());
        all.into()
    }

    fn record(&mut self, load: &Load, process: u32) {
        let (_, value) = window(load, process);
        println!("{}: {value}", self.name);
        self.windows.push(value);
    }

    fn sound_windows(&self) -> usize {
        let sound = self.windows.iter().filter(|w| w["sound"] == true);
        sound.count()
    }

    fn note(&mut self, name: &str, value: impl Into<Value>) {
        self.more.insert(name.into(), value.into());
    }

    /// Resident memory of the server, now and at most so far.
    fn note_memory(&mut self, server: &Server) {
        let (now, peak) = server.memory();
        self.note("rss_mib", mib(now));
        self.note("peak_rss_mib", mib(peak));
    }
}

fn mib(bytes: u64) -> f64 {
    rounded(bytes as f64 / 1_048_576.0)
}

fn rounded(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

/// Runs a load and measures the server and the machine meanwhile.
fn window(load: &Load, process: u32) -> (Outcome, Value) {
    let process = process.to_string();
    let port = load.server.port();
    let dropped = machine::dropped_packets(port);
    let (before, used) = (Meter::read(), processor_time(&process));
    let outcome = load.run();
    let used = processor_time(&process).saturating_sub(used);
    let after = Meter::read();
    let late = outcome.lateness_us(0.99);
    let stolen = after.stolen_since(&before) * 100.0;
    let value = json!({
        // Whether the generator kept to its times. If not, this says more about the
        // machine than about the server.
        "sound": late <= SOUND_LATE_US.max(outcome.latency_us(0.5) * SOUND_LATE_SHARE)
            && stolen <= SOUND_STOLEN_PERCENT,
        "offered_qps": load.rate,
        "sent": outcome.sent,
        "lost": outcome.lost,
        "wrong": outcome.wrong,
        "mean_us": rounded(outcome.mean_us()),
        "p50_us": rounded(outcome.latency_us(0.5)),
        "p99_us": rounded(outcome.latency_us(0.99)),
        "p999_us": rounded(outcome.latency_us(0.999)),
        "max_us": rounded(outcome.latency_us(1.0)),
        "server_cpu_us_per_query": rounded(used.as_secs_f64() * 1e6 / outcome.sent as f64),
        // How far the measurement itself can be trusted.
        "server_socket_drops": machine::dropped_packets(port) - dropped,
        "generator_late_p99_us": rounded(late),
        "generator_cores": rounded(after.own.saturating_sub(before.own).as_secs_f64()
            / outcome.elapsed.as_secs_f64()),
        "stolen_percent": rounded(stolen),
    });
    (outcome, value)
}

struct Suite {
    division: Division,
    rounds: usize,
    window: Duration,
    results: Vec<Scenario>,
}

impl Suite {
    fn get(&mut self, name: &str) -> Option<&mut Scenario> {
        self.results.iter_mut().find(|found| found.name == name)
    }

    fn wants(&self, name: &str) -> bool {
        self.results.iter().any(|found| found.name == name)
    }

    /// How many windows to try, to get enough sound ones on a noisy machine.
    fn attempts(&self) -> usize {
        self.rounds * 2
    }

    /// One window of a scenario, unless nobody asked for it or it has enough: one
    /// sound window for each round.
    fn measure(&mut self, name: &str, load: &Load, process: u32) {
        let rounds = self.rounds;
        if let Some(scenario) = self.get(name)
            && scenario.sound_windows() < rounds
        {
            scenario.record(load, process);
        }
    }

    fn run(&mut self) {
        println!("processors: {:?}", self.division);
        let names = world::listed(0);
        let list = lists::ListServer::with("/list", lists::domains(&names));
        let blocked = world::blocked(&names);
        drop(names);
        let files = fake::Files::new();

        let main = self.launch(&list, &[]);
        let lab = fake::lab_with(main, world::build).expect("cannot run the fake name servers");
        world::everywhere(&lab.net, &world::far_away(DELAY));
        wait_for_list(&lab.server);

        self.steady(&lab, &list, &files, &blocked);
        self.misses(&lab);
        self.failures(&lab, &list, &files);
        if self.wants("list-swap") {
            self.list_swap(&lab);
        }
        if self.wants("list-load") {
            self.list_load(&lab);
        }
        if self.wants("cold") {
            self.cold(&lab);
        }
        if self.wants("prefetch") {
            self.prefetch(&lab);
        }
        if self.wants("soak") {
            self.soak(&lab, &list);
        }
    }

    /// How to start the server: as in a home, on its own processors.
    fn launch(&self, list: &lists::ListServer, more: &[&str]) -> Launch {
        let list = format!("domains={}", list.url("/list"));
        let mut args = vec!["--blocklist", &list];
        args.extend(LOCAL_LISTS);
        args.extend(more);
        self.launch_with(&args)
    }

    fn launch_with(&self, args: &[&str]) -> Launch {
        let mut launch = Launch::new(args, &[("RUST_LOG", "warn,binnacle_dns::app=info")]);
        launch.through = self.division.for_server();
        launch
    }

    /// The scenarios that take turns, so that a slow minute hits all of them.
    fn steady(
        &mut self,
        lab: &Lab,
        list: &lists::ListServer,
        files: &fake::Files,
        blocked: &Arc<Vec<Question>>,
    ) {
        let steady = ["yardstick", "cached", "blocked", "query-log", "tcp"];
        if !steady.iter().any(|name| self.wants(name)) && !self.wants("cross-check") {
            return;
        }
        let stub = Stub::start(&self.division);
        let state = files.directory("log").to_str().unwrap().to_owned();
        let logging = another(
            lab,
            self.launch(list, &["--query-log", "--state-dir", &state]),
        );
        wait_for_list(&logging);
        let hot = world::hot();
        warm(&lab.server);
        warm(&logging);
        let load = |server, questions: &Arc<Vec<Question>>| Load {
            server,
            protocol: Protocol::Udp,
            clients: clients(CLIENTS),
            questions: questions.clone(),
            order: Order::Shuffled,
            rate: RATE,
            length: self.window,
            patience: SECOND,
        };
        let echo = Arc::new(world::hot().iter().map(Question::echoed).collect());
        let loads = [
            ("yardstick", load(stub.address, &echo), stub.child.id()),
            (
                "cached",
                load(lab.server.dns, &hot),
                lab.server.process_id(),
            ),
            (
                "blocked",
                load(lab.server.dns, blocked),
                lab.server.process_id(),
            ),
            ("query-log", load(logging.dns, &hot), logging.process_id()),
        ];
        let tcp = Load {
            protocol: Protocol::Tcp,
            ..loads[1].1.clone()
        };
        let counters = Counters::of(&lab.server);
        for _ in 0..self.attempts() {
            for (name, load, process) in &loads {
                self.measure(name, load, *process);
            }
            self.measure("tcp", &tcp, lab.server.process_id());
        }
        // Everything really came from where it was meant to.
        let counted = Counters::of(&lab.server).since(&counters);
        println!("counted by the server: {counted:?}");
        assert_eq!(counted.resolved, 0, "these were not only cached answers");

        // Before the search for the capacity, which overloads the log on purpose.
        if let Some(scenario) = self.get("query-log") {
            let metrics = logging.metrics();
            for (name, metric) in [
                ("log_rows_written", "binnacle_query_log_rows_written_total"),
                ("log_rows_dropped", "binnacle_query_log_dropped_total"),
            ] {
                scenario.note(name, sum(&metrics, metric, ""));
            }
        }

        // Short windows, many of them.
        for _ in 0..self.rounds.div_ceil(2) {
            for (name, load, _) in &loads {
                if self.wants(name) {
                    let found = capacity(name, load, 40_000.0);
                    self.get(name).unwrap().capacity.push(found);
                }
            }
        }
        for (name, server) in [("cached", &lab.server), ("query-log", &logging)] {
            if let Some(scenario) = self.get(name) {
                scenario.note_memory(server);
            }
        }
        if self.wants("cross-check") {
            self.cross_check(files, lab, &loads[1].1);
        }
    }

    /// Asks an independent tool to measure the same.
    fn cross_check(&mut self, files: &fake::Files, lab: &Lab, load: &Load) {
        let mut text = String::new();
        for zone in ["hot", "hotplain"] {
            for n in 0..250 {
                text += &format!("h{n}.{zone}.test A\nh{n}.{zone}.test AAAA\n");
            }
        }
        let file = files.write("queries", &text);
        let ours = window(load, lab.server.process_id()).1;
        let run = |more: &[&str]| {
            let output = Command::new("dnsperf")
                .args(["-s", "127.0.0.1", "-p", &lab.server.dns.port().to_string()])
                // All from one address, so below the limit for one client.
                .args([
                    "-d", &file, "-c", "50", "-q", "400", "-t", "1", "-e", "-l", "5",
                ])
                .args(more)
                .output()
                .ok()?;
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            let read = |name: &str| {
                let line = text.lines().find_map(|l| l.trim().strip_prefix(name))?;
                line.split_whitespace().next()?.parse::<f64>().ok()
            };
            Some(json!({
                "qps": read("Queries per second:")?.round(),
                "mean_us": rounded(read("Average Latency (s):")? * 1e6),
                "lost": read("Queries lost:")?,
            }))
        };
        let rate = load.rate.to_string();
        let (fixed, most) = (run(&["-Q", &rate]), run(&[]));
        let scenario = self.get("cross-check").unwrap();
        scenario.note("installed", fixed.is_some());
        scenario.note("ours_at_fixed_rate", ours);
        scenario.note("dnsperf_at_fixed_rate", fixed);
        scenario.note("dnsperf_with_400_in_progress", most);
    }

    fn misses(&mut self, lab: &Lab) {
        let process = lab.server.process_id();
        let length = self.window;
        let load = |questions: Arc<Vec<Question>>, clients, rate| Load {
            server: lab.server.dns,
            protocol: Protocol::Udp,
            clients,
            questions,
            order: Order::Once(0),
            rate,
            length,
            patience: 6 * SECOND,
        };
        for (name, questions) in [
            ("miss", world::unsigned_misses("m", world::SIGNED)),
            ("miss-signed", world::signed_misses()),
        ] {
            if !self.wants(name) {
                continue;
            }
            let mut load = load(questions, clients(CLIENTS), MISS_RATE);
            let mut next = Supply::new(&load);
            // Finds the name servers.
            next.take(&mut load);
            load.run();
            let before = lab.net.total();
            let mut asked = 0;
            while self.get(name).unwrap().sound_windows() < self.rounds
                && asked < self.attempts() * count(&load)
            {
                assert!(next.take(&mut load), "too few names");
                self.measure(name, &load, process);
                asked += count(&load);
            }
            let upstream = (lab.net.total() - before) as f64 / asked as f64;
            let last = format!("m{}.", next.used - 1);
            let seen = lab.net.seen();
            let one = seen[before..]
                .iter()
                .filter(|query| query.name.starts_with(&last));
            let one: Vec<_> = one.map(|q| format!("{} {}", q.name, q.kind)).collect();
            let found = capacity_of_misses(name, load, &mut next, 1000.0);
            let scenario = self.get(name).unwrap();
            scenario.capacity.push(found);
            scenario.note("upstream_queries_per_miss", rounded(upstream));
            scenario.note("upstream_questions_with_the_name", one);
            scenario.note_memory(&lab.server);
        }
        if self.wants("one-client") {
            // Far more than 64 lookups in progress allow.
            let rate = 10_000.0;
            let count = (rate * length.as_secs_f64()) as usize;
            let load = load(world::unsigned_misses("o", count), clients(1), rate);
            self.measure("one-client", &load, process);
            let scenario = self.get("one-client").unwrap();
            scenario.note("measures_a_limit", true);
        }
    }

    /// Cached answers while something else is broken.
    fn failures(&mut self, lab: &Lab, list: &lists::ListServer, files: &fake::Files) {
        let cached = |server: &Server, length| Load {
            server: server.dns,
            protocol: Protocol::Udp,
            clients: clients(CLIENTS),
            questions: world::hot(),
            order: Order::Shuffled,
            rate: RATE,
            length,
            patience: SECOND,
        };
        if self.wants("dead-upstream") {
            let server = another(lab, self.launch(list, &[]));
            wait_for_list(&server);
            warm(&server);
            world::everywhere(&lab.net, &silent());
            let load = cached(&server, self.window);
            // Other devices go on asking for names that are not in the cache.
            let rate = 100.0;
            let length = self.window * u32::try_from(self.attempts()).unwrap() + 2 * SECOND;
            let count = (rate * length.as_secs_f64()) as usize;
            let asking = Load {
                clients: (1..=20).map(|n| Ipv4Addr::new(127, 51, 0, n)).collect(),
                questions: world::unsigned_misses("d", count),
                order: Order::Once(0),
                rate,
                length,
                ..load.clone()
            };
            let hopeless = thread::spawn(move || asking.run());
            thread::sleep(SECOND);
            for _ in 0..self.attempts() {
                self.measure("dead-upstream", &load, server.process_id());
            }
            hopeless.join().unwrap();
            self.get("dead-upstream").unwrap().note_memory(&server);
            world::everywhere(&lab.net, &world::far_away(DELAY));
        }
        if self.wants("stalled-log") {
            let state = files.directory("stalled");
            let path = state.to_str().unwrap();
            let args = ["--query-log", "--state-dir", path];
            let server = another(lab, self.launch(list, &args));
            wait_for_list(&server);
            warm(&server);
            let dropped =
                |server: &Server| sum(&server.metrics(), "binnacle_query_log_dropped_total", "");
            let before = dropped(&server);
            let blocker = rusqlite::Connection::open(state.join("query-log.sqlite3")).unwrap();
            blocker.busy_timeout(10 * SECOND).unwrap();
            blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
            let load = cached(&server, self.window);
            for _ in 0..self.attempts() {
                self.measure("stalled-log", &load, server.process_id());
            }
            blocker.execute_batch("ROLLBACK").unwrap();
            let after = dropped(&server);
            assert!(after > before, "the query log was not stalled");
            let scenario = self.get("stalled-log").unwrap();
            scenario.note("log_rows_dropped", after - before);
            scenario.note_memory(&server);
        }
    }

    /// Ten new editions of the list under load.
    fn list_swap(&mut self, lab: &Lab) {
        const SWAPS: u64 = 10;
        let editions = [1, 2].map(|edition| lists::domains(&world::listed(edition)));
        let list = Arc::new(lists::ListServer::with("/list", editions[0].clone()));
        let server = another(lab, self.launch(&list, &["--blocklist-refresh", "4s"]));
        wait_for_list(&server);
        warm(&server);
        let (first, _) = server.memory();

        // Publishes the other edition as soon as one has been fetched.
        let done = Arc::new(AtomicBool::new(false));
        let publisher = {
            let (list, done) = (list.clone(), done.clone());
            thread::spawn(move || {
                let mut fetched = 0;
                while !done.load(Relaxed) {
                    let hits = list.hits("/list");
                    if hits.len() > fetched && hits.iter().all(lists::Hit::over) {
                        fetched = hits.len();
                        list.publish("/list", editions[fetched % 2].clone());
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            })
        };
        let load = Load {
            server: server.dns,
            protocol: Protocol::Udp,
            clients: clients(CLIENTS),
            questions: world::hot(),
            order: Order::Shuffled,
            rate: RATE,
            length: self.window,
            patience: SECOND,
        };
        let swaps = || {
            let metric = "binnacle_blocklist_fetches_total";
            sum(&server.metrics(), metric, "result=\"updated\"") as u64
        };
        let (before, limit) = (swaps(), Instant::now() + 180 * SECOND);
        let mut memory = Vec::new();
        while swaps() < before + SWAPS {
            assert!(Instant::now() < limit, "the list was not replaced in time");
            self.get("list-swap")
                .unwrap()
                .record(&load, server.process_id());
            memory.push(mib(server.memory().0));
        }
        done.store(true, Relaxed);
        publisher.join().unwrap();
        let swapped = swaps() - before;
        let scenario = self.get("list-swap").unwrap();
        scenario.note("swaps", swapped);
        scenario.note("rss_before_mib", mib(first));
        scenario.note("rss_over_time_mib", memory);
        scenario.note_memory(&server);
    }

    /// How long a start takes until the largest list has been fetched, from this
    /// machine, and read. One list is accepted. The other is made to be slow to read,
    /// and refused.
    fn list_load(&mut self, lab: &Lab) {
        const SAMPLES: usize = 3;
        let mut rows = Vec::new();
        for (kind, text) in [
            ("plain", world::largest_list()),
            ("international", world::slowest_list()),
        ] {
            let list = lists::ListServer::with("/list", lists::Page::text(text));
            let (mut took, mut busy, mut peak) = (Vec::new(), Vec::new(), 0);
            let mut names = 0.0;
            for _ in 0..SAMPLES {
                let start = Instant::now();
                let server = another(lab, self.launch(&list, &[]));
                let fetches = || {
                    let metric = "binnacle_blocklist_fetches_total";
                    sum(&server.metrics(), metric, "")
                };
                while fetches() < 1.0 {
                    assert!(start.elapsed() < 60 * SECOND, "the list was not read");
                    thread::sleep(Duration::from_millis(20));
                }
                took.push(start.elapsed().as_secs_f64());
                let process = server.process_id().to_string();
                busy.push(processor_time(&process).as_secs_f64());
                peak = peak.max(server.memory().1);
                names = sum(&server.metrics(), "binnacle_blocklist_names", "");
            }
            took.sort_by(f64::total_cmp);
            busy.sort_by(f64::total_cmp);
            let row = json!({
                "list": kind,
                "samples": SAMPLES,
                "names_accepted": names,
                "median_s": (took[SAMPLES / 2] * 100.0).round() / 100.0,
                "worst_s": (took[SAMPLES - 1] * 100.0).round() / 100.0,
                "median_cpu_s": (busy[SAMPLES / 2] * 100.0).round() / 100.0,
                "peak_rss_mib": mib(peak),
            });
            println!("list-load: {row}");
            rows.push(row);
        }
        self.get("list-load").unwrap().note("loads", rows);
    }

    /// The first question to a server that knows only the root, at several
    /// distances to the name servers.
    fn cold(&mut self, lab: &Lab) {
        const SAMPLES: usize = 5;
        let mut rows = Vec::new();
        for delay in [50, 150, 400] {
            world::everywhere(&lab.net, &world::far_away(Duration::from_millis(delay)));
            for (kind, questions) in [
                ("unsigned", world::unsigned_misses("c", 1)),
                ("signed", world::signed_misses()),
            ] {
                let servers: Vec<_> = (0..SAMPLES)
                    .map(|_| another(lab, self.launch_with(&[])))
                    .collect();
                let before = lab.net.total();
                let samples: Vec<_> = servers
                    .iter()
                    .map(|server| {
                        let load = Load {
                            server: server.dns,
                            protocol: Protocol::Udp,
                            clients: clients(1),
                            questions: questions.clone(),
                            order: Order::Once(0),
                            rate: 1.0,
                            length: SECOND,
                            patience: 10 * SECOND,
                        };
                        // Again if it failed, as a person would.
                        thread::spawn(move || [(); 2].map(|()| load.run()))
                    })
                    .collect();
                let samples: Vec<_> = samples.into_iter().map(|s| s.join().unwrap()).collect();
                let upstream = (lab.net.total() - before) as f64 / SAMPLES as f64;
                if delay == 50 {
                    let sequence = sequence(&lab.net.seen()[before..], delay);
                    let scenario = self.get("cold").unwrap();
                    scenario.note(&format!("round_trips_{kind}"), sequence);
                }
                let failed = |attempt: usize| {
                    let failed = samples.iter().filter(|s| s[attempt].failed() > 0.0);
                    failed.count()
                };
                let mut times: Vec<_> = samples.iter().map(|s| s[0].mean_us() / 1000.0).collect();
                times.sort_by(f64::total_cmp);
                let row = json!({
                    "delay_ms": delay,
                    "names": kind,
                    "samples": SAMPLES,
                    "failed": failed(0),
                    "failed_when_asked_again": failed(1),
                    // Failures count as 10 seconds.
                    "median_ms": rounded(times[SAMPLES / 2]),
                    "worst_ms": rounded(times[SAMPLES - 1]),
                    "upstream_queries": rounded(upstream),
                });
                println!("cold: {row}");
                rows.push(row);
            }
        }
        world::everywhere(&lab.net, &world::far_away(DELAY));
        self.get("cold").unwrap().note("first_answers", rows);
    }

    /// Two servers get the same questions, one with `--prefetch`.
    fn prefetch(&mut self, lab: &Lab) {
        let delay = Duration::from_millis(50);
        world::everywhere(&lab.net, &world::far_away(delay));
        let mut rows = Vec::new();
        for rate in [2.0, 20.0] {
            let running: Vec<_> = [false, true]
                .into_iter()
                .map(|on| {
                    let args: &[&str] = if on { &["--prefetch"] } else { &[] };
                    let server = another(lab, self.launch_with(args));
                    thread::spawn(move || {
                        let load = Load {
                            server: server.dns,
                            protocol: Protocol::Udp,
                            clients: clients(CLIENTS),
                            questions: world::busy(),
                            order: Order::Shuffled,
                            rate,
                            length: 60 * SECOND,
                            patience: 6 * SECOND,
                        };
                        // Fills the cache.
                        load.run();
                        let metrics = server.metrics();
                        let length = 300 * SECOND;
                        let outcome = Load { length, ..load }.run();
                        let after = server.metrics();
                        let since = |metric, label| {
                            sum(&after, metric, label) - sum(&metrics, metric, label)
                        };
                        let missed = since("binnacle_cache_lookups_total", "result=\"miss\"");
                        json!({
                            "prefetch": on,
                            "qps": rate,
                            "queries": outcome.sent,
                            "failed": outcome.failed(),
                            "waited_percent": rounded(missed * 100.0 / outcome.sent as f64),
                            "mean_ms": rounded(outcome.mean_us() / 1000.0),
                            "p50_ms": rounded(outcome.latency_us(0.5) / 1000.0),
                            "p99_ms": rounded(outcome.latency_us(0.99) / 1000.0),
                            "prefetches": since("binnacle_cache_prefetches_total", ""),
                            "upstream_queries": since("binnacle_upstream_queries_total", ""),
                        })
                    })
                })
                .collect();
            for thread in running {
                let row = thread.join().unwrap();
                println!("prefetch: {row}");
                rows.push(row);
            }
        }
        self.get("prefetch").unwrap().note("comparison", rows);
        world::everywhere(&lab.net, &world::far_away(DELAY));
    }

    /// Asks for many names once each and watches the memory.
    fn soak(&mut self, lab: &Lab, list: &lists::ListServer) {
        let names = number("PERF_SOAK_NAMES", 200_000);
        let server = another(lab, self.launch(list, &[]));
        wait_for_list(&server);
        world::everywhere(&lab.net, &world::far_away(Duration::from_millis(1)));
        let mut load = Load {
            server: server.dns,
            protocol: Protocol::Udp,
            clients: clients(CLIENTS),
            questions: world::soak(names),
            order: Order::Once(0),
            rate: 500.0,
            length: 10 * SECOND,
            patience: 6 * SECOND,
        };
        let mut memory = vec![json!([0, mib(server.memory().0)])];
        let mut supply = Supply::new(&load);
        while supply.take(&mut load) {
            self.get("soak").unwrap().record(&load, server.process_id());
            let metrics = server.metrics();
            memory.push(json!([
                supply.used,
                mib(server.memory().0),
                sum(&metrics, "binnacle_cache_bytes", ""),
            ]));
        }
        let scenario = self.get("soak").unwrap();
        scenario.note("names_rss_mib_cache_bytes", memory);
        scenario.note_memory(&server);
        world::everywhere(&lab.net, &world::far_away(DELAY));
    }
}

/// The questions that name servers got, by round trip after the first question.
/// Several servers ask at the same time and ask the same, so each counts once.
fn sequence(seen: &[Seen], delay: u64) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for query in seen {
        let round = query.at.duration_since(seen[0].at).as_millis() as u64 / delay + 1;
        let line = format!("{round}: {} {} at {}", query.name, query.kind, query.server);
        if !found.contains(&line) {
            found.push(line);
        }
    }
    found
}

/// Lets the server fetch lists from this machine.
const LOCAL_LISTS: [&str; 3] = [
    "--allow-http-blocklists",
    "--allow-blocklist-net",
    "127.0.0.0/8",
];

/// Another server on the same internet.
fn another(lab: &Lab, launch: Launch) -> Server {
    assert!(!launch.through.is_empty(), "not on its own processors");
    lab.try_another(launch).unwrap()
}

/// How many queries a load sends.
fn count(load: &Load) -> usize {
    (load.rate * load.length.as_secs_f64()) as usize
}

/// Hands out names that have not been asked for.
struct Supply {
    used: usize,
    all: usize,
}

impl Supply {
    fn new(load: &Load) -> Self {
        Self {
            used: 0,
            all: load.questions.len(),
        }
    }

    /// Points the load at new names. False if there are not enough.
    fn take(&mut self, load: &mut Load) -> bool {
        let count = count(load);
        if self.used + count > self.all {
            return false;
        }
        load.order = Order::Once(self.used);
        self.used += count;
        true
    }
}

/// The highest rate that the server keeps up with, to 5%. 0 if there was none.
#[derive(Clone, Copy)]
struct Capacity {
    qps: f64,
    /// The search ended before any rate was too much for the server, because the
    /// generator could do no more or there were no more names or time. The true value
    /// may be far higher.
    at_least: bool,
}

fn capacity(name: &str, load: &Load, guess: f64) -> Capacity {
    search(name, guess, CAPACITY_P99_US, |rate| {
        let load = Load {
            rate,
            length: 2 * SECOND,
            ..load.clone()
        };
        Some(load.run())
    })
}

/// The same for names that can be asked for only once.
fn capacity_of_misses(name: &str, mut load: Load, supply: &mut Supply, guess: f64) -> Capacity {
    load.length = 2 * SECOND;
    load.patience = 2 * SECOND;
    let limit = CAPACITY_P99_US + CAPACITY_MISS_US;
    search(name, guess, limit, |rate| {
        load.rate = rate;
        supply.take(&mut load).then(|| load.run())
    })
}

/// `run` returns nothing when it has run out of names.
fn search(
    name: &str,
    guess: f64,
    limit: f64,
    mut run: impl FnMut(f64) -> Option<Outcome>,
) -> Capacity {
    let mut keeps_up = |rate: f64| {
        // Twice, because one hiccup of the machine is not the server's limit. If the
        // generator was late, that says nothing about the server.
        let mut failures = 0;
        for _ in 0..6 {
            let outcome = run(rate)?;
            let p99 = outcome.latency_us(0.99);
            let good = outcome.failed() <= CAPACITY_FAILED && p99 <= limit;
            println!(
                "{name} at {rate:.0}/s: {:.3}% failed, p99 {p99:.0} us, generator late {:.0} us: {}",
                outcome.failed() * 100.0,
                outcome.lateness_us(0.99),
                if good { "keeps up" } else { "too much" }
            );
            if good {
                return Some(true);
            }
            failures += u32::from(outcome.lateness_us(0.99) <= SEARCH_LATE_US);
            if failures == 2 {
                return Some(false);
            }
        }
        // The generator cannot do it, so this is as far as we can see.
        None
    };
    let (mut good, mut bad) = (0.0, f64::INFINITY);
    let mut rate = guess;
    let start = Instant::now();
    while bad / good > 1.05 && start.elapsed() < SEARCH_TIME {
        match keeps_up(rate) {
            Some(true) => good = rate,
            Some(false) => bad = rate,
            None => break,
        }
        rate = if good == 0.0 {
            bad / 1.5
        } else if bad.is_infinite() {
            good * 1.5
        } else {
            (good * bad).sqrt()
        };
        if rate < 1.0 {
            break;
        }
    }
    let found = Capacity {
        qps: good.round(),
        at_least: bad.is_infinite(),
    };
    let bound = if found.at_least { "at least " } else { "" };
    println!("{name}: capacity {bound}{}/s", found.qps);
    found
}

/// Looks up everything hot, so that it is in the cache.
fn warm(server: &Server) {
    let questions = world::hot();
    let load = Load {
        server: server.dns,
        protocol: Protocol::Udp,
        clients: clients(CLIENTS),
        order: Order::Once(0),
        rate: 1000.0,
        length: SECOND * u32::try_from(questions.len()).unwrap() / 1000,
        questions,
        patience: 6 * SECOND,
    };
    for _ in 0..3 {
        if load.run().failed() == 0.0 {
            return;
        }
    }
    panic!(
        "some names cannot be resolved:\n{}",
        server.log().join("\n")
    );
}

fn wait_for_list(server: &Server) {
    let limit = Instant::now() + 60 * SECOND;
    // A few names are in it twice.
    while sum(&server.metrics(), "binnacle_blocklist_names", "") < world::LISTED as f64 * 0.99 {
        assert!(Instant::now() < limit, "the blocklist was not loaded");
        thread::sleep(Duration::from_millis(50));
    }
}

/// Adds up the samples of a metric that have this label.
fn sum(metrics: &str, name: &str, label: &str) -> f64 {
    metrics
        .lines()
        .filter_map(|line| line.strip_prefix(name))
        .filter(|rest| rest.starts_with([' ', '{']) && rest.contains(label))
        .filter_map(|rest| rest.rsplit(' ').next()?.parse::<f64>().ok())
        .sum()
}

/// What the server says it did.
#[derive(Debug)]
struct Counters {
    cached: f64,
    blocked: f64,
    resolved: u64,
}

impl Counters {
    fn of(server: &Server) -> Self {
        let metrics = server.metrics();
        let lookups = |result| sum(&metrics, "binnacle_cache_lookups_total", result);
        Self {
            cached: lookups("result=\"hit\""),
            blocked: sum(&metrics, "binnacle_blocked_queries_total", ""),
            resolved: lookups("result=\"miss\"") as u64,
        }
    }

    fn since(&self, before: &Self) -> Self {
        Self {
            cached: self.cached - before.cached,
            blocked: self.blocked - before.blocked,
            resolved: self.resolved - before.resolved,
        }
    }
}

/// A server that does nothing, in a process of its own on the server's processors.
/// It shows what the kernel and the generator cost on this machine, and that the
/// generator can go faster than the server.
struct Stub {
    child: Child,
    /// Kept open, because the test harness of the stub writes to it.
    _stdout: BufReader<ChildStdout>,
    address: SocketAddr,
}

const STUB: &str = "PERF_STUB";

impl Stub {
    fn start(division: &Division) -> Self {
        let through = division.for_server();
        let mut child = Command::new(&through[0])
            .args(&through[1..])
            .arg(env::current_exe().unwrap())
            .args(["--ignored", "--exact", "stub", "--nocapture"])
            .env(STUB, "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let address = loop {
            let mut line = String::new();
            let length = stdout.read_line(&mut line).unwrap();
            assert!(length > 0, "the stub did not start");
            if let Some(address) = line.strip_prefix(STUB) {
                break address.trim().parse().unwrap();
            }
        };
        Self {
            child,
            _stdout: stdout,
            address,
        }
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "started by the measurement"]
fn stub() {
    if env::var(STUB).is_err() {
        return;
    }
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    // As much as the real server asks for, or this one would lose packets first.
    let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(1 << 20);
    println!("\n{STUB} {}", socket.local_addr().unwrap());
    let reflect = |socket: std::net::UdpSocket| {
        let mut buffer = [0; 4096];
        loop {
            if let Ok((length, client)) = socket.recv_from(&mut buffer) {
                // Now it is a response.
                buffer[2] |= 0x80;
                let _ = socket.send_to(&buffer[..length], client);
            }
        }
    };
    let second = socket.try_clone().unwrap();
    thread::scope(|scope| {
        scope.spawn(move || reflect(second));
        reflect(socket);
    });
}

#[test]
fn metrics_are_added_up_by_name_and_label() {
    let text = "a_total{x=\"1\"} 2\na_total{x=\"2\"} 3\na_total_other 9\nb 4.5\n";
    assert!((sum(text, "a_total", "") - 5.0).abs() < 1e-9);
    assert!((sum(text, "a_total", "x=\"2\"") - 3.0).abs() < 1e-9);
    assert!((sum(text, "b", "") - 4.5).abs() < 1e-9);
}
