//! The machine: what it is, how it is divided between the server and everything
//! else, and what else went on during a measurement. Linux only.

use std::{collections::BTreeMap, fs, process::Command, time::Duration};

use serde_json::{Value, json};

/// The processors for each side, as lists for `taskset`.
#[derive(Clone, Debug)]
pub struct Division {
    pub server: String,
    /// The generator and the fake name servers.
    pub rest: String,
    cores: BTreeMap<(u32, u32), Vec<u32>>,
}

impl Division {
    /// Gives each side half. Two processors of one physical core stay on one side,
    /// or the generator would slow the server down without sharing a processor.
    pub fn of_this_machine() -> Self {
        let mut cores: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for cpu in allowed_processors() {
            let read = |file| {
                let path = format!("/sys/devices/system/cpu/cpu{cpu}/topology/{file}");
                let text = fs::read_to_string(path).unwrap_or_default();
                text.trim().parse::<u32>().ok()
            };
            let package = read("physical_package_id").unwrap_or_default();
            let core = read("core_id").unwrap_or(cpu);
            cores.entry((package, core)).or_default().push(cpu);
        }
        Self::of(cores)
    }

    fn of(cores: BTreeMap<(u32, u32), Vec<u32>>) -> Self {
        let all: Vec<_> = cores.values().flatten().copied().collect();
        assert!(all.len() >= 2, "one processor cannot be divided");
        // At most two for the server, so that a large machine measures the same.
        let (server, rest) = all.split_at((all.len() / 2).min(2));
        let list = |cpus: &[u32]| {
            let cpus: Vec<_> = cpus.iter().map(u32::to_string).collect();
            cpus.join(",")
        };
        Self {
            server: list(server),
            rest: list(rest),
            cores,
        }
    }

    /// The words that start a program on the server's processors.
    pub fn for_server(&self) -> Vec<String> {
        ["taskset", "--cpu-list", &self.server]
            .map(str::to_owned)
            .to_vec()
    }

    /// Moves this process, with all its threads, to the other processors.
    pub fn move_here(&self) {
        let done = Command::new("taskset")
            .args(["--all-tasks", "--cpu-list", "--pid", &self.rest])
            .arg(std::process::id().to_string())
            .output()
            .expect("cannot run taskset, from util-linux");
        assert!(done.status.success(), "{done:?}");
    }
}

fn allowed_processors() -> Vec<u32> {
    let list = status_line("/proc/self/status", "Cpus_allowed_list:");
    list.split(',')
        .flat_map(|range| {
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            first.trim().parse().unwrap()..=last.trim().parse::<u32>().unwrap()
        })
        .collect()
}

fn status_line(path: &str, name: &str) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    let line = text.lines().find_map(|line| line.strip_prefix(name));
    line.unwrap_or_default()
        .trim_start_matches([' ', '\t', ':'])
        .to_owned()
}

/// What to write next to every result.
pub fn describe(division: &Division) -> Value {
    let memory = status_line("/proc/meminfo", "MemTotal:");
    let kib: u64 = memory
        .trim_end_matches(" kB")
        .trim()
        .parse()
        .unwrap_or_default();
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let processors: usize = division.cores.values().map(Vec::len).sum();
    json!({
        "cpu": status_line("/proc/cpuinfo", "model name"),
        "processors": processors,
        "physical_cores": division.cores.len(),
        "memory_mib": kib / 1024,
        "kernel": kernel.trim(),
        "github_runner": std::env::var("GITHUB_ACTIONS").is_ok(),
        "server_on": division.server,
        "generator_on": division.rest,
        "load_before": fs::read_to_string("/proc/loadavg").unwrap_or_default().trim(),
    })
}

/// Counters of the whole machine and of this process.
#[derive(Clone, Copy, Debug)]
pub struct Meter {
    /// Ticks of all processors, and those that the hypervisor gave to others.
    all: u64,
    stolen: u64,
    /// Processor time of this process.
    pub own: Duration,
}

impl Meter {
    pub fn read() -> Self {
        let line = status_line("/proc/stat", "cpu ");
        let ticks: Vec<u64> = line
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        Self {
            all: ticks[..8].iter().sum(),
            stolen: ticks[7],
            own: processor_time("self"),
        }
    }

    /// The share of the time since then that the hypervisor took away.
    pub fn stolen_since(&self, before: &Self) -> f64 {
        (self.stolen - before.stolen) as f64 / (self.all - before.all).max(1) as f64
    }
}

/// UDP packets that the kernel dropped because the buffer of the socket with this
/// port was full.
pub fn dropped_packets(port: u16) -> u64 {
    let text = fs::read_to_string("/proc/net/udp").unwrap();
    let ends = format!(":{port:04X}");
    text.lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|fields| fields.len() > 12 && fields[1].ends_with(&ends))
        .filter_map(|fields| fields.last()?.parse::<u64>().ok())
        .sum()
}

/// The processor time that a process has used so far, to 10 ms.
pub fn processor_time(process: &str) -> Duration {
    let stat = fs::read_to_string(format!("/proc/{process}/stat")).unwrap();
    // The fields after the command name, which may contain spaces.
    let after = stat.rsplit(')').next().unwrap();
    let ticks: u64 = after
        .split_whitespace()
        .skip(11)
        .take(2)
        .map(|n| n.parse::<u64>().unwrap())
        .sum();
    Duration::from_millis(ticks * 10)
}

#[test]
fn threads_of_one_core_stay_together() {
    // Numbered as on many machines: 0 and 2 share a core.
    let cores = BTreeMap::from([((0, 0), vec![0, 2]), ((0, 1), vec![1, 3])]);
    let division = Division::of(cores);
    assert_eq!((&*division.server, &*division.rest), ("0,2", "1,3"));

    let eight = (0..8).map(|n| ((0, n), vec![n])).collect();
    assert_eq!(Division::of(eight).server, "0,1");
}
