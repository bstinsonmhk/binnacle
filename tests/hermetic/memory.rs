//! Memory of the recursor, whatever name servers send.

use std::{
    fmt::Write,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    thread,
};

use hickory_proto::rr::RecordType;

use crate::{
    common,
    fake::{Denial, ip, lab},
    memory_attacks,
};

const MIB: u64 = 1024 * 1024;

/// What the server may take at most, in MiB, with no blocklists and the default
/// budget for answers.
const LIMIT: u64 = 256;

/// The answer to every question.
#[derive(Clone, Copy, Debug)]
enum Answer {
    /// So many TXT records of about 150 bytes.
    Records(usize),
    /// One TXT record of so many strings of that length.
    Strings(usize, usize),
}

impl Answer {
    fn zone(self) -> String {
        let mut text = String::new();
        match self {
            Self::Records(count) => {
                for n in 0..count {
                    writeln!(text, "* TXT \"{n:03}{}\"", "x".repeat(130)).unwrap();
                }
            }
            Self::Strings(count, length) => {
                text = format!("* TXT{}", format!(" {}", "x".repeat(length)).repeat(count));
            }
        }
        text
    }
}

/// Asks for `names` different names at the same time as many clients would, and
/// checks how much memory that takes.
fn check(names: usize, answer: Answer) {
    // As many as one client may have in progress.
    const CLIENTS: usize = 60;
    let Some(lab) = lab(|plan| {
        plan.zone("many.test.", &[ip(20)], Denial::Unsigned, &answer.zone());
    }) else {
        return;
    };
    let next = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..CLIENTS {
            scope.spawn(|| {
                loop {
                    let number = next.fetch_add(1, Relaxed);
                    if number >= names {
                        return;
                    }
                    let name = format!("n{number}.many.test.");
                    lab.server.query(&name, RecordType::TXT);
                }
            });
        }
    });
    assert!(lab.net.total() >= names, "the names were not looked up");
    let (now, most) = lab.server.memory();
    let line = format!(
        "{names} names, {answer:?}: {} MiB, at most {}",
        now / MIB,
        most / MIB
    );
    eprintln!("{line}");
    assert!(most / MIB < LIMIT, "{line}");
    lab.check_control();
}

#[test]
fn m6_replies_take_a_bounded_amount_of_memory() {
    if common::not_for_unbound("our bound on memory") {
        return;
    }
    let _turn = memory_attacks::turn();
    for (names, answer) in [
        (2_000, Answer::Records(400)),
        (300, Answer::Strings(28_000, 1)),
        (3_000, Answer::Strings(1_200, 1)),
    ] {
        check(names, answer);
    }
}

/// Every lookup is a few connections to Linux's connection tracking. It has room
/// for some 260,000 on a small machine, and drops everybody's packets beyond that.
#[test]
#[ignore = "takes minutes and thousands of ports"]
fn m6_memory_stays_bounded_over_many_names() {
    for (names, answer) in [
        (20_000, Answer::Records(1)),
        (5_000, Answer::Records(100)),
        (3_000, Answer::Strings(200, 255)),
        (3_000, Answer::Strings(1_200, 1)),
        (3_000, Answer::Strings(5_000, 1)),
        (1_000, Answer::Strings(28_000, 1)),
    ] {
        check(names, answer);
    }
}
