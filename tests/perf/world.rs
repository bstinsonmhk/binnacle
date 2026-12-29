//! The names that are asked for, and the fake internet and blocklist they are on.

use std::{sync::Arc, time::Duration};

use hickory_proto::rr::RecordType;

use crate::{
    fake::{Act, Denial, Net, Plan, ip, net::Behaviour},
    load::{Expect, Question},
};

const A: RecordType = RecordType::A;
const AAAA: RecordType = RecordType::AAAA;
const HTTPS: RecordType = RecordType::HTTPS;

/// Names of each kind that are kept in the cache.
const HOT: usize = 250;

/// Signed names that are asked for once each.
pub const SIGNED: usize = 60_000;

/// Names on the blocklist.
pub const LISTED: usize = 1_000_000;

/// Zones, all below `test.`: signed or not, and for the cache or for misses.
const ZONES: [(&str, u8, Denial); 5] = [
    ("hot", 30, Denial::Nsec),
    ("hotplain", 31, Denial::Unsigned),
    ("cold", 32, Denial::Nsec),
    ("coldplain", 33, Denial::Unsigned),
    ("short", 34, Denial::Nsec),
];

/// Adds the zones. Answers live for a day, so that none expires on the way.
pub fn build(plan: &mut Plan) {
    for (zone, server, denial) in ZONES {
        let origin = format!("{zone}.test.");
        let server = ip(server);
        plan.records("test.").add(&format!(
            "{origin} 86400 NS ns1.{origin}\nns1.{origin} 86400 A {server}\n"
        ));
        let mut text = format!(
            "$TTL 86400\n@ SOA ns1 admin 1 3600 600 86400 86400\n@ NS ns1\nns1 A {server}\n"
        );
        match zone {
            "hot" | "hotplain" => {
                for n in 0..HOT {
                    text += &format!("h{n} A 192.0.2.1\nh{n} AAAA 2001:db8::{n:x}\n");
                }
            }
            "cold" => {
                for n in 0..SIGNED {
                    text += &format!("m{n} A 192.0.2.2\n");
                }
                text += "*.wild A 192.0.2.2\n";
            }
            "coldplain" => text += "* A 192.0.2.3\n",
            _ => {
                for n in 0..BUSY {
                    text += &format!("s{n} 60 A 192.0.2.4\n");
                }
            }
        }
        plan.file(&origin, server, denial, &text);
    }
}

/// Makes every name server behave like this.
pub fn everywhere(net: &Net, behaviour: &Behaviour) {
    for server in [1, 2].into_iter().chain(ZONES.map(|(_, server, _)| server)) {
        net.behave(ip(server), behaviour.clone());
    }
}

/// Correct answers after this long.
pub fn far_away(delay: Duration) -> Behaviour {
    Arc::new(move |_, reply| vec![Act::Wait(delay), Act::Send(reply)])
}

/// What a home keeps asking for: about 1,400 questions, half of them signed names. A, AAAA
/// and HTTPS, some without records, some for names that do not exist.
pub fn hot() -> Arc<Vec<Question>> {
    let mut questions = Vec::new();
    for zone in ["hot", "hotplain"] {
        for n in 0..HOT {
            let name = format!("h{n}.{zone}.test.");
            questions.push(Question::new(&name, A, Expect::Records));
            questions.push(Question::new(&name, AAAA, Expect::Records));
            if n % 2 == 0 {
                questions.push(Question::new(&name, HTTPS, Expect::NoData));
            }
            if n % 4 == 0 {
                let name = format!("gone{n}.{zone}.test.");
                questions.push(Question::new(&name, A, Expect::NoName));
            }
        }
    }
    Arc::new(questions)
}

/// Signed names that exist, each to be asked for once.
pub fn signed_misses() -> Arc<Vec<Question>> {
    let ask = |n| Question::new(&format!("m{n}.cold.test."), A, Expect::Validated);
    Arc::new((0..SIGNED).map(ask).collect())
}

/// Unsigned names, each to be asked for once. `prefix` keeps scenarios apart.
pub fn unsigned_misses(prefix: &str, count: usize) -> Arc<Vec<Question>> {
    let ask = |n| Question::new(&format!("{prefix}{n}.coldplain.test."), A, Expect::Records);
    Arc::new((0..count).map(ask).collect())
}

/// Half signed and half unsigned, any number of them.
pub fn soak(count: usize) -> Arc<Vec<Question>> {
    let ask = |n| {
        if n % 2 == 0 {
            Question::new(&format!("x{n}.wild.cold.test."), A, Expect::Validated)
        } else {
            Question::new(&format!("x{n}.coldplain.test."), A, Expect::Records)
        }
    };
    Arc::new((0..count).map(ask).collect())
}

/// Names whose answers live for a minute.
const BUSY: usize = 200;

/// Questions for them. The second most popular name comes half as often as the
/// first, the third a third as often, and so on.
pub fn busy() -> Arc<Vec<Question>> {
    let mut questions = Vec::new();
    for n in 0..BUSY {
        let question = Question::new(&format!("s{n}.short.test."), A, Expect::Records);
        questions.extend(std::iter::repeat_n(question, (BUSY / (n + 1)).max(1)));
    }
    Arc::new(questions)
}

/// The names on the blocklist: as long as those on real lists, about 18
/// characters, and the same in every run. `edition` changes one in a hundred.
pub fn listed(edition: u64) -> Vec<String> {
    let mut state = 0x2545_F491_4F6C_DD1D_u64;
    let mut random = move |limit: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 20) % limit
    };
    let name = |n: usize| {
        let mut name = String::with_capacity(32);
        for label in 0..=u8::from(random(10) < 6) {
            if label > 0 {
                name.push('.');
            }
            for _ in 0..5 + random(6) {
                name.push(char::from(b'a' + random(26) as u8));
            }
        }
        if n % 100 == 1 {
            name += &format!("-{edition}");
        }
        name + [".com", ".net", ".org", ".io"][random(4) as usize]
    };
    (0..LISTED).map(name).collect()
}

/// The size of the largest list that is accepted by default.
const LARGEST_LIST: usize = 64 << 20;

/// As many distinct names as fit, 40 bytes for each: 1.7 million.
pub fn largest_list() -> String {
    let mut text = String::with_capacity(LARGEST_LIST);
    for n in 0..LARGEST_LIST / 40 {
        text.push_str(&format!("some-longer-{n:07}.tracker-example.net\n"));
    }
    assert!(text.len() <= LARGEST_LIST);
    text
}

/// Names that take long to convert and are all refused, because they are too long.
pub fn slowest_list() -> String {
    let mut line: String = (0..250_u32)
        .map(|n| char::from_u32(0x4e00 + (n * 7919) % 20_000).unwrap())
        .collect();
    line.push_str(".example\n");
    line.repeat(LARGEST_LIST / line.len())
}

/// Questions about every hundredth listed name, half of them for a name below it.
pub fn blocked(listed: &[String]) -> Arc<Vec<Question>> {
    let ask = |(n, name): (usize, &String)| {
        let name = if n % 2 == 0 {
            format!("{name}.")
        } else {
            format!("www.{name}.")
        };
        match n % 6 {
            0..3 => Question::new(&name, A, Expect::Records),
            3..5 => Question::new(&name, AAAA, Expect::Records),
            _ => Question::new(&name, HTTPS, Expect::NoData),
        }
    };
    Arc::new(listed.iter().step_by(100).enumerate().map(ask).collect())
}
