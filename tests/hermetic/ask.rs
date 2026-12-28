//! Asking the resolver under test, and judging what it says.

use std::time::{Duration, Instant};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{RData, RecordType},
};

use crate::{common, fake::Lab};

/// The latest a client may get its answer: the five second deadline, and one
/// more for a busy machine.
pub const PATIENCE: Duration = Duration::from_secs(6);

/// What must come back for a question asked with DO set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    /// NOERROR with these addresses (or other data, as text) and AD.
    Secure(&'static [&'static str]),
    /// NOERROR with this data, without AD.
    Insecure(&'static [&'static str]),
    /// NXDOMAIN with an SOA. The flag is AD.
    NxDomain(bool),
    /// NOERROR without data of the type asked for, but with an SOA.
    NoData(bool),
    /// SERVFAIL without data.
    ServFail,
}

pub struct Got {
    pub message: Message,
    pub took: Duration,
}

impl Got {
    pub fn code(&self) -> ResponseCode {
        self.message.metadata.response_code
    }

    pub fn authentic(&self) -> bool {
        self.message.metadata.authentic_data
    }

    /// The data of a type in the answer section, as sorted text.
    pub fn data(&self, kind: RecordType) -> Vec<String> {
        let mut data: Vec<_> = self
            .message
            .answers
            .iter()
            .filter(|record| record.record_type() == kind)
            .map(|record| record.data.to_string())
            .collect();
        data.sort();
        data
    }

    /// How many records of a type there are in all sections.
    pub fn count(&self, kind: RecordType) -> usize {
        let records = self.message.all_sections();
        records.filter(|r| r.record_type() == kind).count()
    }

    /// Follows the CNAMEs from the question. They must be in order, without
    /// gaps, duplicates or unrelated records. Returns the targets.
    pub fn chain(&self) -> Result<Vec<String>, String> {
        let query = &self.message.queries[0];
        let mut at = query.name().to_lowercase();
        let mut targets = Vec::new();
        for record in &self.message.answers {
            if record.record_type() == RecordType::RRSIG && query.query_type() != RecordType::RRSIG
            {
                continue;
            }
            if record.name.to_lowercase() != at {
                return Err(format!("{} where {at} was expected", record.name));
            }
            if let RData::CNAME(target) = &record.data
                && query.query_type() != RecordType::CNAME
            {
                at = target.0.to_lowercase();
                targets.push(at.to_ascii());
            }
        }
        Ok(targets)
    }

    pub fn judge(&self, want: Want) -> Result<(), String> {
        let kind = self.message.queries[0].query_type();
        let (code, authentic, data): (_, _, &[&str]) = match want {
            Want::Secure(data) => (ResponseCode::NoError, true, data),
            Want::Insecure(data) => (ResponseCode::NoError, false, data),
            Want::NxDomain(secure) => (ResponseCode::NXDomain, secure, &[]),
            Want::NoData(secure) => (ResponseCode::NoError, secure, &[]),
            Want::ServFail => (ResponseCode::ServFail, false, &[]),
        };
        let found = self.data(kind);
        if self.code() != code || self.authentic() != authentic || found != data {
            return Err(format!(
                "wanted {want:?}, got {:?} ad={} {found:?} after {} ms",
                self.code(),
                u8::from(self.authentic()),
                self.took.as_millis()
            ));
        }
        if !self.message.metadata.recursion_available || self.message.metadata.authoritative {
            return Err("RA must be set and AA clear".into());
        }
        if want == Want::ServFail {
            let empty = self.message.answers.is_empty() && self.message.authorities.is_empty();
            return empty.then_some(()).ok_or("SERVFAIL with records".into());
        }
        self.chain()?;
        let soas = self.message.authorities.iter();
        let soas = soas.filter(|r| r.record_type() == RecordType::SOA).count();
        if matches!(want, Want::NxDomain(_) | Want::NoData(_)) && soas != 1 {
            return Err(format!("a negative answer with {soas} SOA records"));
        }
        Ok(())
    }
}

impl Lab {
    /// Asks as a client that knows DNSSEC would, turning to TCP if the answer
    /// is truncated.
    pub fn ask(&self, name: &str, kind: RecordType) -> Got {
        self.send(&common::dnssec_question(name, kind))
    }

    /// The same with CD set: the client validates for itself.
    pub fn ask_unchecked(&self, name: &str, kind: RecordType) -> Got {
        let mut request = common::dnssec_question(name, kind);
        request.metadata.checking_disabled = true;
        self.send(&request)
    }

    /// Asks without EDNS, as most programs do.
    pub fn ask_plainly(&self, name: &str, kind: RecordType) -> Got {
        self.send(&common::question(name, kind))
    }

    pub fn send(&self, request: &Message) -> Got {
        let start = Instant::now();
        let mut message = self.server.send_udp(request);
        if message.metadata.truncation {
            message = self.server.send_tcp(request);
        }
        // Otherwise a server that fails everything passes half of the suite.
        assert!(
            self.net.total() > 0,
            "answered {:?} without ever asking a name server",
            message.metadata.response_code
        );
        Got {
            message,
            took: start.elapsed(),
        }
    }

    /// Asks once and expects the wanted answer in time.
    #[track_caller]
    pub fn check(&self, name: &str, kind: RecordType, want: Want) -> Got {
        let got = self.ask(name, kind);
        if let Err(error) = got.judge(want) {
            panic!(
                "{name} {kind}: {error}\n{}\n{}",
                got.message,
                self.net.log()
            );
        }
        assert!(
            common::in_time(got.took, PATIENCE),
            "{name} {kind} took {:?}",
            got.took
        );
        got
    }

    /// The control for tests that expect failure: the resolver does resolve and
    /// validate, and the trouble has not spread.
    #[track_caller]
    pub fn check_control(&self) {
        self.check(
            "www.remote.lab.",
            RecordType::A,
            Want::Secure(&["192.0.2.9"]),
        );
    }

    /// Checks many questions, each cold and then again from the cache, and
    /// reports every failure.
    #[track_caller]
    pub fn check_all(&self, cases: &[(&str, RecordType, Want)]) {
        let mut failures = Vec::new();
        for (name, kind, want) in cases {
            for state in ["cold", "repeated"] {
                let got = self.ask(name, *kind);
                if let Err(error) = got.judge(*want) {
                    failures.push(format!("{name} {kind} {state}: {error}"));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} wrong:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    /// Asks every second until the answer is right, for faults that clear up.
    #[track_caller]
    pub fn check_within(&self, limit: Duration, name: &str, kind: RecordType, want: Want) {
        let start = Instant::now();
        loop {
            let got = self.ask(name, kind);
            match got.judge(want) {
                Ok(()) => return,
                Err(error) if !common::in_time(start.elapsed(), limit) => {
                    panic!("{name} {kind} still wrong after {limit:?}: {error}")
                }
                Err(_) => std::thread::sleep(Duration::from_millis(500)),
            }
        }
    }
}

/// Runs `work` for each item at the same time and returns the results in order.
pub fn at_once<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    std::thread::scope(|scope| {
        let threads: Vec<_> = items
            .iter()
            .map(|item| scope.spawn(|| work(item)))
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    })
}
