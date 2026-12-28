//! Questions, records and replies for the tests of this module.

use std::net::{IpAddr, Ipv4Addr};

use hickory_proto::{
    op::ResponseCode,
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{A, CNAME, SOA},
    },
};

use crate::{
    client::ClientGroup,
    dns::{DnssecStatus, Question, Reply},
};

/// The client of tests that need only one.
pub(super) const ME: ClientGroup = ClientGroup::LOCAL;

/// One client out of many.
pub(super) fn client(number: usize) -> ClientGroup {
    let number = u32::try_from(number).unwrap();
    IpAddr::from(Ipv4Addr::from_bits(number)).into()
}

pub(super) fn question(name: &str) -> Question {
    Question {
        name: name.parse().unwrap(),
        record_type: RecordType::A,
        class: DNSClass::IN,
    }
}

pub(super) fn record(ttl: u32, data: RData) -> Record {
    Record::from_rdata("a.test.".parse().unwrap(), ttl, data)
}

pub(super) fn a(ttl: u32) -> Record {
    record(ttl, RData::A(A::new(192, 0, 2, 1)))
}

pub(super) fn cname(ttl: u32) -> Record {
    record(ttl, RData::CNAME(CNAME("b.test.".parse().unwrap())))
}

pub(super) fn soa(ttl: u32, minimum: u32) -> Record {
    let root = Name::root();
    record(
        ttl,
        RData::SOA(SOA::new(root.clone(), root, 1, 1, 1, 1, minimum)),
    )
}

pub(super) fn reply(code: ResponseCode, answers: Vec<Record>, authorities: Vec<Record>) -> Reply {
    Reply {
        answers,
        authorities,
        dnssec: DnssecStatus::Secure,
        ..Reply::empty(code)
    }
}

pub(super) fn positive(ttl: u32) -> Reply {
    reply(ResponseCode::NoError, vec![a(ttl)], vec![])
}

pub(super) fn bogus(ttl: u32) -> Reply {
    Reply {
        dnssec: DnssecStatus::Bogus,
        ..positive(ttl)
    }
}

/// The smallest TTL in a reply.
pub(super) fn ttl(reply: &Reply) -> Option<u32> {
    let records = reply.answers.iter().chain(&reply.authorities);
    records.map(|record| record.ttl).min()
}
