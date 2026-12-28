//! Estimates how much memory a stored reply uses.
//!
//! The byte bound is only as good as this estimate, and whoever runs a zone
//! chooses the reply. Parsed records can take far more memory than their wire
//! form: a TXT record made of one-letter strings takes 24 times as much. So parts
//! that are small on the wire but cost an allocation or a tree node each are
//! counted one by one. When in doubt this errs on the high side.

use std::mem::size_of;

use hickory_proto::{
    dnssec::rdata::DNSSECRData,
    rr::{
        Name, RData, Record,
        rdata::svcb::{SVCB, SvcParamKey, SvcParamValue},
    },
    serialize::binary::{BinEncodable, BinEncoder},
};

use crate::dns::{Question, Reply};

/// Memory per entry outside the reply and the question's name: moka's nodes, the
/// key and the entry itself. Measured with moka 0.12.16.
const ENTRY_OVERHEAD: usize = 640;
/// The smallest block a typical allocator hands out.
const ALLOCATION: usize = 32;
/// Memory per record type in the sorted set of an NSEC or NSEC3 record.
const TYPE_IN_SET: usize = 8;

/// The estimate, in bytes. `u32::MAX` stands for anything too large to count.
pub(super) fn weigh(question: &Question, reply: &Reply) -> u32 {
    let mut total = ENTRY_OVERHEAD + name(&question.name);
    let mut wire = Vec::new();
    for record in reply.answers.iter().chain(&reply.authorities) {
        // A new encoder each time, or name compression would hide repeated names.
        wire.clear();
        if record.data.emit(&mut BinEncoder::new(&mut wire)).is_err() {
            return u32::MAX;
        }
        total += size_of::<Record>() + name(&record.name) + wire.len() + small_parts(&record.data);
    }
    u32::try_from(total).unwrap_or(u32::MAX)
}

/// A name keeps up to 32 bytes, and the ends of up to 24 labels, inside itself.
fn name(name: &Name) -> usize {
    let bytes = match name.len() {
        0..=32 => 0,
        length => length + ALLOCATION,
    };
    let ends = match name.iter().len() {
        0..=24 => 0,
        labels => labels + ALLOCATION,
    };
    bytes + ends
}

fn small_parts(data: &RData) -> usize {
    match data {
        RData::TXT(txt) => txt.txt_data.len() * (size_of::<Box<[u8]>>() + ALLOCATION),
        RData::SVCB(svcb) => service_parameters(svcb),
        RData::HTTPS(https) => service_parameters(&https.0),
        RData::CSYNC(csync) => csync.type_bit_maps.iter().count() * TYPE_IN_SET,
        RData::DNSSEC(DNSSECRData::NSEC(nsec)) => nsec.type_bit_maps().count() * TYPE_IN_SET,
        RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) => nsec3.type_bit_maps().count() * TYPE_IN_SET,
        _ => 0,
    }
}

fn service_parameters(svcb: &SVCB) -> usize {
    svcb.svc_params
        .iter()
        .map(|(_, value)| {
            let parts = match value {
                SvcParamValue::Alpn(alpn) => alpn.0.len() * (size_of::<String>() + ALLOCATION),
                SvcParamValue::Mandatory(keys) => keys.0.len() * size_of::<SvcParamKey>(),
                _ => 0,
            };
            size_of::<(SvcParamKey, SvcParamValue)>() + ALLOCATION + parts
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::{RecordType, rdata::TXT};

    use super::*;
    use crate::cache::testing::{positive, question, record};

    #[test]
    fn memory_hidden_from_the_wire_size_is_counted() {
        let plain = weigh(&question("a.test."), &positive(1));
        assert!((900..1200).contains(&plain), "{plain}");

        // 2,000 bytes on the wire, 48,000 in memory.
        let mut reply = positive(1);
        let strings = TXT::try_new((0..1000).map(|_| *b"x")).unwrap();
        reply.answers = vec![record(1, RData::TXT(strings))];
        assert!(weigh(&question("a.test."), &reply) > 48_000);

        // Compression must not hide long names that repeat.
        let long = format!("{0}.{0}.{0}.test.", "x".repeat(60));
        let mut reply = positive(1);
        let mut one = reply.answers[0].clone();
        one.name = long.parse().unwrap();
        reply.answers = vec![one; 100];
        assert!(weigh(&question("a.test."), &reply) > 100 * (280 + 188));
        assert_eq!(reply.answers[0].record_type(), RecordType::A);
    }
}
